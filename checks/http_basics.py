#!/usr/bin/env python3
"""Read-only HTTP baseline checks for v3 web_audit (stdlib only).

Checks registered:
- https_redirect   : checks plain HTTP -> HTTPS redirect without following redirects
- security_headers : checks presence of key HTTPS security headers (names only)
- cookie_flags     : checks Set-Cookie names and flags only (NEVER cookie values)
"""

import http.client
import socket
import ssl
import time
import urllib.parse

from auth_gate import is_authorized
from checks.registry import register

REQUEST_DELAY_SECONDS = 0.5
REQUEST_TIMEOUT_SECONDS = 10
MAX_HTTPS_REDIRECTS = 3
USER_AGENT = "scope-audit-web/1.0"

# Module-level cache keyed by normalized host so cookie_flags reuses the exact
# same HTTPS GET response chain as security_headers (stores parsed flag metadata
# only, never raw cookie values).
_HTTPS_RESPONSE_CACHE = {}


def _make_result(name, status, evidence):
    """Return the exact v3 result schema: name, status, evidence."""
    return {
        "name": name,
        "status": status,
        "evidence": str(evidence),
    }


def _extract_host(target):
    """Return lowercase hostname from target string (scheme/path stripped)."""
    raw = str(target or "").strip()
    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urllib.parse.urlsplit(candidate)
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _parse_set_cookie_metadata(set_cookie_headers):
    """Extract ONLY cookie names and boolean Secure/HttpOnly/SameSite flags.

    Raw cookie values are discarded immediately and never stored or returned.
    """
    parsed_cookies = []
    for raw_header in set_cookie_headers or []:
        parts = [p.strip() for p in str(raw_header).split(";") if p.strip()]
        if not parts:
            continue
        name_pair = parts[0]
        cookie_name = name_pair.split("=", 1)[0].strip() if "=" in name_pair else name_pair.strip()
        if not cookie_name:
            cookie_name = "<unnamed>"

        attrs = [p.lower() for p in parts[1:]]
        has_secure = any(a == "secure" for a in attrs)
        has_httponly = any(a == "httponly" for a in attrs)
        has_samesite = any(a == "samesite" or a.startswith("samesite=") for a in attrs)

        parsed_cookies.append(
            {
                "cookie_name": cookie_name,
                "secure": has_secure,
                "httponly": has_httponly,
                "samesite": has_samesite,
            }
        )
    return parsed_cookies


def _format_error(exc):
    """Return a concise single-line error description."""
    if isinstance(exc, socket.gaierror):
        return f"DNS lookup failed ({exc})"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return f"Request timed out after {REQUEST_TIMEOUT_SECONDS}s"
    if isinstance(exc, ssl.SSLError):
        return f"TLS/SSL error ({exc.reason or exc})"
    return f"{type(exc).__name__}: {exc}"


def _fetch_https_once(host):
    """GET https://<host>/ following up to 3 same-host HTTPS redirects.

    Sleeps 0.5s before every request and collects Set-Cookie flag metadata
    (never values) from every response hop. Stops with INCONCLUSIVE error on
    cross-host redirects, non-HTTPS redirects, missing Location, or >3 hops.
    """
    if host in _HTTPS_RESPONSE_CACHE:
        return _HTTPS_RESPONSE_CACHE[host]

    current_path = "/"
    collected_cookies = []
    seen_cookie_tuples = set()
    ctx = ssl.create_default_context()
    entry = (None, {}, [], "No HTTPS response received.")

    for hop in range(MAX_HTTPS_REDIRECTS + 1):
        time.sleep(REQUEST_DELAY_SECONDS)
        conn = None
        try:
            conn = http.client.HTTPSConnection(
                host,
                443,
                timeout=REQUEST_TIMEOUT_SECONDS,
                context=ctx,
            )
            conn.request(
                "GET",
                current_path,
                headers={
                    "Host": host,
                    "User-Agent": USER_AGENT,
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status_code = resp.status

            # Collect ONLY cookie names + flags from every response hop
            raw_set_cookies = resp.headers.get_all("Set-Cookie") or []
            for meta in _parse_set_cookie_metadata(raw_set_cookies):
                key = (
                    meta["cookie_name"],
                    meta["secure"],
                    meta["httponly"],
                    meta["samesite"],
                )
                if key not in seen_cookie_tuples:
                    seen_cookie_tuples.add(key)
                    collected_cookies.append(meta)

            safe_headers = {}
            for k, v in resp.headers.items():
                kl = k.lower()
                if kl == "set-cookie":
                    continue
                safe_headers[kl] = v

            location = (resp.getheader("Location") or "").strip()
            resp.read(1024)
        except Exception as exc:
            entry = (None, {}, collected_cookies, _format_error(exc))
            break
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        if status_code not in (301, 302, 303, 307, 308):
            entry = (status_code, safe_headers, collected_cookies, None)
            break

        if not location:
            entry = (
                None,
                {},
                collected_cookies,
                f"HTTP {status_code} redirect missing Location header.",
            )
            break

        if hop >= MAX_HTTPS_REDIRECTS:
            entry = (
                None,
                {},
                collected_cookies,
                f"Exceeded maximum of {MAX_HTTPS_REDIRECTS} same-host HTTPS redirects (last HTTP {status_code}).",
            )
            break

        current_url = f"https://{host}{current_path}"
        next_url = urllib.parse.urljoin(current_url, location)
        parsed_next = urllib.parse.urlsplit(next_url)
        next_scheme = (parsed_next.scheme or "").lower()
        next_host = (parsed_next.hostname or "").strip().lower().rstrip(".")

        if next_scheme != "https":
            entry = (
                None,
                {},
                collected_cookies,
                f"HTTP {status_code} redirected to non-HTTPS scheme '{next_scheme or 'unknown'}'; stopped.",
            )
            break

        if next_host != host:
            entry = (
                None,
                {},
                collected_cookies,
                f"HTTP {status_code} redirected to different host '{next_host or 'unknown'}'; stopped.",
            )
            break

        if parsed_next.port not in (None, 443):
            entry = (
                None,
                {},
                collected_cookies,
                f"HTTP {status_code} redirected to non-default port {parsed_next.port}; stopped.",
            )
            break

        current_path = parsed_next.path or "/"
        if parsed_next.query:
            current_path = f"{current_path}?{parsed_next.query}"

    _HTTPS_RESPONSE_CACHE[host] = entry
    return entry


@register("https_redirect")
def check_https_redirect(target: str):
    """GET http://<target> without following redirects and check HTTPS upgrade."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("https_redirect", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("https_redirect", "INCONCLUSIVE", "Could not parse hostname.")

    time.sleep(REQUEST_DELAY_SECONDS)
    conn = None
    try:
        conn = http.client.HTTPConnection(host, 80, timeout=REQUEST_TIMEOUT_SECONDS)
        conn.request(
            "GET",
            "/",
            headers={
                "Host": host,
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status_code = resp.status
        location = (resp.getheader("Location") or "").strip()
        resp.read(1024)
    except Exception as exc:
        return _make_result("https_redirect", "INCONCLUSIVE", _format_error(exc))
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    safe_loc = location.split("?", 1)[0] if location else ""

    if status_code in (301, 302, 303, 307, 308):
        if location.lower().startswith("https://"):
            return _make_result(
                "https_redirect",
                "SAFE",
                f"HTTP {status_code} redirects to HTTPS ({safe_loc}).",
            )
        return _make_result(
            "https_redirect",
            "SUSPICIOUS",
            f"HTTP {status_code} redirects to non-HTTPS Location ({safe_loc or 'empty'}).",
        )

    if 200 <= status_code < 300:
        return _make_result(
            "https_redirect",
            "SUSPICIOUS",
            f"HTTP {status_code} served content over plain HTTP without redirecting to HTTPS.",
        )

    return _make_result(
        "https_redirect",
        "INCONCLUSIVE",
        f"HTTP {status_code} returned over plain HTTP without redirect.",
    )


@register("security_headers")
def check_security_headers(target: str):
    """GET https://<target> and check presence of key security headers (names only)."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("security_headers", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("security_headers", "INCONCLUSIVE", "Could not parse hostname.")

    status_code, headers, _, err = _fetch_https_once(host)
    if err is not None:
        return _make_result("security_headers", "INCONCLUSIVE", err)

    csp_val = headers.get("content-security-policy", "")
    has_hsts = "strict-transport-security" in headers
    has_xcto = "x-content-type-options" in headers
    has_xfo_or_fa = ("x-frame-options" in headers) or ("frame-ancestors" in csp_val.lower())
    has_referrer = "referrer-policy" in headers
    has_csp = "content-security-policy" in headers

    checks = [
        ("Strict-Transport-Security", has_hsts),
        ("X-Content-Type-Options", has_xcto),
        ("X-Frame-Options/frame-ancestors", has_xfo_or_fa),
        ("Referrer-Policy", has_referrer),
        ("Content-Security-Policy", has_csp),
    ]
    present = [label for label, ok in checks if ok]
    missing = [label for label, ok in checks if not ok]

    key_missing_count = sum(
        1 for flag in (has_hsts, has_xfo_or_fa, has_csp) if not flag
    )

    evidence = (
        f"HTTP {status_code} | Present: {', '.join(present) or 'none'} "
        f"| Missing: {', '.join(missing) or 'none'}"
    )

    if not missing:
        return _make_result("security_headers", "BASELINE", evidence)
    if key_missing_count >= 2:
        return _make_result("security_headers", "SUSPICIOUS", evidence)
    return _make_result("security_headers", "INCONCLUSIVE", evidence)


_SESSION_COOKIE_TERMS = ("session", "sess", "auth", "token", "jwt", "sid", "login")


def _is_session_like_cookie(name):
    """Return True if cookie name looks session/auth/token-related."""
    lower = str(name or "").strip().lower()
    return any(term in lower for term in _SESSION_COOKIE_TERMS)


@register("cookie_flags")
def check_cookie_flags(target: str):
    """Reuse HTTPS GET response to inspect Set-Cookie names and flags only."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("cookie_flags", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("cookie_flags", "INCONCLUSIVE", "Could not parse hostname.")

    _, _, cookies, err = _fetch_https_once(host)
    if err is not None:
        return _make_result("cookie_flags", "INCONCLUSIVE", err)

    if not cookies:
        return _make_result(
            "cookie_flags",
            "INCONCLUSIVE",
            "No Set-Cookie headers returned on HTTPS response.",
        )

    parts = []
    suspicious = False
    non_session_no_httponly = False

    for c in cookies:
        flags = []
        notes = []
        if c["secure"]:
            flags.append("Secure")
        else:
            suspicious = True
            notes.append("missing Secure")

        if c["httponly"]:
            flags.append("HttpOnly")
        elif _is_session_like_cookie(c["cookie_name"]):
            suspicious = True
            notes.append("missing HttpOnly on session/auth cookie")
        else:
            non_session_no_httponly = True
            notes.append("non-session cookie, HttpOnly not required")

        if c["samesite"]:
            flags.append("SameSite")

        flag_str = ",".join(flags) if flags else "none"
        note_str = f" ({'; '.join(notes)})" if notes else ""
        parts.append(f"{c['cookie_name']}[{flag_str}]{note_str}")

    evidence = f"Cookies ({len(cookies)}): " + "; ".join(parts)

    if suspicious:
        return _make_result("cookie_flags", "SUSPICIOUS", evidence)
    if non_session_no_httponly:
        return _make_result("cookie_flags", "BASELINE", evidence)
    return _make_result("cookie_flags", "BASELINE", evidence)
