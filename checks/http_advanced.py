#!/usr/bin/env python3
"""Read-only TLS, CORS, and server-disclosure checks for v3 web_audit.

Checks registered:
- tls_certificate   : checks TLS version, cert expiry days left, hostname match
- cors_policy       : checks reflected/wildcard ACAO + ACAC=true misconfiguration
- server_disclosure : checks Server / X-Powered-By for specific version numbers
"""

import http.client
import re
import socket
import ssl
import time
import urllib.parse

from auth_gate import is_authorized
from checks.http_basics import (
    MAX_HTTPS_REDIRECTS,
    REQUEST_DELAY_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
    USER_AGENT,
    _extract_host,
    _fetch_https_once,
    _format_error,
    _make_result,
)
from checks.registry import register

_VERSION_RE = re.compile(r"(?:/|\s|v)\d+(?:\.\d+)+|\b\d+\.\d+(?:\.\d+)?\b", re.IGNORECASE)
_EVIL_ORIGIN = "https://evil.example"
_MIN_EXPIRY_DAYS = 14


def _match_wildcard_or_exact(pattern, host):
    """Minimal RFC-style hostname match for SAN DNS entries."""
    pat = str(pattern or "").strip().lower().rstrip(".")
    hst = str(host or "").strip().lower().rstrip(".")
    if not pat or not hst:
        return False
    if pat == hst:
        return True
    if pat.startswith("*."):
        suffix = pat[1:]  # e.g. '.example.com'
        if hst.endswith(suffix) and hst.count(".") == pat.count("."):
            return True
    return False


def _cert_matches_host(cert, host):
    """Check whether certificate SAN DNS names (or fallback CN) match host."""
    if not isinstance(cert, dict):
        return False
    san = cert.get("subjectAltName") or ()
    dns_names = [val for kind, val in san if kind == "DNS"]
    if dns_names:
        return any(_match_wildcard_or_exact(name, host) for name in dns_names)
    for rdn in cert.get("subject") or ():
        for key, val in rdn:
            if key == "commonName":
                return _match_wildcard_or_exact(val, host)
    return False


@register("tls_certificate")
def check_tls_certificate(target: str):
    """Inspect negotiated TLS version, cert days remaining, and hostname match."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("tls_certificate", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("tls_certificate", "INCONCLUSIVE", "Could not parse hostname.")

    time.sleep(REQUEST_DELAY_SECONDS)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=REQUEST_TIMEOUT_SECONDS) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                tls_version = ssock.version() or "unknown"
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        msg = str(getattr(exc, "verify_message", "") or exc).strip()
        lower = msg.lower()
        if "expired" in lower or "not yet valid" in lower:
            return _make_result(
                "tls_certificate",
                "SUSPICIOUS",
                f"Certificate validity failure: {msg[:120]}",
            )
        if "hostname mismatch" in lower or "doesn't match" in lower or "ip address mismatch" in lower:
            return _make_result(
                "tls_certificate",
                "SUSPICIOUS",
                f"Certificate hostname_match=False ({msg[:120]})",
            )
        return _make_result(
            "tls_certificate",
            "SUSPICIOUS",
            f"Certificate verification failed: {msg[:120]}",
        )
    except Exception as exc:
        return _make_result("tls_certificate", "INCONCLUSIVE", _format_error(exc))

    not_after = cert.get("notAfter") if isinstance(cert, dict) else None
    if not not_after:
        return _make_result(
            "tls_certificate",
            "INCONCLUSIVE",
            f"TLS={tls_version} | Certificate expiry field missing.",
        )

    try:
        expiry_ts = ssl.cert_time_to_seconds(not_after)
        days_left = int((expiry_ts - time.time()) // 86400)
    except Exception as exc:
        return _make_result(
            "tls_certificate",
            "INCONCLUSIVE",
            f"TLS={tls_version} | Could not parse cert expiry ({exc}).",
        )

    hostname_match = _cert_matches_host(cert, host)
    version_ok = tls_version in ("TLSv1.2", "TLSv1.3")
    expiry_ok = days_left >= _MIN_EXPIRY_DAYS

    evidence = (
        f"TLS={tls_version} | expires_in={days_left}d | hostname_match={hostname_match}"
    )

    if not version_ok or not expiry_ok or not hostname_match:
        return _make_result("tls_certificate", "SUSPICIOUS", evidence)
    return _make_result("tls_certificate", "SAFE", evidence)


@register("cors_policy")
def check_cors_policy(target: str):
    """GET https://<target> with Origin: https://evil.example and inspect CORS headers."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("cors_policy", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("cors_policy", "INCONCLUSIVE", "Could not parse hostname.")

    current_path = "/"
    ctx = ssl.create_default_context()
    status_code = None
    acao = ""
    acac = ""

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
                    "Origin": _EVIL_ORIGIN,
                    "User-Agent": USER_AGENT,
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status_code = resp.status
            acao = (resp.getheader("Access-Control-Allow-Origin") or "").strip()
            acac = (resp.getheader("Access-Control-Allow-Credentials") or "").strip()
            location = (resp.getheader("Location") or "").strip()
            resp.read(1024)
        except Exception as exc:
            return _make_result("cors_policy", "INCONCLUSIVE", _format_error(exc))
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        # Stop immediately if this response already shows an unsafe CORS combo
        acao_norm = acao.lower()
        acac_true = acac.lower() == "true"
        if acac_true and (acao_norm == _EVIL_ORIGIN or acao_norm == "*"):
            return _make_result(
                "cors_policy",
                "SUSPICIOUS",
                f"HTTP {status_code} | ACAO={acao} | ACAC={acac}",
            )

        if status_code not in (301, 302, 303, 307, 308):
            break

        if not location:
            break
        if hop >= MAX_HTTPS_REDIRECTS:
            return _make_result(
                "cors_policy",
                "INCONCLUSIVE",
                f"Exceeded maximum of {MAX_HTTPS_REDIRECTS} same-host redirects.",
            )

        next_url = urllib.parse.urljoin(f"https://{host}{current_path}", location)
        parsed_next = urllib.parse.urlsplit(next_url)
        next_scheme = (parsed_next.scheme or "").lower()
        next_host = (parsed_next.hostname or "").strip().lower().rstrip(".")
        if next_scheme != "https" or next_host != host or parsed_next.port not in (None, 443):
            return _make_result(
                "cors_policy",
                "INCONCLUSIVE",
                f"HTTP {status_code} redirected off-host/non-HTTPS ('{next_host or next_scheme}'); stopped.",
            )
        current_path = parsed_next.path or "/"
        if parsed_next.query:
            current_path = f"{current_path}?{parsed_next.query}"

    acao_norm = acao.lower()
    acac_true = acac.lower() == "true"
    evidence = f"HTTP {status_code} | ACAO={acao or 'none'} | ACAC={acac or 'none'}"

    if acac_true and (acao_norm == _EVIL_ORIGIN or acao_norm == "*"):
        return _make_result("cors_policy", "SUSPICIOUS", evidence)
    return _make_result("cors_policy", "BASELINE", evidence)


@register("server_disclosure")
def check_server_disclosure(target: str):
    """Inspect Server and X-Powered-By headers for specific version disclosure."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("server_disclosure", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("server_disclosure", "INCONCLUSIVE", "Could not parse hostname.")

    _, headers, _, err = _fetch_https_once(host)
    if err is not None:
        return _make_result("server_disclosure", "INCONCLUSIVE", err)

    server = str(headers.get("server", "")).strip()[:80]
    powered_by = str(headers.get("x-powered-by", "")).strip()[:80]

    server_has_ver = bool(server and _VERSION_RE.search(server))
    powered_has_ver = bool(powered_by and _VERSION_RE.search(powered_by))

    evidence = f"Server={server or 'absent'} | X-Powered-By={powered_by or 'absent'}"

    if server_has_ver or powered_has_ver:
        return _make_result("server_disclosure", "SUSPICIOUS", evidence)
    return _make_result("server_disclosure", "BASELINE", evidence)
