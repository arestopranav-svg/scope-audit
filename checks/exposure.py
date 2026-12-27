#!/usr/bin/env python3
"""Read-only exposure & security.txt checks for v3 web_audit (stdlib only).

Checks registered:
- exposed_files : GETs 5 sensitive paths (status + Content-Type only, NO body)
- security_txt  : GETs /.well-known/security.txt (presence/absence only, NO body)
"""

import http.client
import ssl
import time

from auth_gate import is_authorized
from checks.http_basics import (
    REQUEST_DELAY_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
    USER_AGENT,
    _extract_host,
    _format_error,
    _make_result,
)
from checks.registry import register

EXPOSED_PATHS = (
    "/.env",
    "/.git/config",
    "/backup.zip",
    "/config.php.bak",
    "/.DS_Store",
)
SECURITY_TXT_PATH = "/.well-known/security.txt"


def _get_status_and_content_type(host, path):
    """Send a single read-only HTTPS GET without reading body or following redirects.

    Returns (status_code, base_content_type, error_str).
    """
    time.sleep(REQUEST_DELAY_SECONDS)
    conn = None
    try:
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(
            host,
            443,
            timeout=REQUEST_TIMEOUT_SECONDS,
            context=ctx,
        )
        conn.request(
            "GET",
            path,
            headers={
                "Host": host,
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status_code = resp.status
        raw_ct = (resp.getheader("Content-Type") or "").strip()
        base_ct = raw_ct.split(";", 1)[0].strip().lower() if raw_ct else ""
        # Intentionally do NOT call resp.read() — never read or store body
        return status_code, base_ct, None
    except Exception as exc:
        return None, "", _format_error(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


@register("exposed_files")
def check_exposed_files(target: str):
    """GET 5 sensitive paths and report status + Content-Type only (no bodies)."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("exposed_files", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("exposed_files", "INCONCLUSIVE", "Could not parse hostname.")

    parts = []
    suspicious = False
    successful_checks = 0
    last_err = ""

    for path in EXPOSED_PATHS:
        status_code, base_ct, err = _get_status_and_content_type(host, path)
        if err is not None:
            last_err = err
            parts.append(f"{path}: error ({err})")
            continue

        successful_checks += 1
        if status_code in (301, 302, 303, 307, 308):
            parts.append(f"{path}: {status_code} (redirected)")
        elif status_code == 200:
            ct_label = base_ct or "unknown"
            parts.append(f"{path}: 200 ({ct_label})")
            if base_ct != "text/html":
                suspicious = True
        else:
            parts.append(f"{path}: {status_code}")

    evidence = ", ".join(parts)

    if successful_checks == 0:
        return _make_result(
            "exposed_files",
            "INCONCLUSIVE",
            f"All requests failed ({last_err or 'connection error'}).",
        )
    if suspicious:
        return _make_result("exposed_files", "SUSPICIOUS", evidence)
    return _make_result("exposed_files", "BASELINE", evidence)


@register("security_txt")
def check_security_txt(target: str):
    """GET /.well-known/security.txt and report presence/absence only (no body)."""
    allowed, reason = is_authorized(target)
    if not allowed:
        return _make_result("security_txt", "INCONCLUSIVE", reason)

    host = _extract_host(target)
    if not host:
        return _make_result("security_txt", "INCONCLUSIVE", "Could not parse hostname.")

    status_code, _, err = _get_status_and_content_type(host, SECURITY_TXT_PATH)
    if err is not None:
        return _make_result("security_txt", "INCONCLUSIVE", err)

    if status_code == 200:
        return _make_result(
            "security_txt",
            "BASELINE",
            f"{SECURITY_TXT_PATH}: present (HTTP 200)",
        )
    if status_code in (301, 302, 303, 307, 308):
        return _make_result(
            "security_txt",
            "BASELINE",
            f"{SECURITY_TXT_PATH}: redirected (HTTP {status_code}, not followed)",
        )
    return _make_result(
        "security_txt",
        "BASELINE",
        f"{SECURITY_TXT_PATH}: absent (HTTP {status_code})",
    )
