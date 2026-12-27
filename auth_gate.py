#!/usr/bin/env python3
"""Central authorization gate for all v3 web-audit checks.

Every v3 check module MUST call is_authorized(target) before making any
network request. Reuses v1's load_dotenv() without duplicating parsing logic.
"""

import os
import re
import urllib.parse

from audit import load_dotenv

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_ENV_SAFE_RE = re.compile(r"[^A-Z0-9]+")


def _normalize_target(target):
    """Strip scheme, path, query, port, and trailing slash -> lowercase hostname."""
    raw = str(target or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return ""
    if parsed.username or parsed.password or "@" in raw:
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or ".." in host or "." not in host:
        return ""
    if not _HOST_RE.match(host):
        return ""
    return host


def _domain_to_auth_env_key(domain):
    """Convert 'my-store.example.com' -> 'AUTHORIZED_MY_STORE_EXAMPLE_COM'."""
    normalized = _ENV_SAFE_RE.sub("_", domain.upper()).strip("_")
    return f"AUTHORIZED_{normalized}"


def is_authorized(target: str):
    """Verify target is BOTH in TARGETS_ALLOWLIST AND flagged AUTHORIZED_<DOMAIN>=yes.

    Returns (True, "ok") only when both checks pass; otherwise (False, reason).
    """
    load_dotenv(".env")

    domain = _normalize_target(target)
    if not domain:
        return False, f"Invalid or empty target: '{str(target or '').strip()}'"

    raw_allowlist = os.environ.get("TARGETS_ALLOWLIST", "").strip()
    if not raw_allowlist:
        return False, "TARGETS_ALLOWLIST is missing or empty in .env."

    allowlist = {
        _normalize_target(entry)
        for entry in raw_allowlist.split(",")
        if entry.strip()
    }
    allowlist.discard("")

    if domain not in allowlist:
        return False, f"Target '{domain}' is not in TARGETS_ALLOWLIST."

    flag_key = _domain_to_auth_env_key(domain)
    flag_val = os.environ.get(flag_key, "").strip().lower()
    if flag_val != "yes":
        return False, f"Target '{domain}' requires {flag_key}=yes in .env."

    return True, "ok"
