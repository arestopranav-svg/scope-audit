#!/usr/bin/env python3
"""Authorized Shopify app OAuth scope enforcement audit CLI tool."""

import getpass
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_DELAY_SECONDS = 0.5
HTTP_TIMEOUT_SECONDS = 15
USER_AGENT = "scope-audit/1.0"
STORE_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.myshopify\.com$")

_last_api_call_ts = 0.0


def wait_rate_limit():
    """Enforce a minimum delay between API calls to reduce 429 errors."""
    global _last_api_call_ts
    now = time.monotonic()
    elapsed = now - _last_api_call_ts
    if _last_api_call_ts > 0.0 and elapsed < API_DELAY_SECONDS:
        time.sleep(API_DELAY_SECONDS - elapsed)
    _last_api_call_ts = time.monotonic()


def redact_text(text, config, token=None):
    """Strip store name, credentials, and token values from log messages."""
    safe = str(text)
    sensitive = [
        config.get("store", ""),
        config.get("store", "").replace(".myshopify.com", ""),
        config.get("client_id", ""),
        config.get("client_secret", ""),
        token or "",
    ]
    for item in sorted({s for s in sensitive if s}, key=len, reverse=True):
        safe = safe.replace(item, "[REDACTED]")
    return safe


def load_dotenv(path=".env"):
    """Load key=value pairs from a local .env file using stdlib only."""
    if not os.path.isfile(path):
        return False

    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if (
                    len(value) >= 2
                    and value[0] == value[-1]
                    and value[0] in ("'", '"')
                ):
                    value = value[1:-1]
                if key:
                    os.environ.setdefault(key, value)
    except OSError as exc:
        print(f"[ERROR] Failed to read {path}: {exc}")
        return False

    return True


def normalize_store(raw_store):
    """Normalize store input into '<handle>.myshopify.com'."""
    store = raw_store.strip().lower()
    for prefix in ("https://", "http://"):
        if store.startswith(prefix):
            store = store[len(prefix):]
    store = store.split("/", 1)[0].strip()
    if not store:
        return ""
    if store.endswith(".myshopify.com"):
        return store
    return f"{store}.myshopify.com"


def parse_scopes(raw_scopes):
    """Parse comma-separated OAuth scopes into a sorted unique list."""
    return sorted({s.strip() for s in raw_scopes.split(",") if s.strip()})


def load_config():
    """Load Shopify credentials and expected scopes from .env or prompts."""
    env_found = load_dotenv(".env")
    if env_found:
        print("[INFO] Loaded environment values from .env")
    else:
        print("[INFO] No .env file found; falling back to interactive input")

    try:
        store = normalize_store(os.environ.get("SHOPIFY_STORE", ""))
        if not store:
            store = normalize_store(
                input("Enter SHOPIFY_STORE (e.g. your-store.myshopify.com): ")
            )

        client_id = os.environ.get("SHOPIFY_CLIENT_ID", "").strip()
        if not client_id:
            client_id = input("Enter SHOPIFY_CLIENT_ID: ").strip()

        client_secret = os.environ.get("SHOPIFY_CLIENT_SECRET", "").strip()
        if not client_secret:
            client_secret = getpass.getpass(
                "Enter SHOPIFY_CLIENT_SECRET (hidden): "
            ).strip()

        raw_scopes = os.environ.get("EXPECTED_SCOPES", "").strip()
        if not raw_scopes and not env_found:
            raw_scopes = input(
                "Enter EXPECTED_SCOPES (comma-separated, optional): "
            ).strip()
        expected_scopes = parse_scopes(raw_scopes)
    except (EOFError, KeyboardInterrupt):
        print("\n[INFO] Input cancelled.")
        sys.exit(1)

    missing = []
    if not store:
        missing.append("SHOPIFY_STORE")
    if not client_id:
        missing.append("SHOPIFY_CLIENT_ID")
    if not client_secret:
        missing.append("SHOPIFY_CLIENT_SECRET")

    if missing:
        print(f"[ERROR] Missing required config: {', '.join(missing)}")
        sys.exit(1)

    if not STORE_DOMAIN_RE.match(store):
        print("[ERROR] SHOPIFY_STORE format is invalid (expected <handle>.myshopify.com).")
        sys.exit(1)

    return {
        "store": store,
        "client_id": client_id,
        "client_secret": client_secret,
        "expected_scopes": expected_scopes,
    }


def acquire_access_token(config):
    """Request an Admin API access token via OAuth client_credentials grant."""
    store = config["store"]
    if not STORE_DOMAIN_RE.match(store):
        print("[ERROR] Invalid store domain; refusing token request.")
        return None

    url = f"https://{store}/admin/oauth/access_token"
    payload = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": config["client_id"],
            "client_secret": config["client_secret"],
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )

    wait_rate_limit()
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_hint = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed_err = json.loads(err_body)
            if isinstance(parsed_err, dict):
                code = parsed_err.get("error") or ""
                if code:
                    err_hint = f" ({redact_text(code, config)})"
        except Exception:
            err_hint = ""
        print(f"[ERROR] Token request failed with HTTP {exc.code}{err_hint}.")
        return None
    except urllib.error.URLError as exc:
        reason = redact_text(exc.reason, config)
        print(f"[ERROR] Network error during token request: {reason}")
        return None
    except Exception as exc:
        print(f"[ERROR] Unexpected error during token request: {redact_text(exc, config)}")
        return None

    if status != 200:
        print(f"[ERROR] Token request returned unexpected HTTP {status}.")
        return None

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        print("[ERROR] Token endpoint returned invalid JSON.")
        return None

    token = data.get("access_token") if isinstance(data, dict) else None
    if not token or not isinstance(token, str):
        print("[ERROR] Token response did not contain a valid access token.")
        return None

    return token


def main():
    config = load_config()
    print("[OK] Config loaded successfully:")
    print("  SHOPIFY_STORE:         [set]")
    print("  SHOPIFY_CLIENT_ID:     [set]")
    print("  SHOPIFY_CLIENT_SECRET: [set - hidden]")
    print(f"  EXPECTED_SCOPES:       {len(config['expected_scopes'])} scope(s) configured")

    print("[INFO] Requesting access token...")
    token = acquire_access_token(config)
    if not token:
        print("[ERROR] Could not acquire access token. Check your store, app install, and credentials.")
        sys.exit(1)

    print("[OK] Token acquired (stored in memory only; never printed or saved).")


if __name__ == "__main__":
    main()
