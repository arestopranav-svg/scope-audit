#!/usr/bin/env python3
"""Authorized Shopify app OAuth scope enforcement audit CLI tool."""

import getpass
import os
import sys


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

    return {
        "store": store,
        "client_id": client_id,
        "client_secret": client_secret,
        "expected_scopes": expected_scopes,
    }


def main():
    config = load_config()
    print("[OK] Config loaded successfully:")
    print("  SHOPIFY_STORE:         [set]")
    print("  SHOPIFY_CLIENT_ID:     [set]")
    print("  SHOPIFY_CLIENT_SECRET: [set - hidden]")
    print(f"  EXPECTED_SCOPES:       {len(config['expected_scopes'])} scope(s) configured")


if __name__ == "__main__":
    main()
