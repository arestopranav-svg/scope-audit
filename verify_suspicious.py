#!/usr/bin/env python3
"""Read-only schema verifier for suspicious Shopify REST GET endpoints.

Prints only endpoint, HTTP status, top-level keys, item count, and field names
of the first item. Never prints field values, tokens, store domains, or secrets.
"""

import sys

from audit import acquire_access_token, api_request, load_config, redact_text


def _describe_payload(parsed):
    """Return (top_keys, item_count_str, first_item_field_names) with no values."""
    if not isinstance(parsed, dict):
        return [], "n/a (non-object JSON)", []

    top_keys = sorted(str(k) for k in parsed.keys())
    counts = []
    first_fields = []

    for key in top_keys:
        val = parsed.get(key)
        if isinstance(val, list):
            counts.append(f"{key}={len(val)}")
            if not first_fields and val and isinstance(val[0], dict):
                first_fields = sorted(str(fk) for fk in val[0].keys())
        elif isinstance(val, dict):
            counts.append(f"{key}=1 object")
            if not first_fields:
                first_fields = sorted(str(fk) for fk in val.keys())
        else:
            counts.append(f"{key}=scalar")

    count_str = ", ".join(counts) if counts else "0"
    return top_keys, count_str, first_fields


def main():
    config = load_config()
    token = acquire_access_token(config)
    if not token:
        print("[ERROR] Could not acquire Shopify access token.")
        sys.exit(1)

    print("[OK] Token acquired (in memory only, not displayed).")
    ver = config["api_version"]
    endpoints = [
        f"/admin/api/{ver}/shop.json",
        f"/admin/api/{ver}/countries.json?limit=1",
        f"/admin/api/{ver}/policies.json",
        f"/admin/api/{ver}/webhooks.json?limit=1",
    ]

    for endpoint in endpoints:
        print("\n" + "-" * 60)
        print(f"Endpoint     : {endpoint}")
        try:
            status, parsed, err_msg = api_request(
                config=config,
                token=token,
                method="GET",
                endpoint=endpoint,
            )
            if status is None:
                safe_err = redact_text(err_msg or "Request failed.", config, token)
                print(f"HTTP status  : ERR ({safe_err})")
                continue

            top_keys, count_str, first_fields = _describe_payload(parsed)
            print(f"HTTP status  : {status}")
            print(f"Top-level keys: {top_keys}")
            print(f"Item count   : {count_str}")
            print(f"First item fields: {first_fields}")
        except Exception as exc:
            print(f"HTTP status  : ERR ({redact_text(exc, config, token)})")

    print("\n" + "-" * 60)
    print("[OK] Verification complete (no values or secrets printed).")


if __name__ == "__main__":
    main()
