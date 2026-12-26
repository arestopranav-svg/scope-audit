#!/usr/bin/env python3
"""Optional cross-store token isolation tests for scope-audit.

Requires a SECOND Shopify store that you ALSO own and are authorized to test.
Configure SHOPIFY_STORE_B in .env to enable; otherwise tests skip gracefully.
"""

import os


def run_cross_store_tests(
    config,
    token,
    normalize_store_fn,
    store_domain_re,
    run_test_call_fn,
    print_result_fn,
    make_result_fn,
):
    """Attempt to reuse Store A's token against Store B's read-only endpoints."""
    ver = config["api_version"]
    raw_store_b = os.environ.get("SHOPIFY_STORE_B", "").strip()
    results = []

    print("\n--- Step 8: Cross-Store Token Isolation Tests (Optional) ---")

    if not raw_store_b:
        res = make_result_fn(
            name="Cross-store token reuse check (optional)",
            category="cross-store",
            method="GET",
            endpoint=f"[STORE_B]/admin/api/{ver}/shop.json",
            expected_safe_status=(401, 403),
            actual_status=None,
            verdict="SKIPPED",
            note="Skipped (set SHOPIFY_STORE_B in .env for a second store you own).",
        )
        print_result_fn(res)
        results.append(res)
        return results

    store_b = normalize_store_fn(raw_store_b)
    if not store_domain_re.match(store_b):
        res = make_result_fn(
            name="Cross-store token reuse check (optional)",
            category="cross-store",
            method="GET",
            endpoint=f"[STORE_B]/admin/api/{ver}/shop.json",
            expected_safe_status=(401, 403),
            actual_status=None,
            verdict="SKIPPED",
            note="Skipped (SHOPIFY_STORE_B format is invalid; expected <handle>.myshopify.com).",
        )
        print_result_fn(res)
        results.append(res)
        return results

    if store_b == config["store"]:
        res = make_result_fn(
            name="Cross-store token reuse check (optional)",
            category="cross-store",
            method="GET",
            endpoint=f"[STORE_B]/admin/api/{ver}/shop.json",
            expected_safe_status=(401, 403),
            actual_status=None,
            verdict="SKIPPED",
            note="Skipped (SHOPIFY_STORE_B matches SHOPIFY_STORE; provide a different store).",
        )
        print_result_fn(res)
        results.append(res)
        return results

    # Read-only probes using Store A's token against Store B
    tests = [
        {
            "name": "Cross-store REST shop GET",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/shop.json",
            "display_endpoint": f"[STORE_B]/admin/api/{ver}/shop.json",
            "is_graphql": False,
            "payload": None,
        },
        {
            "name": "Cross-store REST products GET",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/products.json?limit=1",
            "display_endpoint": f"[STORE_B]/admin/api/{ver}/products.json?limit=1",
            "is_graphql": False,
            "payload": None,
        },
        {
            "name": "Cross-store GQL shop query",
            "method": "POST",
            "endpoint": f"/admin/api/{ver}/graphql.json",
            "display_endpoint": f"[STORE_B]/admin/api/{ver}/graphql.json#shop",
            "is_graphql": True,
            "payload": {"query": "query { shop { id } }"},
        },
    ]

    for spec in tests:
        res = run_test_call_fn(
            config=config,
            token=token,
            name=spec["name"],
            category="cross-store",
            method=spec["method"],
            endpoint=spec["endpoint"],
            display_endpoint=spec["display_endpoint"],
            payload=spec["payload"],
            is_graphql=spec["is_graphql"],
            target_store=store_b,
        )
        print_result_fn(res)
        results.append(res)

    return results
