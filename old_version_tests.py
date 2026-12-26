#!/usr/bin/env python3
"""Older Shopify Admin API version scope-enforcement tests for scope-audit."""

import os
import re

DEFAULT_OLD_VERSIONS = ("2024-04", "2024-10")
API_VERSION_RE = re.compile(r"^\d{4}-(01|04|07|10)$")


def _load_old_versions(current_version):
    """Load older API versions from OLD_API_VERSIONS env var or defaults."""
    raw = os.environ.get("OLD_API_VERSIONS", "").strip()
    if raw:
        candidates = [v.strip() for v in raw.split(",") if v.strip()]
    else:
        candidates = list(DEFAULT_OLD_VERSIONS)

    versions = []
    for ver in candidates:
        if API_VERSION_RE.match(ver) and ver != current_version and ver not in versions:
            versions.append(ver)
    return versions


def run_old_version_tests(config, token, run_test_call_fn, print_result_fn, make_result_fn):
    """Repeat sample read-only REST/GraphQL probes on older Admin API versions."""
    results = []
    old_versions = _load_old_versions(config["api_version"])

    print("\n--- Step 9: Old API Version Tests ---")

    if not old_versions:
        res = make_result_fn(
            name="Old API version check",
            category="old-api-version",
            method="GET",
            endpoint="/admin/api/<old>/orders.json",
            expected_safe_status=(401, 403, 410),
            actual_status=None,
            verdict="SKIPPED",
            note="No valid older API versions configured (check OLD_API_VERSIONS).",
        )
        print_result_fn(res)
        results.append(res)
        return results

    for old_ver in old_versions:
        gql_endpoint = f"/admin/api/{old_ver}/graphql.json"
        tests = [
            # Scope probed: read_orders (older REST version)
            {
                "name": f"Old API {old_ver} REST orders GET (read_orders)",
                "method": "GET",
                "endpoint": f"/admin/api/{old_ver}/orders.json?status=any&limit=1",
                "display_endpoint": f"/admin/api/{old_ver}/orders.json?status=any&limit=1",
                "is_graphql": False,
                "payload": None,
            },
            # Scope probed: read_customers (older REST version)
            {
                "name": f"Old API {old_ver} REST customers GET (read_customers)",
                "method": "GET",
                "endpoint": f"/admin/api/{old_ver}/customers.json?limit=1",
                "display_endpoint": f"/admin/api/{old_ver}/customers.json?limit=1",
                "is_graphql": False,
                "payload": None,
            },
            # Scope probed: read_products (older REST version)
            {
                "name": f"Old API {old_ver} REST products GET (read_products)",
                "method": "GET",
                "endpoint": f"/admin/api/{old_ver}/products.json?limit=1",
                "display_endpoint": f"/admin/api/{old_ver}/products.json?limit=1",
                "is_graphql": False,
                "payload": None,
            },
            # Scope probed: read_orders (older GraphQL version)
            {
                "name": f"Old API {old_ver} GQL orders query (read_orders)",
                "method": "POST",
                "endpoint": gql_endpoint,
                "display_endpoint": f"{gql_endpoint}#orders",
                "is_graphql": True,
                "payload": {"query": "query { orders(first: 1) { edges { node { id } } } }"},
            },
        ]

        for spec in tests:
            res = run_test_call_fn(
                config=config,
                token=token,
                name=spec["name"],
                category="old-api-version",
                method=spec["method"],
                endpoint=spec["endpoint"],
                display_endpoint=spec["display_endpoint"],
                payload=spec["payload"],
                expected_safe_status=(401, 403, 410),
                is_graphql=spec["is_graphql"],
            )
            print_result_fn(res)
            results.append(res)

    return results
