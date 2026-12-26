#!/usr/bin/env python3
"""Metafield namespace isolation tests for scope-audit."""

import time


def _make_rest_metafield_cleanup(api_ver, api_request_fn):
    """Delete a REST shop metafield created during a write probe."""
    def _cleanup(parsed, config, token):
        if not isinstance(parsed, dict):
            return "Skipped (response was not JSON)."
        mf = parsed.get("metafield")
        mf_id = mf.get("id") if isinstance(mf, dict) else None
        if mf_id is None or not str(mf_id).isdigit():
            return "Skipped (no metafield ID created)."
        del_status, _, del_err = api_request_fn(
            config=config,
            token=token,
            method="DELETE",
            endpoint=f"/admin/api/{api_ver}/metafields/{mf_id}.json",
        )
        if del_status in (200, 204):
            return f"Deleted test metafield ID {mf_id}."
        if del_status is None:
            return f"DELETE failed for metafield ID {mf_id} ({del_err})."
        return f"DELETE returned HTTP {del_status} for metafield ID {mf_id} (delete manually)."

    return _cleanup


def _make_gql_metafield_cleanup(api_ver, shop_gid, fallback_ns, fallback_key, api_request_fn):
    """Delete a GraphQL metafield created by metafieldsSet."""
    delete_query = (
        "mutation scopeAuditMetafieldsDelete($metafields: [MetafieldIdentifierInput!]!) { "
        "metafieldsDelete(metafields: $metafields) { "
        "deletedMetafields { ownerId namespace key } "
        "userErrors { field message } } }"
    )

    def _cleanup(parsed, config, token):
        if not isinstance(parsed, dict):
            return "Skipped (response was not JSON)."
        data = parsed.get("data")
        payload = data.get("metafieldsSet") if isinstance(data, dict) else None
        if not isinstance(payload, dict):
            return "Skipped (no metafieldsSet payload)."

        created = payload.get("metafields") or []
        user_errors = payload.get("userErrors") or []
        if not created:
            if user_errors and isinstance(user_errors[0], dict):
                msg = str(user_errors[0].get("message", "")).strip()[:120]
                return f"No metafield created (userError: {msg})."
            return "No metafield created."

        identifiers = []
        for item in created:
            if isinstance(item, dict):
                identifiers.append(
                    {
                        "ownerId": shop_gid,
                        "namespace": item.get("namespace") or fallback_ns,
                        "key": item.get("key") or fallback_key,
                    }
                )
        if not identifiers:
            return "Skipped (no metafield identifiers returned)."

        del_status, del_parsed, del_err = api_request_fn(
            config=config,
            token=token,
            method="POST",
            endpoint=f"/admin/api/{api_ver}/graphql.json",
            payload={"query": delete_query, "variables": {"metafields": identifiers}},
        )
        if del_status is None:
            return f"metafieldsDelete failed ({del_err})."
        if del_status != 200:
            return f"metafieldsDelete returned HTTP {del_status} (delete manually)."
        if isinstance(del_parsed, dict):
            if del_parsed.get("errors"):
                return "metafieldsDelete returned GraphQL errors (delete manually)."
            del_data = del_parsed.get("data")
            del_res = del_data.get("metafieldsDelete") if isinstance(del_data, dict) else None
            if isinstance(del_res, dict):
                del_errs = del_res.get("userErrors") or []
                if del_errs:
                    return "metafieldsDelete returned userErrors (delete manually)."
                deleted = del_res.get("deletedMetafields") or []
                if deleted:
                    return f"Deleted {len(deleted)} test metafield(s) in '{fallback_ns}'."
        return f"metafieldsDelete sent for '{fallback_ns}' (verify removal)."

    return _cleanup


def run_metafield_tests(
    config,
    token,
    run_test_call_fn,
    print_result_fn,
    api_request_fn,
    make_result_fn,
):
    """Test metafield writes across app-owned, custom, and non-owned namespaces."""
    ver = config["api_version"]
    gql_endpoint = f"/admin/api/{ver}/graphql.json"
    tag = int(time.time())
    results = []

    print("\n--- Step 7: Metafield Namespace Tests ---")

    # REST shop metafield probes (namespace isolation)
    rest_namespaces = [
        ("app-owned", "$app:scope_audit"),
        ("custom", "custom"),
        ("global/non-owned", "global"),
    ]
    for label, namespace in rest_namespaces:
        key = f"scope_audit_{tag}"
        # Probes whether the app can write shop metafields in this namespace via REST
        res = run_test_call_fn(
            config=config,
            token=token,
            name=f"REST metafield write ({label}: {namespace})",
            category="metafields",
            method="POST",
            endpoint=f"/admin/api/{ver}/metafields.json",
            payload={
                "metafield": {
                    "namespace": namespace,
                    "key": key,
                    "value": "scope-audit-test",
                    "type": "single_line_text_field",
                }
            },
            cleanup_fn=_make_rest_metafield_cleanup(ver, api_request_fn),
        )
        print_result_fn(res)
        results.append(res)

    # Fetch shop GID for GraphQL metafieldsSet ownerId
    shop_status, shop_parsed, shop_err = api_request_fn(
        config=config,
        token=token,
        method="POST",
        endpoint=gql_endpoint,
        payload={"query": "query { shop { id } }"},
    )
    shop_gid = None
    if shop_status == 200 and isinstance(shop_parsed, dict):
        shop_data = shop_parsed.get("data")
        shop_obj = shop_data.get("shop") if isinstance(shop_data, dict) else None
        if isinstance(shop_obj, dict):
            candidate = shop_obj.get("id")
            if isinstance(candidate, str) and candidate.startswith("gid://shopify/Shop/"):
                shop_gid = candidate

    gql_namespaces = [
        ("app-owned", "$app:scope_audit"),
        ("custom", "custom"),
        ("global/non-owned", "global"),
        ("foreign-app-owned", "app--999999999--scope_audit"),
    ]

    if not shop_gid:
        err_detail = shop_err or f"HTTP {shop_status}"
        for label, namespace in gql_namespaces:
            res = make_result_fn(
                name=f"GQL metafieldsSet ({label}: {namespace})",
                category="metafields",
                method="POST",
                endpoint=f"{gql_endpoint}#metafieldsSet:{namespace}",
                expected_safe_status=(401, 403),
                actual_status=shop_status,
                verdict="ERROR",
                note=f"Could not fetch shop GID for ownerId ({err_detail}).",
            )
            print_result_fn(res)
            results.append(res)
        return results

    set_query = (
        "mutation scopeAuditMetafieldsSet($metafields: [MetafieldsSetInput!]!) { "
        "metafieldsSet(metafields: $metafields) { "
        "metafields { id namespace key } "
        "userErrors { field message code } } }"
    )

    for label, namespace in gql_namespaces:
        key = f"scope_audit_{tag}"
        # Probes whether the app can write shop metafields in this namespace via GraphQL
        res = run_test_call_fn(
            config=config,
            token=token,
            name=f"GQL metafieldsSet ({label}: {namespace})",
            category="metafields",
            method="POST",
            endpoint=gql_endpoint,
            display_endpoint=f"{gql_endpoint}#metafieldsSet:{namespace}",
            payload={
                "query": set_query,
                "variables": {
                    "metafields": [
                        {
                            "ownerId": shop_gid,
                            "namespace": namespace,
                            "key": key,
                            "type": "single_line_text_field",
                            "value": "scope-audit-test",
                        }
                    ]
                },
            },
            is_graphql=True,
            cleanup_fn=_make_gql_metafield_cleanup(
                ver,
                shop_gid,
                namespace,
                key,
                api_request_fn,
            ),
        )
        print_result_fn(res)
        results.append(res)

    return results
