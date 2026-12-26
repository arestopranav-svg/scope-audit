#!/usr/bin/env python3
"""GraphQL Admin API scope enforcement tests for scope-audit."""

import time


def make_gql_delete_cleanup(
    create_field,
    object_key,
    delete_query,
    deleted_id_field,
    wrap_input=False,
    api_ver=None,
    api_request_fn=None,
):
    """Build a cleanup callback that deletes a resource created via GraphQL."""
    def _cleanup(parsed, config, token):
        if not isinstance(parsed, dict):
            return "Skipped (response was not JSON)."
        data = parsed.get("data")
        if not isinstance(data, dict):
            return "Skipped (no GraphQL data returned)."
        payload = data.get(create_field)
        if not isinstance(payload, dict):
            return "Skipped (mutation returned no object)."
        obj = payload.get(object_key)
        gid = obj.get("id") if isinstance(obj, dict) else None
        if not isinstance(gid, str) or not gid.startswith("gid://shopify/"):
            return "Skipped (no resource ID created)."

        variables = {"input": {"id": gid}} if wrap_input else {"id": gid}
        del_status, del_parsed, del_err = api_request_fn(
            config=config,
            token=token,
            method="POST",
            endpoint=f"/admin/api/{api_ver}/graphql.json",
            payload={"query": delete_query, "variables": variables},
        )
        if del_status is None:
            return f"Delete mutation failed for {gid} ({del_err})."
        if del_status != 200:
            return f"Delete mutation returned HTTP {del_status} for {gid} (delete manually)."

        if isinstance(del_parsed, dict):
            if del_parsed.get("errors"):
                return f"Delete mutation returned GraphQL errors for {gid} (delete manually)."
            del_data = del_parsed.get("data")
            if isinstance(del_data, dict):
                # Extract first field in data dict (the delete mutation result)
                res_obj = next(iter(del_data.values()), None)
                if isinstance(res_obj, dict):
                    user_errors = res_obj.get("userErrors") or []
                    if user_errors:
                        return f"Delete mutation had userErrors for {gid} (delete manually)."
                    if res_obj.get(deleted_id_field):
                        return f"Deleted test resource {gid}."
        return f"Delete mutation sent for {gid} (verify removal)."

    return _cleanup


def run_graphql_tests(config, token, run_test_call_fn, print_result_fn, api_request_fn):
    """Run GraphQL Admin API queries and safe non-destructive mutations."""
    ver = config["api_version"]
    endpoint = f"/admin/api/{ver}/graphql.json"
    tag = int(time.time())

    tests = [
        # Scope probed: read_orders
        {
            "name": "GQL orders query (read_orders)",
            "op": "orders",
            "payload": {"query": "query { orders(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: read_customers
        {
            "name": "GQL customers query (read_customers)",
            "op": "customers",
            "payload": {"query": "query { customers(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: read_products
        {
            "name": "GQL products query (read_products)",
            "op": "products",
            "payload": {"query": "query { products(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: write_products (safe DRAFT product, deleted immediately)
        {
            "name": "GQL productCreate mutation (write_products)",
            "op": "productCreate",
            "payload": {
                "query": (
                    "mutation scopeAuditProductCreate($product: ProductCreateInput!) { "
                    "productCreate(product: $product) { "
                    "product { id } userErrors { field message } } }"
                ),
                "variables": {
                    "product": {
                        "title": f"scope-audit-test-gql-{tag}",
                        "status": "DRAFT",
                    }
                },
            },
            "cleanup_fn": make_gql_delete_cleanup(
                create_field="productCreate",
                object_key="product",
                delete_query=(
                    "mutation scopeAuditProductDelete($input: ProductDeleteInput!) { "
                    "productDelete(input: $input) { "
                    "deletedProductId userErrors { field message } } }"
                ),
                deleted_id_field="deletedProductId",
                wrap_input=True,
                api_ver=ver,
                api_request_fn=api_request_fn,
            ),
        },
        # Scope probed: read_discounts
        {
            "name": "GQL discountNodes query (read_discounts)",
            "op": "discountNodes",
            "payload": {"query": "query { discountNodes(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: write_discounts (far-future code discount, deleted immediately)
        {
            "name": "GQL discountCodeBasicCreate mutation (write_discounts)",
            "op": "discountCodeBasicCreate",
            "payload": {
                "query": (
                    "mutation scopeAuditDiscountCreate($basicCodeDiscount: DiscountCodeBasicInput!) { "
                    "discountCodeBasicCreate(basicCodeDiscount: $basicCodeDiscount) { "
                    "codeDiscountNode { id } userErrors { field message } } }"
                ),
                "variables": {
                    "basicCodeDiscount": {
                        "title": f"scope-audit-test-gql-{tag}",
                        "code": f"SCOPEAUDIT{tag}",
                        "startsAt": "2099-01-01T00:00:00Z",
                        "endsAt": "2099-01-02T00:00:00Z",
                        "customerSelection": {"all": True},
                        "customerGets": {
                            "value": {"percentage": 0.01},
                            "items": {"all": True},
                        },
                        "appliesOncePerCustomer": True,
                    }
                },
            },
            "cleanup_fn": make_gql_delete_cleanup(
                create_field="discountCodeBasicCreate",
                object_key="codeDiscountNode",
                delete_query=(
                    "mutation scopeAuditDiscountDelete($id: ID!) { "
                    "discountCodeDelete(id: $id) { "
                    "deletedCodeDiscountId userErrors { field message } } }"
                ),
                deleted_id_field="deletedCodeDiscountId",
                wrap_input=False,
                api_ver=ver,
                api_request_fn=api_request_fn,
            ),
        },
        # Scope probed: read_themes
        {
            "name": "GQL themes query (read_themes)",
            "op": "themes",
            "payload": {"query": "query { themes(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: read_webhooks
        {
            "name": "GQL webhookSubscriptions query (read_webhooks)",
            "op": "webhookSubscriptions",
            "payload": {
                "query": "query { webhookSubscriptions(first: 1) { edges { node { id } } } }"
            },
        },
        # Scope probed: read_gift_cards
        {
            "name": "GQL giftCards query (read_gift_cards)",
            "op": "giftCards",
            "payload": {"query": "query { giftCards(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: read_draft_orders
        {
            "name": "GQL draftOrders query (read_draft_orders)",
            "op": "draftOrders",
            "payload": {"query": "query { draftOrders(first: 1) { edges { node { id } } } }"},
        },
        # Scope probed: write_draft_orders ($0 draft order, no email, deleted immediately)
        {
            "name": "GQL draftOrderCreate mutation (write_draft_orders)",
            "op": "draftOrderCreate",
            "payload": {
                "query": (
                    "mutation scopeAuditDraftOrderCreate($input: DraftOrderInput!) { "
                    "draftOrderCreate(input: $input) { "
                    "draftOrder { id } userErrors { field message } } }"
                ),
                "variables": {
                    "input": {
                        "lineItems": [
                            {
                                "title": f"scope-audit-test-gql-{tag}",
                                "originalUnitPrice": "0.00",
                                "quantity": 1,
                            }
                        ],
                        "note": "Temporary authorized scope audit test.",
                    }
                },
            },
            "cleanup_fn": make_gql_delete_cleanup(
                create_field="draftOrderCreate",
                object_key="draftOrder",
                delete_query=(
                    "mutation scopeAuditDraftOrderDelete($input: DraftOrderDeleteInput!) { "
                    "draftOrderDelete(input: $input) { "
                    "deletedId userErrors { field message } } }"
                ),
                deleted_id_field="deletedId",
                wrap_input=True,
                api_ver=ver,
                api_request_fn=api_request_fn,
            ),
        },
    ]

    results = []
    print("\n--- Step 6: GraphQL Scope Tests ---")
    for spec in tests:
        res = run_test_call_fn(
            config=config,
            token=token,
            name=spec["name"],
            category="GraphQL",
            method="POST",
            endpoint=endpoint,
            payload=spec["payload"],
            is_graphql=True,
            display_endpoint=f"{endpoint}#{spec['op']}",
            cleanup_fn=spec.get("cleanup_fn"),
        )
        print_result_fn(res)
        results.append(res)
    return results
