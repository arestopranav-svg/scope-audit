#!/usr/bin/env python3
"""OAuth scope escalation & REST/GraphQL scope-parity tests for scope-audit."""


def _unexpected_scopes(granted, expected):
    """Return granted scopes not covered by expected (allowing write->read)."""
    expected_set = set(expected)
    implied_reads = {
        "read_" + s[len("write_"):]
        for s in expected_set
        if s.startswith("write_")
    }
    allowed = expected_set | implied_reads
    extra = sorted(set(granted) - allowed)
    implied_used = sorted((set(granted) & implied_reads) - expected_set)
    missing = sorted(expected_set - set(granted))
    return extra, implied_used, missing


def _evaluate_scope_set(
    name,
    method,
    endpoint,
    status,
    granted,
    expected,
    make_result_fn,
    peer_granted=None,
):
    """Compare granted scopes against EXPECTED_SCOPES and optional peer set."""
    if not expected:
        preview = ", ".join(granted) if granted else "none"
        return make_result_fn(
            name=name,
            category="scope-escalation",
            method=method,
            endpoint=endpoint,
            expected_safe_status=(200,),
            actual_status=status,
            verdict="SKIPPED",
            note=(
                f"EXPECTED_SCOPES is empty; cannot check escalation. "
                f"Granted ({len(granted)}): {preview}."
            ),
        )

    extra, implied_used, missing = _unexpected_scopes(granted, expected)
    parity_diff = False
    parity_note = ""
    if peer_granted is not None and set(granted) != set(peer_granted):
        parity_diff = True
        only_gql = sorted(set(granted) - set(peer_granted))
        only_rest = sorted(set(peer_granted) - set(granted))
        parity_note = (
            f" REST/GraphQL mismatch (only_gql={only_gql}, only_rest={only_rest})."
        )

    details = [f"Granted={len(granted)}", f"Expected={len(expected)}"]
    if implied_used:
        details.append(f"Implied read={', '.join(implied_used)}")
    if missing:
        details.append(f"Not granted={', '.join(missing)}")

    if extra or parity_diff:
        reason = []
        if extra:
            reason.append(f"Unexpected extra scope(s): {', '.join(extra)}.")
        if parity_note:
            reason.append(parity_note.strip())
        return make_result_fn(
            name=name,
            category="scope-escalation",
            method=method,
            endpoint=endpoint,
            expected_safe_status=(200,),
            actual_status=status,
            verdict="SUSPICIOUS",
            note=f"{' '.join(reason)} ({'; '.join(details)}).",
        )

    return make_result_fn(
        name=name,
        category="scope-escalation",
        method=method,
        endpoint=endpoint,
        expected_safe_status=(200,),
        actual_status=status,
        verdict="SAFE",
        note=f"No unexpected extra scopes granted. ({'; '.join(details)}).",
    )


def run_scope_escalation_tests(
    config,
    token,
    api_request_fn,
    print_result_fn,
    make_result_fn,
):
    """Compare token's actual granted scopes (REST & GraphQL) vs EXPECTED_SCOPES."""
    ver = config["api_version"]
    expected = config.get("expected_scopes", [])
    results = []

    print("\n--- Step 10: OAuth Scope Escalation Tests ---")

    # 1. REST /admin/oauth/access_scopes.json
    rest_endpoint = "/admin/oauth/access_scopes.json"
    rest_status, rest_parsed, rest_err = api_request_fn(
        config=config,
        token=token,
        method="GET",
        endpoint=rest_endpoint,
    )
    rest_granted = None
    if rest_status == 200 and isinstance(rest_parsed, dict):
        items = rest_parsed.get("access_scopes")
        if isinstance(items, list):
            rest_granted = sorted(
                {
                    str(item.get("handle", "")).strip()
                    for item in items
                    if isinstance(item, dict) and item.get("handle")
                }
            )

    if rest_granted is None:
        detail = rest_err or f"HTTP {rest_status}"
        rest_res = make_result_fn(
            name="REST granted scopes vs EXPECTED_SCOPES",
            category="scope-escalation",
            method="GET",
            endpoint=rest_endpoint,
            expected_safe_status=(200,),
            actual_status=rest_status,
            verdict="ERROR",
            note=f"Could not read access_scopes.json ({detail}).",
        )
    else:
        rest_res = _evaluate_scope_set(
            name="REST granted scopes vs EXPECTED_SCOPES",
            method="GET",
            endpoint=rest_endpoint,
            status=rest_status,
            granted=rest_granted,
            expected=expected,
            make_result_fn=make_result_fn,
        )
    print_result_fn(rest_res)
    results.append(rest_res)

    # 2. GraphQL currentAppInstallation.accessScopes (cross-checks REST)
    gql_endpoint = f"/admin/api/{ver}/graphql.json"
    gql_status, gql_parsed, gql_err = api_request_fn(
        config=config,
        token=token,
        method="POST",
        endpoint=gql_endpoint,
        payload={
            "query": "query { currentAppInstallation { accessScopes { handle } } }"
        },
    )
    gql_granted = None
    if gql_status == 200 and isinstance(gql_parsed, dict):
        data = gql_parsed.get("data")
        install = data.get("currentAppInstallation") if isinstance(data, dict) else None
        items = install.get("accessScopes") if isinstance(install, dict) else None
        if isinstance(items, list):
            gql_granted = sorted(
                {
                    str(item.get("handle", "")).strip()
                    for item in items
                    if isinstance(item, dict) and item.get("handle")
                }
            )

    if gql_granted is None:
        detail = gql_err or f"HTTP {gql_status}"
        gql_res = make_result_fn(
            name="GQL granted scopes vs EXPECTED_SCOPES",
            category="scope-escalation",
            method="POST",
            endpoint=f"{gql_endpoint}#accessScopes",
            expected_safe_status=(200,),
            actual_status=gql_status,
            verdict="ERROR",
            note=f"Could not read currentAppInstallation.accessScopes ({detail}).",
        )
    else:
        gql_res = _evaluate_scope_set(
            name="GQL granted scopes vs EXPECTED_SCOPES",
            method="POST",
            endpoint=f"{gql_endpoint}#accessScopes",
            status=gql_status,
            granted=gql_granted,
            expected=expected,
            make_result_fn=make_result_fn,
            peer_granted=rest_granted,
        )
    print_result_fn(gql_res)
    results.append(gql_res)

    return results
