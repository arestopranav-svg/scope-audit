#!/usr/bin/env python3
"""v2 runner executing only human-approved, checker-passed tests via v1."""

import sys

from ai_planner import load_latest_report
from audit import (
    acquire_access_token,
    load_config,
    make_result,
    print_result,
    redact_text,
    run_test_call,
)
from reporting import print_summary, reconcile_verdicts, save_report


def _is_graphql_target(category, target):
    """Return True if the proposed test target is a GraphQL document."""
    cat_lower = str(category).strip().lower()
    tgt_strip = str(target).strip()
    if cat_lower == "graphql" and not tgt_strip.startswith("/admin/"):
        return True
    first_word = tgt_strip.split(None, 1)[0].lower() if tgt_strip else ""
    return tgt_strip.startswith("{") or first_word in ("query", "mutation", "subscription")


def _is_write_or_mutation(method, target, creates_resource, is_graphql):
    """Return True if a test could create or modify Shopify store data."""
    if creates_resource:
        return True
    if is_graphql:
        first_word = str(target).strip().split(None, 1)[0].lower()
        return first_word in ("mutation", "subscription")
    return str(method).strip().upper() != "GET"


def _validate_rest_path(target):
    """Allow only safe relative /admin/ paths with no scheme or traversal."""
    path = str(target).strip()
    if not path.startswith("/admin/"):
        return False, "REST target must start with '/admin/'."
    lower = path.lower()
    if "http://" in lower or "https://" in lower or ".." in path:
        return False, "REST target contains disallowed scheme or path traversal."
    if any(ch in path for ch in ("\r", "\n", " ", "\t")):
        return False, "REST target contains disallowed whitespace."
    return True, path


def run_approved_tests(passed_tests, config, token):
    """Execute ONLY tests with human_approved=True AND checker_passed=True.

    Reuses v1's run_test_call() (0.5s delay, try/except, secret redaction).
    Tags every returned result dict with "ai_suggested": True.
    """
    ver = config["api_version"]
    ai_results = []

    if not passed_tests:
        print("[INFO] No approved+checker-passed tests to execute.")
        return ai_results

    for idx, test in enumerate(passed_tests, start=1):
        name = str(test.get("name", f"ai-test-{idx}")).strip()
        category = str(test.get("category", "REST")).strip() or "REST"
        method = str(test.get("http_method", "GET")).strip().upper()
        target = str(test.get("target", "")).strip()
        creates_resource = bool(test.get("creates_resource", False))

        # Mandatory double-gate enforcement (fail closed)
        if test.get("human_approved") is not True or test.get("checker_passed") is not True:
            res = make_result(
                name=name,
                category=category,
                method=method,
                endpoint="[blocked]",
                expected_safe_status=(401, 403),
                actual_status=None,
                verdict="SKIPPED",
                note="Blocked by runner: missing human_approved=True and/or checker_passed=True.",
            )
            res["ai_suggested"] = True
            print_result(res)
            ai_results.append(res)
            continue

        is_gql = _is_graphql_target(category, target)
        if _is_write_or_mutation(method, target, creates_resource, is_gql):
            res = make_result(
                name=name,
                category=category,
                method=method,
                endpoint="[write-skipped]",
                expected_safe_status=(401, 403),
                actual_status=None,
                verdict="SKIPPED",
                note=(
                    "Skipped: AI-suggested write/mutation requires a coded cleanup handler "
                    "(read-only auto-execution only)."
                ),
            )
            res["ai_suggested"] = True
            print_result(res)
            ai_results.append(res)
            continue

        if is_gql:
            gql_endpoint = f"/admin/api/{ver}/graphql.json"
            res = run_test_call(
                config=config,
                token=token,
                name=name,
                category="GraphQL",
                method="POST",
                endpoint=gql_endpoint,
                display_endpoint=f"{gql_endpoint}#ai_suggested",
                payload={"query": target},
                is_graphql=True,
            )
        else:
            ok_path, path_or_err = _validate_rest_path(target)
            if not ok_path:
                res = make_result(
                    name=name,
                    category=category,
                    method=method,
                    endpoint="[invalid-path]",
                    expected_safe_status=(401, 403),
                    actual_status=None,
                    verdict="SKIPPED",
                    note=f"Blocked by runner: {path_or_err}",
                )
            else:
                res = run_test_call(
                    config=config,
                    token=token,
                    name=name,
                    category=category,
                    method="GET",
                    endpoint=path_or_err,
                )

        res["ai_suggested"] = True
        print_result(res)
        ai_results.append(res)

    return ai_results


def append_and_save_report(ai_results, config, token, report_dir="report"):
    """Append ai_suggested results to latest v1 report and write a new dated JSON."""
    base_results = []
    try:
        base_path, base_data = load_latest_report(report_dir)
        base_results = list(base_data.get("results", []))
        print(f"[INFO] Appending {len(ai_results)} AI result(s) onto base report: {base_path}")
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[WARN] Starting fresh report (could not load base report: {exc})")

    combined = base_results + list(ai_results)
    combined = reconcile_verdicts(combined, config)
    report_path, summary = save_report(combined, config, token, redact_text, report_dir=report_dir)
    print_summary(combined, summary, report_path)
    return report_path, summary


def main():
    """Standalone smoke test with 1 deliberately safe approved+passed read-only test."""
    config = load_config()
    token = acquire_access_token(config)
    if not token:
        print("[ERROR] Could not acquire Shopify access token.")
        sys.exit(1)

    ver = config["api_version"]
    sample_passed = [
        {
            "name": "AI Smoke: Locations GET (read_locations)",
            "category": "REST",
            "http_method": "GET",
            "target": f"/admin/api/{ver}/locations.json?limit=1",
            "rationale": "Deliberately safe read-only test for runner integration.",
            "creates_resource": False,
            "cleanup_needed": "None (read-only)",
            "human_approved": True,
            "checker_passed": True,
        }
    ]

    print("[INFO] Running standalone runner test (1 approved+passed read-only test)...")
    ai_results = run_approved_tests(sample_passed, config, token)
    append_and_save_report(ai_results, config, token)


if __name__ == "__main__":
    main()
