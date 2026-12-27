#!/usr/bin/env python3
"""v2 runner executing only human-approved, checker-passed tests via v1."""

import re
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

_GQL_COMMENT_RE = re.compile(r"(?m)^\s*#.*$")
_GQL_OP_DEF_RE = re.compile(r"(?m)^\s*(query|mutation|subscription)\b", re.IGNORECASE)
_GQL_WRITE_OP_RE = re.compile(r"(?m)^\s*(mutation|subscription)\b", re.IGNORECASE)


def _strip_gql_comments(text):
    """Strip GraphQL # comment lines and surrounding whitespace."""
    return _GQL_COMMENT_RE.sub("", str(text or "")).strip()


def _extract_gql_document(category, target):
    """Return GraphQL query document if target represents GraphQL, else None."""
    cat_lower = str(category).strip().lower()
    raw = str(target or "").strip()
    if not raw:
        return None

    # Handle case where planner prefixed a /graphql.json path before the query body
    if "/graphql.json" in raw.lower() and "{" in raw:
        raw = raw[raw.find("{"):] if raw.lstrip().startswith("{") else raw.split(" ", 1)[-1].strip()
        if not raw.startswith("{") and not _GQL_OP_DEF_RE.match(_strip_gql_comments(raw)):
            idx = raw.find("query")
            mut_idx = raw.find("mutation")
            if idx != -1 and (mut_idx == -1 or idx < mut_idx):
                raw = raw[idx:]
            elif mut_idx != -1:
                raw = raw[mut_idx:]

    cleaned = _strip_gql_comments(raw)
    if cleaned.startswith("{") or _GQL_OP_DEF_RE.match(cleaned):
        return cleaned

    if cat_lower == "graphql" and not raw.startswith("/admin/"):
        return cleaned
    return None


def _is_gql_mutation_or_subscription(doc):
    """Return True if a GraphQL document contains any mutation or subscription."""
    cleaned = _strip_gql_comments(doc)
    if _GQL_WRITE_OP_RE.search(cleaned):
        return True
    if cleaned.startswith("{"):
        return False
    # Check case-insensitive prefix (handles 'mutation{...}' with no space)
    first_alpha = re.match(r"^[a-zA-Z]+", cleaned)
    if first_alpha and first_alpha.group(0).lower() in ("mutation", "subscription"):
        return True
    # Only allow anonymous '{...}' or explicit 'query' documents to execute
    if first_alpha and first_alpha.group(0).lower() == "query":
        return False
    # Ambiguous/unrecognized GraphQL text -> fail closed
    return True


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

        gql_doc = _extract_gql_document(category, target)
        if gql_doc is not None:
            # Classify strictly by GraphQL operation (HTTP method is always POST for GraphQL)
            if _is_gql_mutation_or_subscription(gql_doc):
                res = make_result(
                    name=name,
                    category="GraphQL",
                    method="POST",
                    endpoint="[write-skipped]",
                    expected_safe_status=(401, 403),
                    actual_status=None,
                    verdict="SKIPPED",
                    note=(
                        "Skipped: GraphQL mutation/subscription requires a coded cleanup handler "
                        "(read-only query auto-execution only)."
                    ),
                )
            else:
                gql_endpoint = f"/admin/api/{ver}/graphql.json"
                res = run_test_call(
                    config=config,
                    token=token,
                    name=name,
                    category="GraphQL",
                    method="POST",
                    endpoint=gql_endpoint,
                    display_endpoint=f"{gql_endpoint}#ai_suggested",
                    payload={"query": gql_doc},
                    is_graphql=True,
                )
        elif "/graphql.json" in target.lower():
            res = make_result(
                name=name,
                category="GraphQL",
                method="POST",
                endpoint=target,
                expected_safe_status=(401, 403),
                actual_status=None,
                verdict="SKIPPED",
                note="Skipped: GraphQL target is missing a query document body.",
            )
        elif creates_resource or method != "GET":
            res = make_result(
                name=name,
                category=category,
                method=method,
                endpoint="[write-skipped]",
                expected_safe_status=(401, 403),
                actual_status=None,
                verdict="SKIPPED",
                note=(
                    "Skipped: AI-suggested write request requires a coded cleanup handler "
                    "(read-only GET auto-execution only)."
                ),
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
                if res.get("actual_status") == 404 and res.get("verdict") == "SUSPICIOUS":
                    res["verdict"] = "INCONCLUSIVE"
                    res["note"] = (
                        "HTTP 404 on GET returned no data "
                        "(endpoint unavailable, deprecated, or invalid path)."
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
            "name": "AI Smoke: Collections GQL query (read_products)",
            "category": "GraphQL",
            "http_method": "POST",
            "target": "query { collections(first: 1) { edges { node { id } } } }",
            "rationale": "Verify GraphQL read query runs even with HTTP method POST.",
            "creates_resource": False,
            "cleanup_needed": "None (read-only)",
            "human_approved": True,
            "checker_passed": True,
        }
    ]

    print("[INFO] Running standalone runner test (1 GQL read query)...")
    ai_results = run_approved_tests(sample_passed, config, token)
    append_and_save_report(ai_results, config, token)


if __name__ == "__main__":
    main()
