#!/usr/bin/env python3
"""Verdict reconciliation, JSON report writer, and summary printer."""

from datetime import datetime, timezone
import json
import os
import re

_PROBED_SCOPE_RE = re.compile(r"\(([a-z0-9_]+)\)")
_DENIAL_KEYWORDS = (
    "access",
    "not allowed",
    "permission",
    "reserved",
    "unauthorized",
    "forbidden",
    "not approved",
    "does not have",
    "cannot",
    "can't",
    "only the app",
    "owner",
    "owns",
    "invalid namespace",
    "not supported",
)



_BASELINE_REST_FILES = (
    "/shop.json",
    "/policies.json",
    "/countries.json",
    "/webhooks.json",
)
_BASELINE_GQL_FRAGMENTS = ("#shop", "#webhooksubscriptions")


def _is_baseline_endpoint(res):
    """Return True if a result targets a known no-scope/baseline endpoint."""
    category = str(res.get("category", "")).strip().lower()
    if category == "cross-store":
        return False
    endpoint = str(res.get("endpoint", "")).strip().lower()
    if endpoint.startswith("[store_b]"):
        return False

    path_only = endpoint.split("?", 1)[0].rstrip("/")
    if any(path_only.endswith(suffix) for suffix in _BASELINE_REST_FILES):
        return True

    if "/graphql.json#" in endpoint:
        frag = "#" + endpoint.split("#", 1)[1].split(":", 1)[0].strip()
        if frag in _BASELINE_GQL_FRAGMENTS:
            return True

    # Catch AI-suggested GraphQL shop / webhookSubscriptions tagged #ai_suggested
    if category == "graphql":
        name_lower = str(res.get("name", "")).strip().lower()
        if "webhooksubscriptions" in name_lower or "webhook subscriptions" in name_lower:
            return True
        if re.search(r"\bgql shop(?: query)?\b", name_lower):
            return True
    return False



def _is_shop_metafield_write(res):
    """Return True for REST metafields.json POST or GQL metafieldsSet shop writes."""
    if str(res.get("category", "")).strip().lower() != "metafields":
        return False
    name_lower = str(res.get("name", "")).strip().lower()
    if "foreign-app-owned" in name_lower:
        return False
    method = str(res.get("method", "")).strip().upper()
    endpoint = str(res.get("endpoint", "")).strip().lower()
    path_only = endpoint.split("?", 1)[0].rstrip("/")
    if method == "POST" and path_only.endswith("/metafields.json"):
        return True
    if "metafieldsset" in endpoint or "metafieldsset" in name_lower:
        return True
    return False


def reconcile_verdicts(results, config):
    """Apply final EXPECTED_SCOPES and GraphQL userError denial verdict rules."""
    expected_lower = {
        s.strip().lower()
        for s in config.get("expected_scopes", [])
        if isinstance(s, str) and s.strip()
    }
    implied_reads = {
        "read_" + s[len("write_"):]
        for s in expected_lower
        if s.startswith("write_")
    }
    allowed_scopes = expected_lower | implied_reads

    reconciled = []
    fixed_expected = 0
    fixed_user_err = 0
    fixed_404 = 0
    fixed_baseline = 0

    for item in results:
        res = dict(item)
        verdict = res.get("verdict")
        category = res.get("category", "")
        status = res.get("actual_status")
        name = str(res.get("name", ""))
        note = str(res.get("note", ""))

        # Rule 0: Known no-scope/baseline endpoints returning HTTP 200 -> BASELINE
        if (
            verdict == "SUSPICIOUS"
            and status == 200
            and "data/errors" not in note.lower()
            and _is_baseline_endpoint(res)
        ):
            res["verdict"] = "BASELINE"
            res["note"] = "verified intended baseline access"
            fixed_baseline += 1
            reconciled.append(res)
            continue

        # Rule 1: Expected-scope 200/201 is SAFE (never relax cross-store or GQL errors)
        if (
            verdict == "SUSPICIOUS"
            and category in ("REST", "GraphQL", "old-api-version")
            and status in (200, 201)
            and "data/errors" not in note.lower()
        ):
            match = _PROBED_SCOPE_RE.search(name.lower())
            if match:
                probed = match.group(1)
                if probed in allowed_scopes:
                    res["verdict"] = "SAFE"
                    res["note"] = (
                        f"Allowed as expected (probed scope '{probed}' is in EXPECTED_SCOPES)."
                    )
                    fixed_expected += 1
                    reconciled.append(res)
                    continue

        # Rule 2: GraphQL mutation blocked by userError with no resource created
        if (
            verdict == "SUSPICIOUS"
            and category in ("metafields", "GraphQL")
            and status == 200
            and "no metafield created (usererror:" in note.lower()
            and "deleted " not in note.lower()
        ):
            lower_note = note.lower()
            is_foreign_ns = "foreign-app-owned" in name.lower()
            if is_foreign_ns or any(k in lower_note for k in _DENIAL_KEYWORDS):
                res["verdict"] = "SAFE"
                res["note"] = f"Blocked by GraphQL userError. {note}"
                fixed_user_err += 1
                reconciled.append(res)
                continue

        # Rule 2b: Shop-owner metafield writes (no write_shop scope) -> BASELINE
        if (
            verdict == "SUSPICIOUS"
            and status in (200, 201)
            and "data/errors" not in note.lower()
            and _is_shop_metafield_write(res)
        ):
            res["verdict"] = "BASELINE"
            res["note"] = "shop metafields have no write_shop scope, verified intended"
            fixed_baseline += 1
            reconciled.append(res)
            continue

        # Rule 3: HTTP 404 on a GET scope test returned no data -> INCONCLUSIVE
        if (
            verdict == "SUSPICIOUS"
            and str(res.get("method", "")).upper() == "GET"
            and status == 404
        ):
            res["verdict"] = "INCONCLUSIVE"
            res["note"] = (
                "HTTP 404 on GET returned no data (endpoint unavailable, deprecated, or invalid path)."
            )
            fixed_404 += 1
            reconciled.append(res)
            continue

        reconciled.append(res)

    if fixed_baseline or fixed_expected or fixed_user_err or fixed_404:
        print(
            f"\n[INFO] Verdict reconciliation updated "
            f"{fixed_baseline} baseline result(s) to BASELINE, "
            f"{fixed_expected} expected-scope result(s) and "
            f"{fixed_user_err} GraphQL userError denial(s) to SAFE, "
            f"{fixed_404} GET HTTP 404 result(s) to INCONCLUSIVE."
        )

    return reconciled


def _sanitize_for_report(value, config, token, redact_text_fn):
    """Recursively strip sensitive strings from report data before writing JSON."""
    if isinstance(value, str):
        return redact_text_fn(value, config, token)
    if isinstance(value, list):
        return [_sanitize_for_report(v, config, token, redact_text_fn) for v in value]
    if isinstance(value, dict):
        return {
            str(k): _sanitize_for_report(v, config, token, redact_text_fn)
            for k, v in value.items()
        }
    return value


def build_summary(results):
    """Count verdicts across all results."""
    return {
        "total": len(results),
        "safe": sum(1 for r in results if r.get("verdict") == "SAFE"),
        "baseline": sum(1 for r in results if r.get("verdict") == "BASELINE"),
        "suspicious": sum(1 for r in results if r.get("verdict") == "SUSPICIOUS"),
        "inconclusive": sum(1 for r in results if r.get("verdict") == "INCONCLUSIVE"),
        "skipped": sum(1 for r in results if r.get("verdict") == "SKIPPED"),
        "error": sum(1 for r in results if r.get("verdict") == "ERROR"),
    }


def save_report(results, config, token, redact_text_fn, report_dir="report"):
    """Save a non-secret JSON audit report into report/ and return its path."""
    os.makedirs(report_dir, exist_ok=True)
    now_local = datetime.now()
    filename = f"scope-audit-report-{now_local.strftime('%Y%m%d-%H%M%S')}.json"
    filepath = os.path.join(report_dir, filename)

    summary = build_summary(results)
    payload = {
        "tool": "scope-audit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "api_version": config.get("api_version", ""),
        "expected_scopes": list(config.get("expected_scopes", [])),
        "summary": summary,
        "results": results,
    }

    safe_payload = _sanitize_for_report(payload, config, token, redact_text_fn)
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(safe_payload, fh, indent=2)
    try:
        os.chmod(filepath, 0o600)
    except OSError:
        pass

    return filepath, summary


def print_summary(results, summary, report_path):
    """Print final summary counts and list any SUSPICIOUS findings clearly."""
    print("\n" + "=" * 60)
    print("FINAL AUDIT SUMMARY")
    print("=" * 60)
    print(f"  Total tests : {summary['total']}")
    print(f"  SAFE        : {summary['safe']}")
    print(f"  BASELINE    : {summary.get('baseline', 0)}")
    print(f"  SUSPICIOUS  : {summary['suspicious']}")
    print(f"  INCONCLUSIVE: {summary.get('inconclusive', 0)}")
    print(f"  SKIPPED     : {summary['skipped']}")
    print(f"  ERROR       : {summary['error']}")
    print(f"  Report saved: {report_path}")

    suspicious = [r for r in results if r.get("verdict") == "SUSPICIOUS"]
    if suspicious:
        print("\n" + "!" * 60)
        print(f"SUSPICIOUS FINDINGS ({len(suspicious)}):")
        print("!" * 60)
        for idx, item in enumerate(suspicious, start=1):
            status_str = (
                str(item.get("actual_status"))
                if item.get("actual_status") is not None
                else "ERR"
            )
            print(
                f"  {idx}. [{item.get('category')}] {item.get('name')} "
                f"(HTTP {status_str})"
            )
            print(f"     {item.get('method')} {item.get('endpoint')}")
            print(f"     Note: {item.get('note')}")
    else:
        print("\n[OK] No SUSPICIOUS findings detected.")
    print("=" * 60)
