#!/usr/bin/env python3
"""v4 Step 3 conditional executor and JSON report writer (stdlib only).

Reuses v3's auth_gate.is_authorized() and checks.registry.PLUGINS directly.
Never modifies .env, never reimplements v3 checks, and defers Shopify execution
to v4 Step 4.
"""

from datetime import datetime
import json
import os
import time
import urllib.parse
from typing import Any, Dict, List

from auth_gate import _domain_to_auth_env_key, _normalize_target, is_authorized
from v4.orchestrator import GENERIC_WEB, SHOPIFY_STORE

REPORTS_DIR = "reports"
REQUEST_DELAY_SECONDS = 0.5


def _safe_target_for_report(target_url: str) -> str:
    """Strip userinfo and query strings from target_url before saving to JSON."""
    raw = str(target_url or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return _normalize_target(raw)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    path = parsed.path or ""
    if "://" in raw and parsed.scheme.lower() in ("http", "https"):
        return f"{parsed.scheme.lower()}://{host}{path}"
    return f"{host}{path}"


def _load_v3_plugins() -> Dict[str, Any]:
    """Import v3 check modules for registration and return PLUGINS dict."""
    import checks.exposure  # noqa: F401
    import checks.http_advanced  # noqa: F401
    import checks.http_basics  # noqa: F401
    from checks.registry import PLUGINS

    return PLUGINS


def _print_check_result(result: Dict[str, str]) -> None:
    """Print one check result matching v3 web_audit.py style."""
    status = str(result.get("status", "INCONCLUSIVE")).upper()
    name = str(result.get("name", ""))
    evidence = str(result.get("evidence", ""))
    if status == "SUSPICIOUS":
        print(f"!!! SUSPICIOUS !!! [{status}] {name}: {evidence}")
    else:
        print(f"[{status}] {name}: {evidence}")


def save_v4_report(
    target_url: str,
    target_type: str,
    decision_result: Dict[str, str],
    approved_modules: List[str],
    results: List[Dict[str, str]],
    outcome_note: str,
) -> str:
    """Save one non-secret JSON report under reports/ (matches v3 naming style)."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    domain = _normalize_target(target_url) or "unknown"
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    filepath = os.path.join(REPORTS_DIR, f"v4_audit_{domain}_{timestamp}.json")

    minimal_results = [
        {
            "name": str(r.get("name", "")),
            "status": str(r.get("status", "INCONCLUSIVE")).upper(),
            "evidence": str(r.get("evidence", "")),
        }
        for r in results
    ]

    payload = {
        "target_url": _safe_target_for_report(target_url),
        "target_type": str(target_type),
        "decision": str(decision_result.get("decision", "")),
        "reason": str(decision_result.get("reason", "")),
        "approved_modules": [str(m) for m in approved_modules],
        "outcome_note": str(outcome_note),
        "results": minimal_results,
    }

    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    try:
        os.chmod(filepath, 0o600)
    except OSError:
        pass
    return filepath


def execute_plan(
    target_url: str,
    target_type: str,
    decision_result: Dict[str, str],
    approved_plan: List[Dict[str, str]],
) -> Dict[str, Any]:
    """Carry out strict v4 Step 3 conditional execution rules and save JSON report."""
    decision = str(decision_result.get("decision", "")).strip()
    step1_reason = str(decision_result.get("reason", "")).strip()
    approved_names = [str(entry.get("module", "")).strip() for entry in approved_plan if entry.get("module")]
    results: List[Dict[str, str]] = []

    print("\n=== STEP 3 EXECUTION ===")

    # Rule 1: REJECT -> execute nothing, zero network requests
    if decision.startswith("REJECT"):
        note = f"No execution: {decision} ({step1_reason})"
        print(f"[REJECTED] {decision}: {step1_reason}")
        report_path = save_v4_report(target_url, target_type, decision_result, [], results, note)
        print(f"Report saved: {report_path}")
        return {"executed": 0, "outcome_note": note, "report_path": report_path, "results": results}

    # Rule 2: Manual checklist only -> execute nothing, zero network requests
    if decision.startswith("manual checklist only"):
        note = f"No execution: {decision} ({step1_reason})"
        print(f"[MANUAL ONLY] {decision}: {step1_reason}")
        report_path = save_v4_report(target_url, target_type, decision_result, [], results, note)
        print(f"Report saved: {report_path}")
        return {"executed": 0, "outcome_note": note, "report_path": report_path, "results": results}

    # No approved entries left after Step 2
    if not approved_names:
        note = "No modules approved or eligible for execution; zero network requests made."
        print(f"[INFO] {note}")
        report_path = save_v4_report(target_url, target_type, decision_result, [], results, note)
        print(f"Report saved: {report_path}")
        return {"executed": 0, "outcome_note": note, "report_path": report_path, "results": results}

    # Rule 3: Shopify pipeline deferred to v4 Step 4
    if target_type == SHOPIFY_STORE or "v1/v2 Shopify pipeline" in approved_names:
        msg = "Shopify pipeline execution is implemented in v4 Step 4, not here. Skipping execution."
        print(f"[DEFERRED] {msg}")
        report_path = save_v4_report(
            target_url,
            target_type,
            decision_result,
            approved_names,
            results,
            msg,
        )
        print(f"Report saved: {report_path}")
        return {"executed": 0, "outcome_note": msg, "report_path": report_path, "results": results}

    # Rule 4: Generic web -> must pass existing v3 auth_gate.is_authorized() FIRST
    if target_type == GENERIC_WEB:
        allowed, auth_reason = is_authorized(target_url)
        if not allowed:
            domain = _normalize_target(target_url) or "<domain>"
            auth_key = _domain_to_auth_env_key(domain)
            print(f"[REFUSED] {auth_reason}")
            print("Not authorized, no execution. To authorize manually, add these lines to .env:")
            print(f"TARGETS_ALLOWLIST={domain}")
            print(f"{auth_key}=yes")
            print("(If TARGETS_ALLOWLIST already exists in .env, append the domain with a comma.)")
            note = f"not authorized, no execution ({auth_reason})"
            report_path = save_v4_report(
                target_url,
                target_type,
                decision_result,
                approved_names,
                results,
                note,
            )
            print(f"Report saved: {report_path}")
            return {"executed": 0, "outcome_note": note, "report_path": report_path, "results": results}

        # Authorized -> execute approved v3 checks sequentially via PLUGINS
        plugins = _load_v3_plugins()
        counts = {"BASELINE": 0, "SUSPICIOUS": 0, "SAFE": 0, "INCONCLUSIVE": 0}

        for idx, mod_name in enumerate(approved_names, start=1):
            if idx > 1:
                time.sleep(REQUEST_DELAY_SECONDS)

            check_fn = plugins.get(mod_name)
            if check_fn is None:
                result = {
                    "name": mod_name,
                    "status": "INCONCLUSIVE",
                    "evidence": f"Check '{mod_name}' not found in checks.registry.PLUGINS.",
                }
            else:
                try:
                    raw = check_fn(target_url)
                    result = {
                        "name": str(raw.get("name", mod_name)),
                        "status": str(raw.get("status", "INCONCLUSIVE")).upper(),
                        "evidence": str(raw.get("evidence", "")),
                    }
                except Exception as exc:
                    result = {
                        "name": mod_name,
                        "status": "INCONCLUSIVE",
                        "evidence": f"{type(exc).__name__}: {exc}",
                    }

            results.append(result)
            status = result["status"]
            counts[status] = counts.get(status, 0) + 1
            _print_check_result(result)

        print(
            f"\nSummary: {counts['BASELINE']} BASELINE, {counts['SUSPICIOUS']} SUSPICIOUS, "
            f"{counts['SAFE']} SAFE, {counts['INCONCLUSIVE']} INCONCLUSIVE"
        )
        note = f"Executed {len(results)} approved v3 read-only check(s)."
        report_path = save_v4_report(
            target_url,
            target_type,
            decision_result,
            approved_names,
            results,
            note,
        )
        print(f"Report saved: {report_path}")
        return {"executed": len(results), "outcome_note": note, "report_path": report_path, "results": results}

    # Fail-closed fallback
    note = f"Refusing execution for target_type '{target_type}'."
    print(f"[REFUSED] {note}")
    report_path = save_v4_report(target_url, target_type, decision_result, [], results, note)
    print(f"Report saved: {report_path}")
    return {"executed": 0, "outcome_note": note, "report_path": report_path, "results": results}
