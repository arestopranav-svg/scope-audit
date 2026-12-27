#!/usr/bin/env python3
"""v3 general web-audit CLI entry point (separate from v1 audit.py and v2_main.py)."""

import argparse
from datetime import datetime
import json
import os

import checks.exposure  # noqa: F401  (registers exposure plugins)
import checks.http_advanced  # noqa: F401  (registers http_advanced plugins)
import checks.http_basics  # noqa: F401  (registers http_basics plugins)
from auth_gate import is_authorized
from checks.http_basics import _extract_host
from checks.registry import PLUGINS

REPORTS_DIR = "reports"


def parse_args():
    parser = argparse.ArgumentParser(
        description="Authorized web-audit CLI (v3 modular plugin framework)."
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target domain to audit (must be allowlisted and AUTHORIZED=yes in .env).",
    )
    return parser.parse_args()


def save_web_report(target, results):
    """Save only name/status/evidence per check to reports/web_audit_<domain>_<ts>.json."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    domain = _extract_host(target) or "unknown"
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    filepath = os.path.join(REPORTS_DIR, f"web_audit_{domain}_{timestamp}.json")

    minimal_results = [
        {
            "name": str(r.get("name", "")),
            "status": str(r.get("status", "INCONCLUSIVE")).upper(),
            "evidence": str(r.get("evidence", "")),
        }
        for r in results
    ]

    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(minimal_results, fh, indent=2)
    try:
        os.chmod(filepath, 0o600)
    except OSError:
        pass
    return filepath


def main():
    args = parse_args()
    target = args.target
    if not target:
        try:
            target = input("Enter target domain: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[INFO] Input cancelled.")
            return

    allowed, reason = is_authorized(target)
    if not allowed:
        print(f"[REFUSED] {reason}")
        return

    if not PLUGINS:
        print("target authorized, no checks registered yet")
        return

    results = []
    counts = {"BASELINE": 0, "SUSPICIOUS": 0, "SAFE": 0, "INCONCLUSIVE": 0}

    for plugin_name, check_fn in PLUGINS.items():
        try:
            raw = check_fn(target)
        except Exception as exc:
            raw = {
                "name": plugin_name,
                "status": "INCONCLUSIVE",
                "evidence": f"{type(exc).__name__}: {exc}",
            }

        result = {
            "name": str(raw.get("name", plugin_name)),
            "status": str(raw.get("status", "INCONCLUSIVE")).upper(),
            "evidence": str(raw.get("evidence", "")),
        }
        results.append(result)

        status = result["status"]
        counts[status] = counts.get(status, 0) + 1

        if status == "SUSPICIOUS":
            print(f"!!! SUSPICIOUS !!! [{status}] {result['name']}: {result['evidence']}")
        else:
            print(f"[{status}] {result['name']}: {result['evidence']}")

    print(
        f"\nSummary: {counts['BASELINE']} BASELINE, {counts['SUSPICIOUS']} SUSPICIOUS, "
        f"{counts['SAFE']} SAFE, {counts['INCONCLUSIVE']} INCONCLUSIVE"
    )

    try:
        report_path = save_web_report(target, results)
        print(f"Report saved: {report_path}")
    except OSError as exc:
        print(f"[ERROR] Failed to save report: {exc}")


if __name__ == "__main__":
    main()
