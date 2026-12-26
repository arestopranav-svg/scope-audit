#!/usr/bin/env python3
"""v2 entry point: planner -> human approval -> checker -> runner."""

import sys

from ai_checker import check_approved_tests
from ai_planner import (
    build_compact_summary,
    load_latest_report,
    print_proposed_tests,
    request_test_suggestions,
)
from ai_runner import append_and_save_report, run_approved_tests
from approval import prompt_human_approval
from audit import acquire_access_token, load_ai_keys, load_config


def main():
    print("scope-audit v2 — AI-assisted test suggestion pipeline")
    print("Flow: PLANNER -> HUMAN APPROVAL -> CHECKER -> RUNNER\n")

    # Preload optional AI keys into os.environ via v1's loader (never printed)
    ai_keys = load_ai_keys(".env")
    redact_cfg = {
        "gemini_api_key": ai_keys.get("gemini_api_key", ""),
        "groq_api_key": ai_keys.get("groq_api_key", ""),
    }

    # --- Phase 1: Planner (Gemini, free tier) ---
    print("=== PLANNER ===")
    try:
        report_path, report_data = load_latest_report("report")
        summary = build_compact_summary(report_data)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] Cannot load latest report: {exc}")
        sys.exit(1)

    print(f"[OK] Loaded base report: {report_path}")
    print("[OK] Defense-in-depth secret check passed.")
    print("[INFO] Requesting candidate test suggestions from Gemini (free tier)...")

    proposed = request_test_suggestions(summary, config=redact_cfg)
    if not proposed:
        print("[INFO] No candidate tests proposed. Exiting cleanly (nothing run).")
        return
    print_proposed_tests(proposed)

    # --- Phase 2: Mandatory Human Approval ---
    print("\n=== APPROVAL ===")
    approved, rejected = prompt_human_approval(proposed)
    if not approved:
        print(
            f"[INFO] 0 tests approved ({len(rejected)} rejected). "
            "Exiting cleanly without calling checker or Shopify."
        )
        return

    # --- Phase 3: Checker (Groq, free tier, fail-closed) ---
    print("\n=== CHECKER ===")
    print(f"[INFO] Sending {len(approved)} human-approved test(s) to Groq checker...")
    passed, failed = check_approved_tests(approved, config=redact_cfg)
    if not passed:
        print(
            f"[INFO] 0 tests passed safety checker ({len(failed)} failed). "
            "Exiting cleanly without contacting Shopify."
        )
        return

    # --- Phase 4: Runner (executes only approved + checker-passed via v1) ---
    print("\n=== RUNNER ===")
    config = load_config()
    config["gemini_api_key"] = ai_keys.get("gemini_api_key", "")
    config["groq_api_key"] = ai_keys.get("groq_api_key", "")

    print("[INFO] Acquiring Shopify access token (in memory only)...")
    token = acquire_access_token(config)
    if not token:
        print("[ERROR] Could not acquire Shopify access token. No AI tests executed.")
        sys.exit(1)
    print("[OK] Token acquired (not displayed or saved).")

    print(f"[INFO] Executing {len(passed)} approved+checker-passed test(s) via v1 runner...")
    ai_results = run_approved_tests(passed, config, token)
    append_and_save_report(ai_results, config, token)


if __name__ == "__main__":
    main()
