#!/usr/bin/env python3
"""v4 Step 3 single entry point: classify -> plan -> approve -> conditional execute -> report.

Reuses v4 Step 1 (models, classifier), v4 Step 2 (orchestrator), and v4 Step 3
(executor). Skips the Step 2 approval loop when Step 1 is REJECT or manual-only.
Shopify pipeline execution (audit.py -> staged approval -> v2_main.py) runs via v4 Step 4.
"""

import argparse
import os
import sys

from v4.classifier import classify_and_decide
from v4.executor import execute_plan
from v4.models import build_program_info
from v4.orchestrator import (
    build_execution_plan,
    detect_target_type,
    has_matching_shopify_credentials,
    run_module_approval_loop,
)


def _read_multiline(label: str) -> str:
    """Read multiline text from stdin until a line containing only END (or EOF)."""
    print(f"Paste {label} (end with a line containing only END):")
    lines = []
    while True:
        try:
            line = sys.stdin.readline()
        except KeyboardInterrupt:
            print("\n[INFO] Input cancelled.")
            sys.exit(1)
        if line == "" or line.strip() == "END":
            break
        lines.append(line.rstrip("\n"))
    return "\n".join(lines).strip()


def _read_text_file(path: str, label: str) -> str:
    if not os.path.isfile(path):
        print(f"[ERROR] {label} file not found: {path}")
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def parse_args():
    parser = argparse.ArgumentParser(
        description="v4 single entry point: classify -> plan -> approve -> execute -> report."
    )
    parser.add_argument("--target", help="Target URL or hostname.")
    parser.add_argument(
        "--shopify",
        action="store_true",
        help="Explicitly label target as a Shopify store.",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Path to .env file for boolean Shopify credential check (default: .env).",
    )
    parser.add_argument("--scope-file", help="Path to local text file with scope text.")
    parser.add_argument("--rules-file", help="Path to local text file with rules text.")
    parser.add_argument("--reward-file", help="Path to local text file with reward text.")
    return parser.parse_args()


def main():
    args = parse_args()

    target_url = (args.target or "").strip()
    if not target_url:
        try:
            target_url = input("Target URL: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[INFO] Input cancelled.")
            sys.exit(1)

    scope_text = _read_text_file(args.scope_file, "scope") if args.scope_file else _read_multiline("scope_text")
    rules_text = _read_text_file(args.rules_file, "rules") if args.rules_file else _read_multiline("rules_text")
    reward_text = _read_text_file(args.reward_file, "reward") if args.reward_file else _read_multiline("reward_text")

    # Step 1: Intake & classification
    info = build_program_info(target_url, scope_text, rules_text, reward_text)
    decision_result = classify_and_decide(info)
    decision = decision_result["decision"]

    print("\n=== STEP 1 CLASSIFICATION ===")
    print(f"  Scope     : {decision_result['scope']}")
    print(f"  Automation: {decision_result['automation']}")
    print(f"  Reward    : {decision_result['reward']}")
    print(f"  Decision  : {decision}")
    print(f"  Reason    : {decision_result['reason']}")

    # Step 2: Routing context
    target_type = detect_target_type(target_url, explicit_shopify=args.shopify)
    shopify_creds_present = has_matching_shopify_credentials(target_url, env_path=args.env_file)

    print("\n=== STEP 2 ROUTING CONTEXT ===")
    print(f"  Target type                           : {target_type}")
    print(f"  Shopify creds matching target in .env : {'yes' if shopify_creds_present else 'no'}")

    # Addendum rule: skip approval loop entirely for REJECT or manual-only
    if decision.startswith("REJECT") or decision.startswith("manual checklist only"):
        print("\n[INFO] Skipping approval loop (no executable modules for this decision).")
        approved_plan = []
    else:
        plan_result = build_execution_plan(
            decision_result=decision_result,
            target_url=target_url,
            target_type=target_type,
            shopify_creds_present=shopify_creds_present,
        )
        plan = plan_result["plan"]
        if not plan:
            print("\n=== EXECUTION PLAN (empty — skipping approval loop) ===")
            print(f"  Reason: {plan_result['reason']}")
            approved_plan = []
        else:
            approved_plan = run_module_approval_loop(plan)
            if any(entry.get("module") == "v1/v2 Shopify pipeline" for entry in approved_plan):
                print("[INFO] Shopify pipeline execution is implemented in v4 Step 4 and will proceed next.")

    # Step 3: Conditional execution & JSON report
    outcome = execute_plan(
        target_url=target_url,
        target_type=target_type,
        decision_result=decision_result,
        approved_plan=approved_plan,
        env_path=args.env_file,
    )

    print("\n=== FINAL OUTCOME ===")
    print(f"  Checks executed: {outcome['executed']}")
    print(f"  Note           : {outcome['outcome_note']}")
    print(f"  Report         : {outcome['report_path']}")


if __name__ == "__main__":
    main()
