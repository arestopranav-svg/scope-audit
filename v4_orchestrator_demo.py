#!/usr/bin/env python3
"""Offline CLI demo for v4 Step 2 orchestrator/router (PLAN only, no execution).

Reuses v4 Step 1 models & classifier without duplicating logic.
Reads v3 plugin names via registration side effect only (never calls checks).
Makes ZERO network requests.
"""

import argparse
import os
import sys

from v4.classifier import classify_and_decide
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
        description="v4 Step 2 offline orchestrator demo (builds PLAN only, no network calls)."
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

    # Step 1 intake & classification (reused directly)
    info = build_program_info(target_url, scope_text, rules_text, reward_text)
    decision_result = classify_and_decide(info)

    # Step 2 target type & boolean-only credential presence check
    target_type = detect_target_type(target_url, explicit_shopify=args.shopify)
    shopify_creds_present = has_matching_shopify_credentials(target_url, env_path=args.env_file)

    print("\n=== STEP 1 CLASSIFICATION (offline) ===")
    print(f"  Scope     : {decision_result['scope']}")
    print(f"  Automation: {decision_result['automation']}")
    print(f"  Reward    : {decision_result['reward']}")
    print(f"  Decision  : {decision_result['decision']}")
    print(f"  Reason    : {decision_result['reason']}")

    print("\n=== STEP 2 ROUTING CONTEXT ===")
    print(f"  Target type                            : {target_type}")
    print(f"  Shopify creds matching target in .env  : {'yes' if shopify_creds_present else 'no'}")

    plan_result = build_execution_plan(
        decision_result=decision_result,
        target_url=target_url,
        target_type=target_type,
        shopify_creds_present=shopify_creds_present,
    )

    plan = plan_result["plan"]
    if not plan:
        print("\n=== EXECUTION PLAN (empty — nothing to approve) ===")
        print(f"  Reason: {plan_result['reason']}")
        print("Note: actual execution is a future step — nothing was run.")
        return

    run_module_approval_loop(plan)


if __name__ == "__main__":
    main()
