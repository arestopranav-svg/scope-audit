#!/usr/bin/env python3
"""Offline CLI demo for v4 Step 1 intake, classification, and reject logic.

Accepts either:
- Multiline interactive paste for scope/rules/reward ending with a line containing only END
- Local text files via --scope-file, --rules-file, --reward-file (with --target)

Makes NO network requests of any kind.
"""

import argparse
import json
import os
import sys

from v4.classifier import classify_and_decide
from v4.models import build_program_info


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
        if line == "":
            break
        if line.strip() == "END":
            break
        lines.append(line.rstrip("\n"))
    return "\n".join(lines).strip()


def _read_text_file(path: str, label: str) -> str:
    """Read UTF-8 text from a local file path."""
    if not os.path.isfile(path):
        print(f"[ERROR] {label} file not found: {path}")
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def parse_args():
    parser = argparse.ArgumentParser(
        description="v4 Step 1 offline intake classifier demo (no network calls)."
    )
    parser.add_argument("--target", help="Target URL or hostname.")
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

    if args.scope_file:
        scope_text = _read_text_file(args.scope_file, "scope")
    else:
        scope_text = _read_multiline("scope_text")

    if args.rules_file:
        rules_text = _read_text_file(args.rules_file, "rules")
    else:
        rules_text = _read_multiline("rules_text")

    if args.reward_file:
        reward_text = _read_text_file(args.reward_file, "reward")
    else:
        reward_text = _read_multiline("reward_text")

    info = build_program_info(target_url, scope_text, rules_text, reward_text)
    outcome = classify_and_decide(info)

    print("\n=== v4 Intake Classification Result (offline, no network calls) ===")
    print(json.dumps(outcome, indent=2))


if __name__ == "__main__":
    main()
