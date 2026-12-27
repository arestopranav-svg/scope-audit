#!/usr/bin/env python3
"""v3 general web-audit CLI entry point (separate from v1 audit.py and v2_main.py)."""

import argparse

import checks.http_basics  # noqa: F401  (registers http_basics plugins)
import checks.http_advanced  # noqa: F401  (registers http_advanced plugins)
from auth_gate import is_authorized
from checks.registry import PLUGINS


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

    for plugin_name, check_fn in PLUGINS.items():
        try:
            result = check_fn(target)
        except Exception as exc:
            result = {
                "name": plugin_name,
                "status": "INCONCLUSIVE",
                "evidence": f"{type(exc).__name__}: {exc}",
            }

        status = str(result.get("status", "INCONCLUSIVE")).upper()
        name = str(result.get("name", plugin_name))
        evidence = str(result.get("evidence", ""))

        if status == "SUSPICIOUS":
            print(f"!!! SUSPICIOUS !!! [{status}] {name}: {evidence}")
        else:
            print(f"[{status}] {name}: {evidence}")


if __name__ == "__main__":
    main()
