#!/usr/bin/env python3
"""Offline orchestrator/router for v4 — builds an execution PLAN only.

Pure Python standard library only. Makes ZERO network requests, never executes
any check function, and never calls Gemini, Groq, or Shopify APIs.
"""

import os
import re
import urllib.parse
from typing import Any, Dict, List, Optional

from v4.classifier import extract_target_hostname

# Target-type classification constants
SHOPIFY_STORE = "SHOPIFY_STORE"
GENERIC_WEB = "GENERIC_WEB"
UNCLEAR = "UNCLEAR"

_VALID_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def detect_target_type(target_url: str, explicit_shopify: bool = False) -> str:
    """Conservatively classify target_url as SHOPIFY_STORE, GENERIC_WEB, or UNCLEAR.

    Ambiguous, malformed, or unsupported-scheme inputs always resolve to UNCLEAR.
    """
    raw = str(target_url or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return UNCLEAR
    if "@" in raw:
        return UNCLEAR

    if "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            return UNCLEAR
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return UNCLEAR
        if parsed.username or parsed.password:
            return UNCLEAR
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        host = extract_target_hostname(raw)

    if not host or not _VALID_DOMAIN_RE.match(host):
        return UNCLEAR

    if explicit_shopify:
        return SHOPIFY_STORE
    if host.endswith(".myshopify.com") and host != "myshopify.com":
        return SHOPIFY_STORE

    return GENERIC_WEB


def _read_env_file_keys(env_path: str) -> Dict[str, str]:
    """Read key=value pairs from a local .env file into a local dict only.

    Does not modify os.environ and values are never printed or returned outside
    internal boolean checks.
    """
    entries: Dict[str, str] = {}
    if not env_path or not os.path.isfile(env_path):
        return entries

    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                if key:
                    entries[key] = value
    except OSError:
        return {}
    return entries


def has_matching_shopify_credentials(target_url: str, env_path: str = ".env") -> bool:
    """Return True ONLY if .env has non-empty Shopify creds matching target hostname.

    Compares hostnames only; never prints, logs, or returns any .env value.
    """
    target_host = extract_target_hostname(target_url)
    if not target_host:
        return False

    env_map = _read_env_file_keys(env_path)
    env_store_host = extract_target_hostname(env_map.get("SHOPIFY_STORE", ""))
    has_id = bool(env_map.get("SHOPIFY_CLIENT_ID", "").strip())
    has_secret = bool(env_map.get("SHOPIFY_CLIENT_SECRET", "").strip())

    return bool(env_store_host and env_store_host == target_host and has_id and has_secret)


def get_registered_v3_check_names() -> List[str]:
    """Import v3 check modules for registration side effect only, return plugin names.

    Never calls any check function.
    """
    try:
        import checks.exposure  # noqa: F401
        import checks.http_advanced  # noqa: F401
        import checks.http_basics  # noqa: F401
        from checks.registry import PLUGINS
    except Exception:
        return []

    return list(PLUGINS.keys())


def build_execution_plan(
    decision_result: Dict[str, str],
    target_url: str,
    target_type: str,
    shopify_creds_present: bool,
    v3_check_names: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build an ordered execution PLAN dict from Step 1 decision and target metadata.

    Does NOT execute any module.
    """
    decision = str(decision_result.get("decision", "")).strip()
    step1_reason = str(decision_result.get("reason", "")).strip()

    # 1. REJECT -> empty plan
    if decision.startswith("REJECT"):
        return {
            "target_type": target_type,
            "shopify_creds_present": bool(shopify_creds_present),
            "decision": decision,
            "reason": step1_reason,
            "plan": [],
        }

    # 2. Manual checklist only -> single placeholder entry, never any v1/v2/v3 module
    if decision.startswith("manual checklist only"):
        return {
            "target_type": target_type,
            "shopify_creds_present": bool(shopify_creds_present),
            "decision": decision,
            "reason": step1_reason,
            "plan": [
                {
                    "module": "MANUAL_CHECKLIST_ONLY",
                    "reason": step1_reason,
                }
            ],
        }

    # 3. Eligible for automated engine
    if decision == "eligible for automated engine":
        if target_type == SHOPIFY_STORE:
            if shopify_creds_present:
                reason = "target is a Shopify store, credentials present, automation eligible"
                return {
                    "target_type": target_type,
                    "shopify_creds_present": True,
                    "decision": decision,
                    "reason": reason,
                    "plan": [
                        {
                            "module": "v1/v2 Shopify pipeline",
                            "reason": reason,
                        }
                    ],
                }
            reason = "Shopify target eligible but no credentials configured in .env — cannot proceed"
            return {
                "target_type": target_type,
                "shopify_creds_present": False,
                "decision": decision,
                "reason": reason,
                "plan": [],
            }

        if target_type == GENERIC_WEB:
            names = get_registered_v3_check_names() if v3_check_names is None else list(v3_check_names)
            if not names:
                return {
                    "target_type": target_type,
                    "shopify_creds_present": bool(shopify_creds_present),
                    "decision": decision,
                    "reason": "no v3 checks registered",
                    "plan": [],
                }
            plan = [
                {
                    "module": name,
                    "reason": "existing v3 read-only check, automation eligible",
                }
                for name in names
            ]
            return {
                "target_type": target_type,
                "shopify_creds_present": bool(shopify_creds_present),
                "decision": decision,
                "reason": f"{len(plan)} existing v3 read-only check(s) planned (not executed)",
                "plan": plan,
            }

        reason = "target type could not be determined, refusing to select any module"
        return {
            "target_type": target_type,
            "shopify_creds_present": bool(shopify_creds_present),
            "decision": decision,
            "reason": reason,
            "plan": [],
        }

    # 4. Fail-closed on unrecognized Step 1 decision
    return {
        "target_type": target_type,
        "shopify_creds_present": bool(shopify_creds_present),
        "decision": decision,
        "reason": "unrecognized Step 1 decision, refusing to select any module",
        "plan": [],
    }


def run_module_approval_loop(plan: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Print the full plan, then prompt approve/reject for each entry one at a time.

    Fail-closed: invalid input re-prompts; EOF/Ctrl+C rejects remaining entries.
    Does NOT execute any entry.
    """
    if not plan:
        return []

    print(f"\n=== PROPOSED EXECUTION PLAN ({len(plan)} entry/entries, not executed) ===")
    for idx, entry in enumerate(plan, start=1):
        print(f"  {idx}. {entry['module']} — {entry['reason']}")

    print("\n=== PER-MODULE APPROVAL ===")
    approved: List[Dict[str, str]] = []

    for idx, entry in enumerate(plan, start=1):
        print(f"\n[{idx}/{len(plan)}] Module: {entry['module']}")
        print(f"      Reason: {entry['reason']}")

        decision = None
        while decision is None:
            try:
                raw = input("Decision [approve/y or reject/n]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n[INFO] Input interrupted — rejecting remaining entries.")
                decision = "stop"
                break

            if raw in ("approve", "y"):
                decision = "approve"
            elif raw in ("reject", "n"):
                decision = "reject"
            else:
                print("[WARN] Please type 'approve' (y) or 'reject' (n).")

        if decision == "stop":
            break
        if decision == "approve":
            approved.append(dict(entry))
            print(f"[APPROVED] {entry['module']}")
        else:
            print(f"[REJECTED] {entry['module']}")

    print("\nFINAL APPROVED PLAN (not executed):")
    if approved:
        for idx, entry in enumerate(approved, start=1):
            print(f"  {idx}. {entry['module']} — {entry['reason']}")
    else:
        print("  (none)")
    print("Note: actual execution is a future step — nothing was run.")

    return approved
