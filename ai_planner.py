#!/usr/bin/env python3
"""v2 AI planner (Gemini API, free tier only) for scope-audit test suggestions."""

import json
import os
import re
import sys

from audit import load_dotenv

REPORT_NAME_RE = re.compile(r"^scope-audit-report-(\d{8}-\d{6})\.json$")

FORBIDDEN_KEY_NAMES = (
    "token",
    "access_token",
    "secret",
    "client_secret",
    "client_id",
    "api_key",
    "gemini_api_key",
    "groq_api_key",
    "password",
    "authorization",
    "cookie",
    "private_key",
)

TOKEN_VALUE_PATTERNS = (
    re.compile(r"(shpat_|shpca_|shpss_|shppa_)[A-Za-z0-9_]{12,}"),
    re.compile(r"(ghp_|github_pat_)[A-Za-z0-9_]{12,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"gsk_[0-9A-Za-z]{20,}"),
)

ENV_SECRET_KEYS = (
    "SHOPIFY_STORE",
    "SHOPIFY_STORE_B",
    "SHOPIFY_CLIENT_ID",
    "SHOPIFY_CLIENT_SECRET",
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
)


def find_latest_report(report_dir="report"):
    """Return the path of the newest scope-audit-report-YYYYMMDD-HHMMSS.json."""
    if not os.path.isdir(report_dir):
        raise FileNotFoundError(f"Report directory not found: {report_dir}")

    matches = []
    for entry in os.listdir(report_dir):
        match = REPORT_NAME_RE.match(entry)
        if match:
            matches.append((match.group(1), os.path.join(report_dir, entry)))

    if not matches:
        raise FileNotFoundError(
            f"No v1 reports matching scope-audit-report-YYYYMMDD-HHMMSS.json in {report_dir}/"
        )

    matches.sort(key=lambda pair: pair[0], reverse=True)
    return matches[0][1]


def _load_env_secret_values(env_path=".env"):
    """Collect non-empty sensitive values from .env for defense-in-depth checks."""
    load_dotenv(env_path)
    values = []
    for key in ENV_SECRET_KEYS:
        val = os.environ.get(key, "").strip()
        if not val:
            continue
        values.append((key, val))
        if key in ("SHOPIFY_STORE", "SHOPIFY_STORE_B") and val.endswith(".myshopify.com"):
            handle = val[: -len(".myshopify.com")].strip()
            if len(handle) >= 4:
                values.append((f"{key}_HANDLE", handle))
    return values


def assert_report_has_no_secrets(report_data, env_path=".env"):
    """Raise ValueError if any forbidden key, token pattern, or .env secret is found.

    Error messages never echo matched secret values.
    """
    env_secrets = _load_env_secret_values(env_path)

    def _walk(node, path="$"):
        if isinstance(node, dict):
            for key, val in node.items():
                key_lower = str(key).strip().lower()
                if any(bad == key_lower or bad in key_lower for bad in FORBIDDEN_KEY_NAMES):
                    raise ValueError(f"Forbidden secret-like key '{key}' found at {path}.")
                _walk(val, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            for pattern in TOKEN_VALUE_PATTERNS:
                if pattern.search(node):
                    raise ValueError(f"Token-like pattern detected inside report value at {path}.")
            for env_key, secret_val in env_secrets:
                if secret_val in node:
                    raise ValueError(f"Value matching .env key '{env_key}' detected at {path}.")

    _walk(report_data)


def load_latest_report(report_dir="report", env_path=".env"):
    """Find, parse, and secret-check the latest JSON report."""
    path = find_latest_report(report_dir)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Report is not valid JSON ({path}): {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError(f"Report structure invalid in {path} (missing 'results' list).")

    assert_report_has_no_secrets(data, env_path=env_path)
    return path, data


def build_compact_summary(report_data):
    """Extract a compact, LLM-safe summary (name, category, verdict per test)."""
    tests = []
    for item in report_data.get("results", []):
        if not isinstance(item, dict):
            continue
        tests.append(
            {
                "name": str(item.get("name", "")).strip(),
                "category": str(item.get("category", "")).strip(),
                "verdict": str(item.get("verdict", "")).strip(),
            }
        )

    return {
        "api_version": str(report_data.get("api_version", "")).strip(),
        "expected_scopes": list(report_data.get("expected_scopes", [])),
        "summary": dict(report_data.get("summary", {})),
        "tests": tests,
    }


def main():
    try:
        report_path, report_data = load_latest_report("report")
        summary = build_compact_summary(report_data)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)

    print(f"[OK] Loaded latest report: {report_path}")
    print("[OK] Defense-in-depth secret check passed (no secrets/tokens detected).")
    print(f"  API version    : {summary['api_version']}")
    print(f"  Expected scopes: {', '.join(summary['expected_scopes']) or '(none)'}")
    counts = summary["summary"]
    print(
        f"  Counts         : total={counts.get('total', len(summary['tests']))}, "
        f"safe={counts.get('safe', 0)}, suspicious={counts.get('suspicious', 0)}, "
        f"skipped={counts.get('skipped', 0)}, error={counts.get('error', 0)}"
    )
    print(f"\nCompact test list ({len(summary['tests'])}):")
    for idx, t in enumerate(summary["tests"], start=1):
        print(f"  {idx:2d}. [{t['verdict']:10s}] [{t['category']:15s}] {t['name']}")


if __name__ == "__main__":
    main()
