#!/usr/bin/env python3
"""v2 AI planner (Gemini API, free tier only) for scope-audit test suggestions."""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

from audit import USER_AGENT, load_ai_keys, load_dotenv, redact_text

# FREE TIER ONLY — do NOT enable billing or switch to paid-only models.
# Verify current free-tier model name in Google AI Studio if a 404/429 occurs.
# Avoid deprecated models such as gemini-1.5-flash or gemini-2.0-flash.
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
GEMINI_TIMEOUT_SECONDS = 60
GEMINI_RETRY_WAIT_SECONDS = 3
GEMINI_MAX_RETRIES = 1
MAX_PROPOSED_TESTS = 5

REPORT_NAME_RE = re.compile(r"^scope-audit-report-(\d{8}-\d{6})\.json$")
MODEL_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL | re.IGNORECASE)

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

REQUIRED_TEST_FIELDS = (
    "name",
    "category",
    "http_method",
    "target",
    "rationale",
    "creates_resource",
    "cleanup_needed",
)

PLANNER_SYSTEM_INSTRUCTION = """You are a defensive security QA planner for an authorized Shopify app OAuth scope-audit CLI tool.
The user tests ONLY their own authorized Shopify store.
Respond ONLY with a valid JSON array (no prose, no markdown fences, no commentary).
Propose 3 to 5 NEW non-destructive Shopify Admin API scope-enforcement tests that are NOT already covered in the report summary.
Rules for every proposed test:
- Target ONLY relative Shopify Admin API paths (e.g. "/admin/api/2026-07/locations.json?limit=1") or GraphQL queries/mutations against "/admin/api/2026-07/graphql.json".
- NEVER include any external/foreign domain, store domain, access token, API key, secret, or credential.
- NEVER instruct printing or logging tokens/secrets.
- Prefer read-only checks. If a test creates a resource, set "creates_resource": true and specify exact harmless test data and immediate cleanup in "cleanup_needed".
Each object in the JSON array MUST contain exactly these fields:
{
  "name": "Short test name including probed scope in parentheses e.g. Locations GET (read_locations)",
  "category": "REST | GraphQL | metafields | old-api-version",
  "http_method": "GET | POST",
  "target": "Relative REST path starting with /admin/ OR GraphQL query/mutation string",
  "rationale": "One-sentence reason why this complements the existing report",
  "creates_resource": false,
  "cleanup_needed": "None (read-only)"
}"""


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
    """Raise ValueError if any forbidden key, token pattern, or .env secret is found."""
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
    """Extract counts plus SUSPICIOUS findings only (compact LLM prompt)."""
    suspicious = []
    for item in report_data.get("results", []):
        if not isinstance(item, dict):
            continue
        if str(item.get("verdict", "")).strip().upper() == "SUSPICIOUS":
            suspicious.append(
                {
                    "name": str(item.get("name", "")).strip(),
                    "category": str(item.get("category", "")).strip(),
                    "verdict": "SUSPICIOUS",
                }
            )

    return {
        "api_version": str(report_data.get("api_version", "")).strip(),
        "expected_scopes": list(report_data.get("expected_scopes", [])),
        "summary": dict(report_data.get("summary", {})),
        "suspicious": suspicious,
    }


def _strip_markdown_fences(text):
    """Strip accidental ```json ... ``` fences around LLM output."""
    cleaned = text.strip()
    match = FENCE_RE.match(cleaned)
    if match:
        return match.group(1).strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip()
    return cleaned


def parse_proposed_tests(raw_text):
    """Defensively parse and validate a JSON array of proposed tests."""
    cleaned = _strip_markdown_fences(raw_text)
    parsed = None

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("[")
        end = cleaned.rfind("]")
        if start != -1 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                parsed = None

    if not isinstance(parsed, list):
        print("[WARN] Planner response was not a valid JSON array; skipping suggestions.")
        return []

    valid = []
    for idx, item in enumerate(parsed, start=1):
        if len(valid) >= MAX_PROPOSED_TESTS:
            break
        if not isinstance(item, dict):
            print(f"[WARN] Skipping malformed suggestion #{idx} (not an object).")
            continue
        missing = [f for f in REQUIRED_TEST_FIELDS if f not in item]
        if missing:
            print(f"[WARN] Skipping suggestion #{idx} (missing fields: {', '.join(missing)}).")
            continue
        name = str(item["name"]).strip()
        category = str(item["category"]).strip()
        http_method = str(item["http_method"]).strip().upper()
        target = str(item["target"]).strip()
        rationale = str(item["rationale"]).strip()
        creates_resource = bool(item["creates_resource"])
        cleanup_needed = str(item["cleanup_needed"]).strip()

        if not name or not category or not target or http_method not in ("GET", "POST", "PUT", "DELETE"):
            print(f"[WARN] Skipping suggestion #{idx} (invalid field values).")
            continue

        valid.append(
            {
                "name": name,
                "category": category,
                "http_method": http_method,
                "target": target,
                "rationale": rationale,
                "creates_resource": creates_resource,
                "cleanup_needed": cleanup_needed,
            }
        )

    return valid


def _extract_gemini_text(response_data):
    """Safely extract concatenated text parts from a Gemini generateContent response."""
    if not isinstance(response_data, dict):
        return ""
    candidates = response_data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        return ""
    first = candidates[0] if isinstance(candidates[0], dict) else {}
    content = first.get("content") if isinstance(first.get("content"), dict) else {}
    parts = content.get("parts")
    if not isinstance(parts, list):
        return ""
    chunks = []
    for part in parts:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            chunks.append(part["text"])
    return "\n".join(chunks).strip()


def request_test_suggestions(summary, env_path=".env", config=None):
    """Call Gemini API (free tier) to propose new scope tests as strict JSON."""
    ai_keys = load_ai_keys(env_path)
    api_key = ai_keys.get("gemini_api_key", "")
    safe_cfg = config if isinstance(config, dict) else {"gemini_api_key": api_key}

    if not api_key:
        print("[ERROR] GEMINI_API_KEY is missing in .env; cannot run planner.")
        return []

    model = os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    if not MODEL_NAME_RE.match(model):
        print("[ERROR] GEMINI_MODEL contains invalid characters.")
        return []

    url = f"{GEMINI_API_BASE}/{model}:generateContent"
    prompt_text = (
        "Here are the counts and SUSPICIOUS findings from our latest Shopify scope-audit report. "
        "Suggest new non-destructive tests not already listed:\n\n"
        + json.dumps(summary, indent=2)
    )
    payload = {
        "systemInstruction": {"parts": [{"text": PLANNER_SYSTEM_INSTRUCTION}]},
        "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-goog-api-key": api_key,
            "User-Agent": USER_AGENT,
        },
    )

    raw_body = None
    max_attempts = GEMINI_MAX_RETRIES + 1
    for attempt in range(1, max_attempts + 1):
        try:
            with urllib.request.urlopen(req, timeout=GEMINI_TIMEOUT_SECONDS) as resp:
                raw_body = resp.read().decode("utf-8", errors="replace")
            break
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_raw = exc.read().decode("utf-8", errors="replace").strip()
                if err_raw:
                    err_body = redact_text(err_raw[:300], safe_cfg)
            except Exception:
                err_body = ""
            detail = f" Body: {err_body}" if err_body else ""
            print(
                f"[ERROR] Gemini planner HTTP {exc.code} (attempt {attempt}/{max_attempts}, "
                f"model={model}).{detail}"
            )
            if exc.code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                print(f"[INFO] Retrying in {GEMINI_RETRY_WAIT_SECONDS}s...")
                time.sleep(GEMINI_RETRY_WAIT_SECONDS)
                continue
            return []
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            print(
                f"[ERROR] Gemini planner network/timeout error (attempt {attempt}/{max_attempts}, "
                f"model={model}): {redact_text(reason, safe_cfg)}"
            )
            if attempt < max_attempts:
                print(f"[INFO] Retrying in {GEMINI_RETRY_WAIT_SECONDS}s...")
                time.sleep(GEMINI_RETRY_WAIT_SECONDS)
                continue
            return []
        except Exception as exc:
            print(f"[ERROR] Unexpected error calling Gemini API: {redact_text(exc, safe_cfg)}")
            return []

    if raw_body is None:
        return []

    try:
        response_data = json.loads(raw_body)
    except json.JSONDecodeError:
        print("[ERROR] Gemini API returned invalid JSON envelope.")
        return []

    text = _extract_gemini_text(response_data)
    if not text:
        print("[WARN] Gemini API returned no text output.")
        return []

    return parse_proposed_tests(text)


def print_proposed_tests(tests):
    """Display planner-proposed tests cleanly for review (never executes them)."""
    if not tests:
        print("[INFO] No valid candidate tests proposed.")
        return
    print(f"\n[OK] Proposed candidate tests ({len(tests)}):")
    for idx, t in enumerate(tests, start=1):
        print(f"\n  {idx}. {t['name']}")
        print(f"     Category : {t['category']} | Method: {t['http_method']}")
        print(f"     Target   : {t['target']}")
        print(f"     Rationale: {t['rationale']}")
        print(f"     Creates? : {t['creates_resource']} | Cleanup: {t['cleanup_needed']}")


def main():
    try:
        report_path, report_data = load_latest_report("report")
        summary = build_compact_summary(report_data)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)

    print(f"[OK] Loaded latest report: {report_path}")
    print("[OK] Defense-in-depth secret check passed.")
    print("[INFO] Requesting candidate test suggestions from Gemini (free tier)...")

    proposed = request_test_suggestions(summary)
    print_proposed_tests(proposed)


if __name__ == "__main__":
    main()
