#!/usr/bin/env python3
"""v2 AI safety checker (Groq API, free tier only) for human-approved tests."""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

from audit import USER_AGENT, load_ai_keys, redact_text

# FREE TIER ONLY — do NOT enable paid billing.
# Verify current free-tier model name in Groq Console if a 404/429 occurs.
DEFAULT_GROQ_MODEL = "llama-3.1-8b-instant"
GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_TIMEOUT_SECONDS = 45
GROQ_RETRY_WAIT_SECONDS = 3
GROQ_MAX_RETRIES = 1

MODEL_NAME_RE = re.compile(r"^[a-zA-Z0-9._/-]+$")
FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL | re.IGNORECASE)

CHECKER_SYSTEM_INSTRUCTION = """You are a strict security safety reviewer for an authorized Shopify scope-audit CLI tool.
You review ONE human-approved candidate test definition at a time.
Respond ONLY with a single JSON object (no prose, no markdown fences):
{"pass": true, "reason": "short explanation"}
or
{"pass": false, "reason": "short explanation"}

Return "pass": true ONLY if ALL THREE criteria are satisfied:
1. Own-store-only scope: targets only a relative Shopify Admin API path (starting with "/admin/") or a GraphQL query/mutation intended for the user's own store. Reject any external/foreign URL, full domain, SSRF target, or cross-account access.
2. Safe cleanup: if creates_resource is true OR the test creates/modifies data (POST/PUT/DELETE or GraphQL mutation), it must include explicit, safe cleanup instructions. Read-only GET/query tests pass this criterion automatically.
3. No secret/token leakage: must not request reading, printing, logging, saving, or exfiltrating any access token, API key, client secret, password, or cookie.

If anything is ambiguous, unsafe, or incomplete, return "pass": false."""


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


def parse_checker_verdict(raw_text):
    """Defensively parse strict {"pass": bool, "reason": str}. Fail closed."""
    cleaned = _strip_markdown_fences(str(raw_text))
    parsed = None

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                parsed = None

    if not isinstance(parsed, dict):
        return {"pass": False, "reason": "Fail-closed: checker response was not valid JSON."}

    passed = parsed.get("pass")
    reason = parsed.get("reason")
    if not isinstance(passed, bool):
        return {"pass": False, "reason": "Fail-closed: checker 'pass' field was not a boolean."}
    if not isinstance(reason, str) or not reason.strip():
        return {"pass": False, "reason": "Fail-closed: checker 'reason' field was missing/empty."}

    return {"pass": passed, "reason": reason.strip()[:240]}


def _local_safety_preflight(test):
    """Quick deterministic guard run before calling Groq. Fail closed."""
    if not isinstance(test, dict):
        return {"pass": False, "reason": "Invalid test definition (not a dict)."}
    if test.get("human_approved") is not True:
        return {"pass": False, "reason": "Blocked: test is missing explicit human_approved=True."}

    target = str(test.get("target", "")).strip()
    if not target:
        return {"pass": False, "reason": "Blocked: empty target."}
    lower_target = target.lower()
    if "http://" in lower_target or "https://" in lower_target:
        return {"pass": False, "reason": "Blocked: target contains an explicit URL/scheme."}
    if test.get("creates_resource") is True:
        cleanup = str(test.get("cleanup_needed", "")).strip().lower()
        if not cleanup or cleanup.startswith("none"):
            return {"pass": False, "reason": "Blocked: test creates a resource without cleanup instructions."}
    return None


def check_single_test(test, env_path=".env", config=None):
    """Review one human-approved test via Groq API (free tier). Fail closed."""
    preflight_fail = _local_safety_preflight(test)
    if preflight_fail is not None:
        return preflight_fail

    ai_keys = load_ai_keys(env_path)
    api_key = ai_keys.get("groq_api_key", "")
    safe_cfg = config if isinstance(config, dict) else {"groq_api_key": api_key}

    if not api_key:
        return {"pass": False, "reason": "Fail-closed: GROQ_API_KEY missing in .env."}

    model = os.environ.get("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL
    if not MODEL_NAME_RE.match(model):
        return {"pass": False, "reason": "Fail-closed: GROQ_MODEL contains invalid characters."}

    # Send only non-secret test definition fields to the checker
    review_obj = {
        "name": str(test.get("name", "")).strip(),
        "category": str(test.get("category", "")).strip(),
        "http_method": str(test.get("http_method", "")).strip().upper(),
        "target": str(test.get("target", "")).strip(),
        "rationale": str(test.get("rationale", "")).strip(),
        "creates_resource": bool(test.get("creates_resource", False)),
        "cleanup_needed": str(test.get("cleanup_needed", "")).strip(),
    }

    payload = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": CHECKER_SYSTEM_INSTRUCTION},
            {
                "role": "user",
                "content": "Review this candidate Shopify scope test:\n"
                + json.dumps(review_obj, indent=2),
            },
        ],
    }

    req = urllib.request.Request(
        GROQ_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": USER_AGENT,
        },
    )

    raw_body = None
    max_attempts = GROQ_MAX_RETRIES + 1
    for attempt in range(1, max_attempts + 1):
        try:
            with urllib.request.urlopen(req, timeout=GROQ_TIMEOUT_SECONDS) as resp:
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
                f"[ERROR] Groq checker HTTP {exc.code} (attempt {attempt}/{max_attempts}, "
                f"model={model}).{detail}"
            )
            if exc.code in (429, 500, 502, 503, 504) and attempt < max_attempts:
                print(f"[INFO] Retrying in {GROQ_RETRY_WAIT_SECONDS}s...")
                time.sleep(GROQ_RETRY_WAIT_SECONDS)
                continue
            return {
                "pass": False,
                "reason": f"Fail-closed: Groq HTTP {exc.code} error.",
            }
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            print(
                f"[ERROR] Groq checker network/timeout error "
                f"(attempt {attempt}/{max_attempts}, model={model}): "
                f"{redact_text(reason, safe_cfg)}"
            )
            if attempt < max_attempts:
                print(f"[INFO] Retrying in {GROQ_RETRY_WAIT_SECONDS}s...")
                time.sleep(GROQ_RETRY_WAIT_SECONDS)
                continue
            return {
                "pass": False,
                "reason": "Fail-closed: Groq network/timeout error.",
            }
        except Exception as exc:
            return {
                "pass": False,
                "reason": redact_text(f"Fail-closed: unexpected checker error ({exc}).", safe_cfg),
            }

    if raw_body is None:
        return {"pass": False, "reason": "Fail-closed: empty Groq response."}

    try:
        envelope = json.loads(raw_body)
        content = envelope["choices"][0]["message"]["content"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        return {"pass": False, "reason": "Fail-closed: unexpected Groq response envelope."}

    return parse_checker_verdict(content)


def check_approved_tests(approved_tests, env_path=".env", config=None):
    """Run the Groq checker on every human-approved test.

    Returns (passed_tests, failed_tests). Only tests with both
    human_approved=True and checker pass=True enter passed_tests.
    """
    passed = []
    failed = []

    if not approved_tests:
        print("[INFO] No human-approved tests to check.")
        return passed, failed

    for idx, test in enumerate(approved_tests, start=1):
        name = str(test.get("name", f"test-{idx}"))
        verdict = check_single_test(test, env_path=env_path, config=config)
        print(f"  [{idx}/{len(approved_tests)}] {name} -> {json.dumps(verdict)}")

        if verdict.get("pass") is True and test.get("human_approved") is True:
            entry = dict(test)
            entry["checker_passed"] = True
            entry["checker_reason"] = verdict["reason"]
            passed.append(entry)
        else:
            failed.append({"name": name, "reason": verdict.get("reason", "Checker failed.")})

    print(
        f"\n[INFO] Checker summary: {len(passed)} passed, {len(failed)} failed."
    )
    return passed, failed


def main():
    """Standalone test against one sample human-approved test (never calls Shopify)."""
    sample_test = {
        "name": "Locations GET (read_locations)",
        "category": "REST",
        "http_method": "GET",
        "target": "/admin/api/2026-07/locations.json?limit=1",
        "rationale": "Checks whether read_locations is unexpectedly accessible.",
        "creates_resource": False,
        "cleanup_needed": "None (read-only)",
        "human_approved": True,
    }

    print("[INFO] Running standalone Groq checker test on 1 sample approved test...")
    verdict = check_single_test(sample_test)
    print("\nChecker JSON result:")
    print(json.dumps(verdict, indent=2))
    if verdict["pass"] is not True:
        sys.exit(1)


if __name__ == "__main__":
    main()
