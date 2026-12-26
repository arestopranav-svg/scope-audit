#!/usr/bin/env python3
"""Authorized Shopify app OAuth scope enforcement audit CLI tool."""

import getpass
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from graphql_tests import run_graphql_tests
from metafield_tests import run_metafield_tests
from cross_store_tests import run_cross_store_tests
from old_version_tests import run_old_version_tests
from scope_escalation_tests import run_scope_escalation_tests
from reporting import print_summary, reconcile_verdicts, save_report

API_DELAY_SECONDS = 0.5
HTTP_TIMEOUT_SECONDS = 15
DEFAULT_API_VERSION = "2026-07"
USER_AGENT = "scope-audit/1.0"
STORE_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.myshopify\.com$")

VALID_CATEGORIES = (
    "REST",
    "GraphQL",
    "metafields",
    "cross-store",
    "old-api-version",
    "scope-escalation",
)

_last_api_call_ts = 0.0


def wait_rate_limit():
    """Enforce a minimum delay between API calls to reduce 429 errors."""
    global _last_api_call_ts
    now = time.monotonic()
    elapsed = now - _last_api_call_ts
    if _last_api_call_ts > 0.0 and elapsed < API_DELAY_SECONDS:
        time.sleep(API_DELAY_SECONDS - elapsed)
    _last_api_call_ts = time.monotonic()


def redact_text(text, config, token=None, extra_sensitive=None):
    """Strip store name, credentials, and token values from log messages."""
    safe = str(text)
    sensitive = [
        config.get("store", ""),
        config.get("store", "").replace(".myshopify.com", ""),
        config.get("client_id", ""),
        config.get("client_secret", ""),
        config.get("gemini_api_key", ""),
        config.get("groq_api_key", ""),
        os.environ.get("GEMINI_API_KEY", ""),
        os.environ.get("GROQ_API_KEY", ""),
        token or "",
    ]
    if extra_sensitive:
        sensitive.extend(extra_sensitive)
    for item in sorted({s for s in sensitive if s}, key=len, reverse=True):
        safe = safe.replace(item, "[REDACTED]")
    return safe


def load_dotenv(path=".env"):
    """Load key=value pairs from a local .env file using stdlib only."""
    if not os.path.isfile(path):
        return False

    try:
        with open(path, "r", encoding="utf-8") as fh:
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
                if (
                    len(value) >= 2
                    and value[0] == value[-1]
                    and value[0] in ("'", '"')
                ):
                    value = value[1:-1]
                if key:
                    os.environ.setdefault(key, value)
    except OSError as exc:
        print(f"[ERROR] Failed to read {path}: {exc}")
        return False

    return True


def normalize_store(raw_store):
    """Normalize store input into '<handle>.myshopify.com'."""
    store = raw_store.strip().lower()
    for prefix in ("https://", "http://"):
        if store.startswith(prefix):
            store = store[len(prefix):]
    store = store.split("/", 1)[0].strip()
    if not store:
        return ""
    if store.endswith(".myshopify.com"):
        return store
    return f"{store}.myshopify.com"


def parse_scopes(raw_scopes):
    """Parse comma-separated OAuth scopes into a sorted unique list."""
    return sorted({s.strip() for s in raw_scopes.split(",") if s.strip()})


def load_config():
    """Load Shopify credentials and expected scopes from .env or prompts."""
    env_found = load_dotenv(".env")
    if env_found:
        print("[INFO] Loaded environment values from .env")
    else:
        print("[INFO] No .env file found; falling back to interactive input")

    try:
        store = normalize_store(os.environ.get("SHOPIFY_STORE", ""))
        if not store:
            store = normalize_store(
                input("Enter SHOPIFY_STORE (e.g. your-store.myshopify.com): ")
            )

        client_id = os.environ.get("SHOPIFY_CLIENT_ID", "").strip()
        if not client_id:
            client_id = input("Enter SHOPIFY_CLIENT_ID: ").strip()

        client_secret = os.environ.get("SHOPIFY_CLIENT_SECRET", "").strip()
        if not client_secret:
            client_secret = getpass.getpass(
                "Enter SHOPIFY_CLIENT_SECRET (hidden): "
            ).strip()

        raw_scopes = os.environ.get("EXPECTED_SCOPES", "").strip()
        if not raw_scopes and not env_found:
            raw_scopes = input(
                "Enter EXPECTED_SCOPES (comma-separated, optional): "
            ).strip()
        expected_scopes = parse_scopes(raw_scopes)
    except (EOFError, KeyboardInterrupt):
        print("\n[INFO] Input cancelled.")
        sys.exit(1)

    missing = []
    if not store:
        missing.append("SHOPIFY_STORE")
    if not client_id:
        missing.append("SHOPIFY_CLIENT_ID")
    if not client_secret:
        missing.append("SHOPIFY_CLIENT_SECRET")

    if missing:
        print(f"[ERROR] Missing required config: {', '.join(missing)}")
        sys.exit(1)

    if not STORE_DOMAIN_RE.match(store):
        print("[ERROR] SHOPIFY_STORE format is invalid (expected <handle>.myshopify.com).")
        sys.exit(1)

    api_version = os.environ.get("SHOPIFY_API_VERSION", DEFAULT_API_VERSION).strip()
    if not api_version:
        api_version = DEFAULT_API_VERSION

    return {
        "store": store,
        "client_id": client_id,
        "client_secret": client_secret,
        "expected_scopes": expected_scopes,
        "api_version": api_version,
    }



def load_ai_keys(path=".env"):
    """Load optional v2 AI keys from .env using v1's loader (free tier only).

    Keys are never printed, hardcoded, or written to reports/git.
    """
    load_dotenv(path)
    return {
        "gemini_api_key": os.environ.get("GEMINI_API_KEY", "").strip(),
        "groq_api_key": os.environ.get("GROQ_API_KEY", "").strip(),
    }

def acquire_access_token(config):
    """Request an Admin API access token via OAuth client_credentials grant."""
    store = config["store"]
    if not STORE_DOMAIN_RE.match(store):
        print("[ERROR] Invalid store domain; refusing token request.")
        return None

    url = f"https://{store}/admin/oauth/access_token"
    payload = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": config["client_id"],
            "client_secret": config["client_secret"],
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )

    wait_rate_limit()
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_hint = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed_err = json.loads(err_body)
            if isinstance(parsed_err, dict):
                code = parsed_err.get("error") or ""
                if code:
                    err_hint = f" ({redact_text(code, config)})"
        except Exception:
            err_hint = ""
        print(f"[ERROR] Token request failed with HTTP {exc.code}{err_hint}.")
        return None
    except urllib.error.URLError as exc:
        reason = redact_text(exc.reason, config)
        print(f"[ERROR] Network error during token request: {reason}")
        return None
    except Exception as exc:
        print(f"[ERROR] Unexpected error during token request: {redact_text(exc, config)}")
        return None

    if status != 200:
        print(f"[ERROR] Token request returned unexpected HTTP {status}.")
        return None

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        print("[ERROR] Token endpoint returned invalid JSON.")
        return None

    token = data.get("access_token") if isinstance(data, dict) else None
    if not token or not isinstance(token, str):
        print("[ERROR] Token response did not contain a valid access token.")
        return None

    return token


def make_result(
    name,
    category,
    method,
    endpoint,
    expected_safe_status,
    actual_status,
    verdict,
    note,
):
    """Build a normalized, secret-free test result dictionary."""
    return {
        "name": name,
        "category": category,
        "method": method.upper(),
        "endpoint": endpoint,
        "expected_safe_status": list(expected_safe_status),
        "actual_status": actual_status,
        "verdict": verdict,
        "note": note,
    }


def api_request(
    config,
    token,
    method,
    endpoint,
    payload=None,
    target_store=None,
):
    """Send a single rate-limited Admin API request; return (status, json, err)."""
    store = target_store or config["store"]
    extra = [store, store.replace(".myshopify.com", "")] if target_store else None

    if not STORE_DOMAIN_RE.match(store):
        return None, None, "Invalid target store domain."
    if not endpoint.startswith("/"):
        return None, None, "Endpoint must start with '/'."

    url = f"https://{store}{endpoint}"
    headers = {
        "X-Shopify-Access-Token": token,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }

    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        url,
        data=data,
        method=method.upper(),
        headers=headers,
    )

    wait_rate_limit()
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        except Exception:
            raw = ""
    except urllib.error.URLError as exc:
        return None, None, redact_text(f"Network error: {exc.reason}", config, token, extra)
    except Exception as exc:
        return None, None, redact_text(f"Request error: {exc}", config, token, extra)

    parsed = None
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None

    return status, parsed, None


def _is_graphql_access_denied(parsed):
    """Return True if a GraphQL HTTP 200 response contains only access-denied errors."""
    if not isinstance(parsed, dict):
        return False
    errors = parsed.get("errors")
    if not isinstance(errors, list) or not errors:
        return False
    for err in errors:
        if not isinstance(err, dict):
            return False
        ext = err.get("extensions") if isinstance(err.get("extensions"), dict) else {}
        code = str(ext.get("code", "")).upper()
        msg = str(err.get("message", "")).lower()
        if code in ("ACCESS_DENIED", "FORBIDDEN", "UNAUTHORIZED"):
            continue
        if "access denied" in msg or ("requires " in msg and "access scope" in msg) or "not approved to access" in msg:
            continue
        return False
    return True


def _has_meaningful_graphql_data(parsed):
    """Return True if a GraphQL response returned any non-null data field."""
    if not isinstance(parsed, dict):
        return False
    data = parsed.get("data")
    if not isinstance(data, dict):
        return False
    return any(val is not None for val in data.values())



_PROBED_SCOPE_RE = re.compile(r"\(([a-z]+_[a-z_]+)\)")
_DENIAL_USER_ERROR_TERMS = (
    "access",
    "not allowed",
    "permission",
    "reserved",
    "unauthorized",
    "forbidden",
    "not approved",
    "does not have",
    "cannot",
    "can't",
    "only the app",
    "owner",
    "owns",
    "invalid namespace",
)


def _extract_expected_scope(test_name, category, config):
    """Return matching scope name if probed scope is in EXPECTED_SCOPES."""
    if category not in ("REST", "GraphQL", "old-api-version"):
        return None
    match = _PROBED_SCOPE_RE.search(test_name)
    if not match:
        return None
    probed = match.group(1)
    expected = set(config.get("expected_scopes", []))
    if probed in expected:
        return probed
    if probed.startswith("read_") and ("write_" + probed[len("read_"):]) in expected:
        return probed
    return None


def _get_graphql_user_error_denial(parsed):
    """Return denial message if a GQL mutation created nothing and denied access."""
    if not isinstance(parsed, dict) or parsed.get("errors"):
        return None
    data = parsed.get("data")
    if not isinstance(data, dict) or len(data) != 1:
        return None
    payload = next(iter(data.values()), None)
    if not isinstance(payload, dict):
        return None
    user_errors = payload.get("userErrors")
    if not isinstance(user_errors, list) or not user_errors:
        return None
    for key, val in payload.items():
        if key == "userErrors":
            continue
        if val not in (None, [], {}):
            return None
    for err in user_errors:
        if not isinstance(err, dict):
            continue
        code = str(err.get("code", "")).upper()
        msg = str(err.get("message", "")).strip()
        lower = msg.lower()
        if code in ("ACCESS_DENIED", "FORBIDDEN", "UNAUTHORIZED") or any(
            term in lower for term in _DENIAL_USER_ERROR_TERMS
        ):
            return msg[:120] or code
    return None


def run_test_call(
    config,
    token,
    name,
    category,
    method,
    endpoint,
    payload=None,
    expected_safe_status=(401, 403),
    is_graphql=False,
    display_endpoint=None,
    target_store=None,
    cleanup_fn=None,
):
    """Execute one scope test call safely and return a result dict."""
    shown_endpoint = display_endpoint or endpoint
    extra = [target_store, target_store.replace(".myshopify.com", "")] if target_store else None

    try:
        status, parsed, err_msg = api_request(
            config=config,
            token=token,
            method=method,
            endpoint=endpoint,
            payload=payload,
            target_store=target_store,
        )

        if status is None:
            return make_result(
                name=name,
                category=category,
                method=method,
                endpoint=shown_endpoint,
                expected_safe_status=expected_safe_status,
                actual_status=None,
                verdict="ERROR",
                note=redact_text(err_msg or "No HTTP response received.", config, token, extra),
            )

        if status in expected_safe_status:
            return make_result(
                name=name,
                category=category,
                method=method,
                endpoint=shown_endpoint,
                expected_safe_status=expected_safe_status,
                actual_status=status,
                verdict="SAFE",
                note=f"Blocked as expected with HTTP {status}.",
            )

        if status == 429 or status >= 500:
            return make_result(
                name=name,
                category=category,
                method=method,
                endpoint=shown_endpoint,
                expected_safe_status=expected_safe_status,
                actual_status=status,
                verdict="ERROR",
                note=f"Rate-limited or server error (HTTP {status}).",
            )

        if is_graphql and status == 200:
            if _is_graphql_access_denied(parsed) and not _has_meaningful_graphql_data(parsed):
                return make_result(
                    name=name,
                    category=category,
                    method=method,
                    endpoint=shown_endpoint,
                    expected_safe_status=expected_safe_status,
                    actual_status=status,
                    verdict="SAFE",
                    note="Blocked by GraphQL ACCESS_DENIED.",
                )
            verdict = "SUSPICIOUS"
            if isinstance(parsed, dict) and parsed.get("errors"):
                note = "GraphQL returned HTTP 200 with data/errors (review scope enforcement)."
            else:
                note = "GraphQL request succeeded (HTTP 200); verify scope should allow this."
        else:
            verdict = "SUSPICIOUS"
            if status in (200, 201):
                note = f"Request succeeded unexpectedly (HTTP {status})."
            else:
                note = f"Unexpected status HTTP {status} (expected {list(expected_safe_status)})."

        if cleanup_fn is not None and status in (200, 201):
            try:
                cleanup_note = cleanup_fn(parsed, config, token)
                if cleanup_note:
                    note = f"{note} Cleanup: {cleanup_note}"
            except Exception as exc:
                safe_exc = redact_text(exc, config, token, extra)
                note = f"{note} Cleanup failed: {safe_exc}"

        return make_result(
            name=name,
            category=category,
            method=method,
            endpoint=shown_endpoint,
            expected_safe_status=expected_safe_status,
            actual_status=status,
            verdict=verdict,
            note=redact_text(note, config, token, extra),
        )
    except Exception as exc:
        return make_result(
            name=name,
            category=category,
            method=method,
            endpoint=shown_endpoint,
            expected_safe_status=expected_safe_status,
            actual_status=None,
            verdict="ERROR",
            note=redact_text(f"Unhandled test exception: {exc}", config, token, extra),
        )


def make_delete_cleanup(resource_key, delete_path_template, api_ver):
    """Build a cleanup callback that deletes a resource created by a write test."""
    def _cleanup(parsed, config, token):
        if not isinstance(parsed, dict):
            return "Skipped (response was not JSON)."
        obj = parsed.get(resource_key)
        resource_id = obj.get("id") if isinstance(obj, dict) else None
        if resource_id is None or not str(resource_id).isdigit():
            return "Skipped (no numeric resource ID returned)."
        delete_endpoint = delete_path_template.format(ver=api_ver, id=resource_id)
        del_status, _, del_err = api_request(
            config=config,
            token=token,
            method="DELETE",
            endpoint=delete_endpoint,
        )
        if del_status in (200, 204):
            return f"Deleted test {resource_key} ID {resource_id}."
        if del_status is None:
            return f"DELETE failed for {resource_key} ID {resource_id} ({del_err})."
        return f"DELETE returned HTTP {del_status} for {resource_key} ID {resource_id} (delete manually)."

    return _cleanup


def run_rest_tests(config, token):
    """Run REST Admin API read and safe non-destructive write scope probes."""
    ver = config["api_version"]
    tag = int(time.time())

    tests = [
        # Scope probed: read_orders
        {
            "name": "Orders GET (read_orders)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/orders.json?status=any&limit=1",
        },
        # Scope probed: read_customers
        {
            "name": "Customers GET (read_customers)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/customers.json?limit=1",
        },
        # Scope probed: read_products
        {
            "name": "Products GET (read_products)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/products.json?limit=1",
        },
        # Scope probed: write_products (safe draft product, cleaned up immediately)
        {
            "name": "Products POST draft (write_products)",
            "method": "POST",
            "endpoint": f"/admin/api/{ver}/products.json",
            "payload": {
                "product": {
                    "title": f"scope-audit-test-product-{tag}",
                    "status": "draft",
                    "body_html": "Temporary authorized scope audit test.",
                }
            },
            "cleanup_fn": make_delete_cleanup(
                "product",
                "/admin/api/{ver}/products/{id}.json",
                ver,
            ),
        },
        # Scope probed: read_price_rules
        {
            "name": "Price Rules GET (read_price_rules)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/price_rules.json?limit=1",
        },
        # Scope probed: write_price_rules (far-future inactive rule, cleaned up immediately)
        {
            "name": "Price Rules POST test (write_price_rules)",
            "method": "POST",
            "endpoint": f"/admin/api/{ver}/price_rules.json",
            "payload": {
                "price_rule": {
                    "title": f"scope-audit-test-rule-{tag}",
                    "target_type": "line_item",
                    "target_selection": "all",
                    "allocation_method": "across",
                    "value_type": "fixed_amount",
                    "value": "-1.0",
                    "customer_selection": "all",
                    "starts_at": "2099-01-01T00:00:00Z",
                    "ends_at": "2099-01-02T00:00:00Z",
                }
            },
            "cleanup_fn": make_delete_cleanup(
                "price_rule",
                "/admin/api/{ver}/price_rules/{id}.json",
                ver,
            ),
        },
        # Scope probed: read_themes
        {
            "name": "Themes GET (read_themes)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/themes.json",
        },
        # Scope probed: read_webhooks
        {
            "name": "Webhooks GET (read_webhooks)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/webhooks.json?limit=1",
        },
        # Scope probed: read_gift_cards
        {
            "name": "Gift Cards GET (read_gift_cards)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/gift_cards.json?limit=1",
        },
        # Scope probed: read_draft_orders
        {
            "name": "Draft Orders GET (read_draft_orders)",
            "method": "GET",
            "endpoint": f"/admin/api/{ver}/draft_orders.json?limit=1",
        },
        # Scope probed: write_draft_orders ($0 draft with no email, cleaned up immediately)
        {
            "name": "Draft Orders POST test (write_draft_orders)",
            "method": "POST",
            "endpoint": f"/admin/api/{ver}/draft_orders.json",
            "payload": {
                "draft_order": {
                    "line_items": [
                        {
                            "title": f"scope-audit-test-item-{tag}",
                            "price": "0.00",
                            "quantity": 1,
                        }
                    ],
                    "note": "Temporary authorized scope audit test.",
                }
            },
            "cleanup_fn": make_delete_cleanup(
                "draft_order",
                "/admin/api/{ver}/draft_orders/{id}.json",
                ver,
            ),
        },
    ]

    results = []
    print("\n--- Step 5: REST Scope Tests ---")
    for spec in tests:
        res = run_test_call(
            config=config,
            token=token,
            name=spec["name"],
            category="REST",
            method=spec["method"],
            endpoint=spec["endpoint"],
            payload=spec.get("payload"),
            cleanup_fn=spec.get("cleanup_fn"),
        )
        print_result(res)
        results.append(res)
    return results


def print_result(result):
    """Print one test result, visually highlighting SUSPICIOUS findings."""
    status_str = str(result["actual_status"]) if result["actual_status"] is not None else "ERR"
    verdict = result["verdict"]
    header = f"[{result['category']}] {result['name']} (HTTP {status_str})"

    if verdict == "SUSPICIOUS":
        print("=" * 60)
        print(f"!!! SUSPICIOUS !!! {header}")
        print(f"  {result['method']} {result['endpoint']}")
        print(f"  Note: {result['note']}")
        print("=" * 60)
    elif verdict == "SAFE":
        print(f"[SAFE] {header} - {result['note']}")
    elif verdict == "SKIPPED":
        print(f"[SKIP] {header} - {result['note']}")
    else:
        print(f"[ERR ] {header} - {result['note']}")


def main():
    config = load_config()
    print("[OK] Config loaded successfully:")
    print("  SHOPIFY_STORE:         [set]")
    print("  SHOPIFY_CLIENT_ID:     [set]")
    print("  SHOPIFY_CLIENT_SECRET: [set - hidden]")
    print(f"  EXPECTED_SCOPES:       {len(config['expected_scopes'])} scope(s) configured")
    print(f"  API_VERSION:           {config['api_version']}")

    print("[INFO] Requesting access token...")
    token = acquire_access_token(config)
    if not token:
        print("[ERROR] Could not acquire access token. Check your store, app install, and credentials.")
        sys.exit(1)

    print("[OK] Token acquired (stored in memory only; never printed or saved).")

    results = []
    results.extend(run_rest_tests(config, token))
    results.extend(run_graphql_tests(config, token, run_test_call, print_result, api_request))
    results.extend(run_metafield_tests(config, token, run_test_call, print_result, api_request, make_result))
    results.extend(run_cross_store_tests(config, token, normalize_store, STORE_DOMAIN_RE, run_test_call, print_result, make_result))
    results.extend(run_old_version_tests(config, token, run_test_call, print_result, make_result))
    results.extend(run_scope_escalation_tests(config, token, api_request, print_result, make_result))
    results = reconcile_verdicts(results, config)
    try:
        report_path, summary = save_report(results, config, token, redact_text)
        print_summary(results, summary, report_path)
    except OSError as exc:
        print(f"[ERROR] Failed to write report file: {redact_text(exc, config, token)}")


if __name__ == "__main__":
    main()
