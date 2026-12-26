# scope-audit

`scope-audit` is a Python 3 standard-library-only CLI tool for **authorized** testing of Shopify app OAuth scope enforcement on **your own Shopify stores only**. It uses zero third-party packages (`pip` is not required) and runs directly on Termux (Debian) on Android.

## Disclaimer

This tool is strictly for **authorized security and QA testing** on Shopify stores and apps that you own or have explicit written permission to test. Do not run it against any store or app you do not own or lack authorization to assess. You are responsible for complying with applicable laws and Shopify's Terms of Service / bug bounty program rules.

## Features

- **Zero external dependencies:** Uses only Python 3 standard library (`urllib.request`, `urllib.error`, `urllib.parse`, `json`, `os`, `re`, `sys`, `time`, `datetime`, `getpass`).
- **42 scope-enforcement checks across 6 categories:**
  1. `REST` — Orders, customers, products (GET + draft POST), price rules (GET + far-future POST), themes, webhooks, gift cards, draft orders (GET + `$0.00` POST)
  2. `GraphQL` — Matching queries and safe mutations (`productCreate`, `discountCodeBasicCreate`, `draftOrderCreate`)
  3. `metafields` — Write isolation across `$app:scope_audit`, `custom`, `global`, and a simulated foreign app namespace (`app--999999999--scope_audit`)
  4. `cross-store` *(optional)* — Attempts read-only reuse of Store A's token against a second store you own (`SHOPIFY_STORE_B`)
  5. `old-api-version` — Repeats sample read-only REST and GraphQL probes against older API versions (`2024-04`, `2024-10` by default)
  6. `scope-escalation` — Compares actual granted scopes from REST `/admin/oauth/access_scopes.json` and GraphQL `currentAppInstallation.accessScopes` against `EXPECTED_SCOPES` and checks REST/GraphQL parity
- **Safety defaults:**
  - `0.5s` delay between API calls to reduce HTTP `429` rate limits
  - Automatic cleanup (`DELETE` / delete mutations) for any resource created during write tests
  - Access token held **in memory only** (never written to disk, never printed)
  - Store name, Client ID, Client Secret, and token are redacted from console logs and JSON reports
  - Every API call is wrapped in `try/except` so a single failure does not abort the run

## Project Layout

- `audit.py` — Main CLI entry point, `.env` loader, token retrieval, rate limiter, and REST tests
- `graphql_tests.py` — GraphQL scope tests and mutation cleanup
- `metafield_tests.py` — Metafield namespace isolation tests and cleanup
- `cross_store_tests.py` — Optional Store A → Store B token reuse checks
- `old_version_tests.py` — Older Admin API version checks
- `scope_escalation_tests.py` — Granted vs. expected scope checks
- `reporting.py` — Verdict reconciliation, secret-free JSON report writer, and summary printer
- `report/` — Holds generated JSON reports (ignored by Git except `report/.gitkeep`)

## Termux Setup

Create your local `.env` file (already excluded by `.gitignore`):

```bash
cat > .env << 'EOF'
SHOPIFY_STORE=your-dev-store.myshopify.com
SHOPIFY_CLIENT_ID=your_client_id_here
SHOPIFY_CLIENT_SECRET=your_client_secret_here
EXPECTED_SCOPES=read_products

# Optional: second store YOU also own (for cross-store token isolation check)
# SHOPIFY_STORE_B=your-second-store.myshopify.com

# Optional overrides
# SHOPIFY_API_VERSION=2026-07
# OLD_API_VERSIONS=2024-04,2024-10


## v2 - AI-Assisted Test Suggestions

Flow: PLANNER (Gemini) -> HUMAN APPROVAL -> CHECKER (Groq) -> RUNNER (v1 engine)

- GEMINI_API_KEY and GROQ_API_KEY go in .env only, never committed or printed
- Optional: GROQ_MODEL=openai/gpt-oss-20b
- Free tier only for both APIs, no paid plan or card
- Every AI-suggested test needs explicit human approval before it runs
- Checker is fail-closed, runner only runs approved and checker-passed tests
- Results are tagged ai_suggested=true in the JSON report

Run: python3 v2_main.py
