# scope-audit

An authorization-gated security verification engine.

scope-audit does not scan. It does not probe blindly. It verifies — precisely, deliberately, and only where explicit permission exists. Every module in this engine is built around a single non-negotiable premise: a system that could be tested is not the same as a system that may be tested. scope-audit treats that distinction as a hard boundary, not a guideline.

This is not a convenience script. It is a controlled instrument for verifying that declared permissions — OAuth scopes, bug-bounty program rules, authorization boundaries — are actually enforced the way they claim to be. Nothing more.

---
> ⚠️ RESTRICTED USE NOTICE
This engine is built exclusively for testing systems the operator owns or has explicit, documented authorization to test. It is not a general-purpose scanner, and it will refuse to act the moment that authorization becomes uncertain. Misuse of this tool outside those boundaries is the sole responsibility of the operator, not the engine.
---

## What This Is

scope-audit exists to answer one question with evidence, not assumption: does this system actually enforce the permissions it claims to enforce?

An application may declare that it only has read access. A bug-bounty program may claim automated testing is welcome within a defined scope. An OAuth token may be issued with a specific, limited set of scopes. scope-audit exists to test whether those claims hold up under direct, careful, authorized examination — and to stop immediately the instant that authorization is unclear.

It is built as a layered engine, not a flat script: a classification layer decides whether anything should run at all, an orchestration layer decides what is eligible to run, a human approval layer decides what actually will, and only then does an execution layer act — one step, one test, one request at a time.

---

## The Control Model: Plan → Approve → Verify → Execute

No test in this engine runs by itself. Every single action passes through a four-stage chain, and no stage can be skipped, shortened, or bypassed:

| Stage | Actor | Responsibility |
|---|---|---|
| Plan | AI Planner | Proposes candidate tests based on prior results and declared scope — proposes only, never executes |
| Approve | Human Operator | Reviews each proposed test individually and explicitly approves or rejects it |
| Verify | AI Checker | Independently re-examines every approved test against safety and scope constraints — fails closed on any doubt |
| Execute | Runner | Carries out only tests that are both human-approved and checker-verified |

There is no configuration flag, environment variable, or hidden mode that collapses this chain. Auto-approval does not exist in this engine, by design.

---

## The Fail-Closed Principle
If scope, authorization, or intent is unclear — nothing executes.
This is the single most important rule in the entire engine, and it governs every module equally:

- Ambiguous scope → no execution
- Unclear authorization status → no execution
- A bug-bounty program's rules that don't explicitly permit automated testing → no execution, manual checklist only
- A target not explicitly present in the authorization allowlist → no execution

scope-audit is deliberately biased toward refusal. An engine that occasionally does nothing when it could have acted is acceptable. An engine that occasionally acts when it shouldn't have is not.

---

## Module I — Shopify OAuth Scope Audit

Verifies that a Shopify app's granted OAuth scopes are enforced exactly as declared — no more, no less. Coverage includes:

- REST endpoint scope verification across orders, customers, products, discounts, themes, webhooks, gift cards, and draft orders
- GraphQL query and mutation scope verification, tested independently from REST since enforcement can differ
- Metafield namespace isolation checks, confirming writes cannot escape into namespaces the app was never granted
- Cross-store token isolation checks, confirming a token issued for one store cannot be used against another
- Legacy API version behavior checks, confirming older API versions enforce scopes identically to current ones
- OAuth scope-escalation detection, flagging any granted scope beyond what was explicitly requested

Every result is classified against the declared scopes — a blocked (403) response is the expected, safe outcome; an unexpectedly permitted (200/201) response is flagged and isolated for review.

---

## Module II — General Web Audit

A read-only security baseline engine for any explicitly authorized web target. It never writes, submits, or modifies state. Coverage includes:

- HTTPS enforcement and redirect integrity
- Security header posture (HSTS, CSP, X-Frame-Options, Referrer-Policy, and related headers)
- Cookie flag integrity (Secure, HttpOnly, SameSite), evaluated by risk-relevant cookie classification
- TLS and certificate health (protocol version, expiry, hostname matching)
- CORS policy safety, specifically flagging dangerous origin-reflection-with-credentials configurations
- Server banner disclosure levels
- Exposed-file detection across known sensitive paths
- security.txt presence, for informational completeness

Nothing in this module can alter a target. It observes, classifies, and reports — nothing else.

---

## Module III — Orchestrator (Scope-Aware Routing)

Before any module runs, the orchestrator performs a cold, text-based classification pass. Given a target URL plus the pasted scope, rules, and reward text of an authorization document — such as a published bug-bounty program policy — it determines:

- Whether the target is in scope
- Whether automated testing is explicitly permitted
- What the reward status implies, for context only

Based on this classification and the detected target type, the orchestrator builds an execution plan — a list of exactly which modules or checks are eligible to run, each with a stated reason — and presents it to the operator for individual, per-item approval before any module is engaged. If classification is ambiguous at any point, the plan is empty by design.

---

## Safety Rules

These rules are structural, not optional settings:

- Rate-limited by default. Every request to a target is deliberately paced — this engine does not flood.
- Own-account and authorized-target only. No module will act against a target that is not explicitly authorized.
- No auto-approval path exists. Every proposed test requires a distinct, explicit human decision.
- Secrets are never printed, logged, or written to any report. Tokens, client secrets, API keys, and cookie values are excluded from every output surface the engine produces — console, logs, and saved reports alike.

---

## Setup

Configuration is environment-based. No credential is ever hardcoded, printed, or committed. Populate a .env file using placeholders as a template:

```env
SHOPIFY_CLIENT_ID=your_client_id_here
SHOPIFY_CLIENT_SECRET=your_client_secret_here
GEMINI_API_KEY=your_gemini_key_here
GROQ_API_KEY=your_groq_key_here
EXPECTED_SCOPES=your_expected_scopes_here
```

None of these values are ever committed to version control, printed to the console, or written into any generated report.

## Usage

1. Provide the target and, where applicable, the authorization document text (scope, rules, reward policy).
2. The classification layer determines whether anything is eligible to proceed.
3. The orchestrator builds a proposed execution plan from eligible modules.
4. The operator reviews and approves or rejects each proposed item individually.
5. Approved items pass through independent verification before execution.
6. Only verified, approved items execute — sequentially, rate-limited, one at a time.

Run the engine with:

```bash
python3 v4_run.py
```

At every step prior to execution, the engine can be stopped by refusing approval. Nothing proceeds silently.

## Report Output

Every run produces a structured JSON report containing, for each test or check:

- Name — what was tested
- Verdict — the classified outcome (safe, baseline, suspicious, inconclusive)
- Evidence — a short, factual note supporting the verdict

Reports never contain: access tokens, client secrets, API keys, cookie values, response bodies, or any other credential or raw payload data. A report is evidence of what was tested and what was found — never a record of how to re-access the target.

## Roadmap

Direction, not commitment — these reflect where the engine's architecture is already heading, not guaranteed features on a timeline:

- Deeper AI-assisted test planning, informed by accumulated historical report data
- Expansion of the general web audit module's check library
- Broader, more nuanced scope-and-rules classification for authorization documents
- Tighter cross-module reconciliation between verdicts and declared permissions

Nothing above is promised. It is the trajectory the current design supports.

## Disclaimer

Authorized scope only. No permission, no entry.

This engine must be run exclusively against systems the operator owns outright or has explicit, documented authorization to test. Running it against any other target may violate applicable law, regardless of intent. The safeguards built into this engine — fail-closed classification, mandatory human approval, independent verification, strict allowlisting — reduce operational risk. They do not transfer legal responsibility away from the operator. That responsibility remains, entirely and at all times, with the person running this engine.

Break to protect better.
