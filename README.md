scope-audit
 Authorized scope only.
Critical systems. No noise.

An AI-assisted security audit engine built for authorized bug bounty research.
It plans, waits for human approval, then executes only what was approved.
What it does • Shopify OAuth scope enforcement audit ◦ REST, GraphQL, metafields, cross-store, old API versions ◦ Scope escalation and expected-scope reconciliation • General web audit ◦ Read-only checks for headers, exposure, and misconfiguration • AI planner + checker workflow ◦ Planner proposes. Human approves. Checker verifies. Runner executes. • Fail-closed by design ◦ Unclear scope, unclear permission, unclear target = no execution  Core rule
No approval. No execution.
No scope. No test.
No permission. No entry.
Setup
Create a local .env file. Never commit it.

GEMINI_API_KEY=your_key_here
GROQ_API_KEY=your_key_here

API keys stay local. They are never printed, never saved in reports, never pushed.
Usage
python3 v4_run.py

Give the target URL and the program scope/rules.
The engine classifies the target, selects the module, shows the plan, and waits.
Disclaimer
For authorized security research only.
Test only systems you own or have explicit permission to test.
Unauthorized use is strictly prohibited.

Break to protect better.
