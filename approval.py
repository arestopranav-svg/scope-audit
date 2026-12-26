#!/usr/bin/env python3
"""v2 mandatory human approval gate for AI-proposed scope-audit tests."""


def prompt_human_approval(proposed_tests):
    """Prompt the user to explicitly approve or reject each proposed test.

    Returns (approved_list, rejected_list). Fail-closed: invalid input
    re-prompts, and EOF/Ctrl+C rejects the current and all remaining tests.
    No auto-approve or bypass option exists by design.
    """
    approved = []
    rejected = []

    if not proposed_tests:
        print("[INFO] No proposed tests to review.")
        return approved, rejected

    total = len(proposed_tests)
    for idx, test in enumerate(proposed_tests, start=1):
        print("\n" + "-" * 60)
        print(f"Proposed test {idx}/{total}")
        print("-" * 60)
        print(f"  Name            : {test.get('name', '')}")
        print(f"  Category        : {test.get('category', '')}")
        print(f"  HTTP Method     : {test.get('http_method', '')}")
        print(f"  Target          : {test.get('target', '')}")
        print(f"  Rationale       : {test.get('rationale', '')}")
        print(f"  Creates resource: {bool(test.get('creates_resource', False))}")
        print(f"  Cleanup needed  : {test.get('cleanup_needed', '')}")

        decision = None
        while decision is None:
            try:
                raw = input("Decision [approve/y or reject/n]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n[INFO] Input interrupted — rejecting remaining test(s).")
                for rem in proposed_tests[idx - 1 :]:
                    rejected.append(
                        {"name": str(rem.get("name", "")), "reason": "human rejected"}
                    )
                    print(f"[REJECTED] {rem.get('name', '')} (reason: human rejected)")
                return approved, rejected

            if raw in ("approve", "y"):
                decision = "approve"
            elif raw in ("reject", "n"):
                decision = "reject"
            else:
                print("[WARN] Please type 'approve' (y) or 'reject' (n).")

        if decision == "approve":
            approved_copy = dict(test)
            approved_copy["human_approved"] = True
            approved.append(approved_copy)
            print(f"[APPROVED] {test.get('name', '')}")
        else:
            rejected.append(
                {"name": str(test.get("name", "")), "reason": "human rejected"}
            )
            print(f"[REJECTED] {test.get('name', '')} (reason: human rejected)")

    print(
        f"\n[INFO] Approval summary: {len(approved)} approved, "
        f"{len(rejected)} rejected."
    )
    return approved, rejected


def main():
    """Standalone test using mock proposed tests (never calls any API)."""
    mock_tests = [
        {
            "name": "Locations GET (read_locations)",
            "category": "REST",
            "http_method": "GET",
            "target": "/admin/api/2026-07/locations.json?limit=1",
            "rationale": "Checks whether read_locations is unexpectedly accessible.",
            "creates_resource": False,
            "cleanup_needed": "None (read-only)",
        },
        {
            "name": "ScriptTags GET (read_script_tags)",
            "category": "REST",
            "http_method": "GET",
            "target": "/admin/api/2026-07/script_tags.json?limit=1",
            "rationale": "Verifies read_script_tags scope enforcement.",
            "creates_resource": False,
            "cleanup_needed": "None (read-only)",
        },
        {
            "name": "Draft Order mock POST (write_draft_orders)",
            "category": "REST",
            "http_method": "POST",
            "target": "/admin/api/2026-07/draft_orders.json",
            "rationale": "Mock write test to verify cleanup display during approval.",
            "creates_resource": True,
            "cleanup_needed": "DELETE /admin/api/2026-07/draft_orders/{id}.json immediately",
        },
    ]

    print("[INFO] Running standalone approval loop test (mock data only).")
    approved, rejected = prompt_human_approval(mock_tests)

    print("\nCarried forward to checker stage (approved only):")
    for t in approved:
        print(f"  - {t['name']} (human_approved={t.get('human_approved')})")
    print("Rejected (logged only, NOT passed forward):")
    for r in rejected:
        print(f"  - {r['name']} (reason: {r['reason']})")


if __name__ == "__main__":
    main()
