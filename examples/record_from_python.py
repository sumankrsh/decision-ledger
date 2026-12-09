"""Record one AI-assisted decision from Python, then verify the ledger.

Run from the project folder:  python examples/record_from_python.py my-ledger
"""

from __future__ import annotations

import sys

from decision_ledger import Ledger, verify_file

folder = sys.argv[1] if len(sys.argv) > 1 else "my-ledger"
ledger = Ledger(folder)

# 1. What the AI system decided. Store a reference to the input, not the input itself.
decision = ledger.record_decision(
    system="claims-triage",
    input_ref="claim/CLM-55012",
    model={"name": "fraud-signal", "version": "3.2.0"},
    prompt_version="claim-summary-v7",
    output="refer",
    confidence=0.64,
    explanation="Two claims on the same policy within 30 days; repair estimate above the regional median.",
)

# 2. The person who reviewed it, and what they did.
ledger.record_review(
    decision.decision_id,
    reviewer="claims-handler-12",
    action="override",
    reason="Second claim is a follow-up repair on the same incident, confirmed with the garage.",
)

# 3. What was finally done.
ledger.record_outcome(decision.decision_id, outcome="paid")

result = verify_file(ledger.path)
print(f"Recorded {decision.decision_id}. Ledger verifies: {result.ok}. Head: {result.head_seq} {result.head}")
