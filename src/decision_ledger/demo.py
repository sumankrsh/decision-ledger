"""A synthetic loan-triage service that writes to a ledger, with planted record-keeping gaps.

Everything here is made up: applicants, amounts, models, reviewers and outcomes.
The same seed always writes a byte-identical ledger.

The service scores each application with a rule-based model, asks a drafting step
(standing in for an LLM) for a short explanation, and sends declines and
low-confidence decisions to a credit officer. Model 1.5.0 replaces 1.4.0 on 1 July.
The gaps planted for `check` to find:

- the first decisions after the 1.5.0 release were logged without a prompt version;
- an "auto-decline" path skipped review for a few high-confidence declines;
- two overrides were recorded without a reason, and one review without a reviewer;
- two decisions were never closed with an outcome;
- one decision was logged without its explanation.
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from .ledger import Ledger, LedgerError
from .policy import default_policy_text

SYSTEM = "loan-triage"
START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
RELEASE_150 = datetime(2026, 7, 1, tzinfo=UTC)
COUNT = 64
REVIEWERS = ["credit-officer-01", "credit-officer-02", "credit-officer-03", "credit-officer-04"]
RETENTION_DAYS = 240


def score(rng: random.Random, version: str) -> tuple[float, dict[str, float | int]]:
    income = rng.randrange(18_000, 140_000, 500)
    amount = rng.randrange(2_000, 60_000, 250)
    dti = round(rng.uniform(0.05, 0.65), 2)
    history = rng.randrange(3, 240)
    missed = rng.choice([0, 0, 0, 0, 1, 1, 2, 3, 5])
    raw = 0.55 + 0.25 * min(income / 90_000, 1.5) - 0.7 * dti + 0.12 * min(history / 120, 1.0) - 0.09 * missed
    raw -= 0.25 * min(amount / max(income, 1), 1.0)
    if version == "1.5.0":
        raw -= 0.06  # The new version declines more borderline cases.
    features = {"income": income, "amount": amount, "dti": dti, "history_months": history, "missed_payments": missed}
    return max(0.01, min(0.99, raw)), features


def explanation(output: str, features: dict[str, float | int]) -> str:
    reasons = []
    if features["dti"] > 0.4:
        reasons.append(f"debt-to-income of {features['dti']:.0%}")
    if features["missed_payments"]:
        reasons.append(f"{features['missed_payments']} missed payments")
    if features["history_months"] < 24:
        reasons.append(f"{features['history_months']} months of credit history")
    if not reasons:
        reasons.append("income covers the requested amount")
    verb = "Supports approval" if output == "approve" else "Points to decline"
    return f"{verb}: " + "; ".join(reasons) + "."


def demo_policy() -> str:
    data = yaml.safe_load(default_policy_text())
    data["retention"]["systems"] = {SYSTEM: RETENTION_DAYS}
    header = (
        "# Policy for the synthetic loan-triage demo: the built-in eu-ai-act policy\n"
        f"# with a {RETENTION_DAYS}-day retention limit for loan-triage records.\n"
    )
    return header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)


def build_demo(folder: str | Path, seed: int = 7) -> Ledger:
    folder = Path(folder)
    if (folder / "ledger.jsonl").exists():
        raise LedgerError(f"{folder} already holds a ledger")
    rng = random.Random(seed)
    salts = random.Random(seed + 1)
    ledger = Ledger(folder, salt_source=lambda: f"{salts.getrandbits(128):032x}")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "policy.yaml").write_text(demo_policy(), encoding="utf-8")

    events: list[tuple[datetime, int, str, str, dict]] = []
    when = START
    after_release = 0
    auto_declines = 0
    for n in range(1, COUNT + 1):
        when = when + timedelta(days=rng.choice([3, 4, 5, 6]), hours=rng.randrange(0, 8), minutes=rng.randrange(60))
        version = "1.5.0" if when >= RELEASE_150 else "1.4.0"
        s, features = score(rng, version)
        output = "approve" if s >= 0.5 else "decline"
        confidence = round(s if output == "approve" else 1 - s, 2)
        decision_id = f"LT-2026-{n:04d}"
        payload = {
            "system": SYSTEM,
            "input_ref": f"application/APP-{20400 + n * 7}",
            "model": {"name": "triage-score", "version": version},
            "prompt_version": "triage-note-v3",
            "output": output,
            "confidence": confidence,
            "explanation": explanation(output, features),
            "features": features,
        }
        if version == "1.5.0":
            after_release += 1
            if after_release <= 6:
                del payload["prompt_version"]  # Logging bug after the release.
        if n == 23:
            del payload["explanation"]  # The drafting step timed out.
        events.append((when, 0, "decision", decision_id, payload))

        needs_review = output == "decline" or confidence < 0.8
        skip_review = output == "decline" and confidence >= 0.8 and auto_declines < 3 and n > 30
        if skip_review:
            auto_declines += 1
        final = output
        if needs_review and not skip_review:
            reviewed_at = when + timedelta(hours=rng.randrange(2, 30))
            override_chance = 0.4 if version == "1.5.0" else 0.15
            action = "override" if rng.random() < override_chance else "accept"
            final = ("decline" if output == "approve" else "approve") if action == "override" else output
            review = {"reviewer": rng.choice(REVIEWERS), "action": action, "final": final}
            if action == "override":
                review["reason"] = rng.choice(
                    [
                        "Recent salary increase confirmed by payslip, not yet in bureau data.",
                        "Missed payments relate to a closed account in dispute.",
                        "Applicant's income is irregular; affordability not shown.",
                        "Guarantor provided; risk acceptable.",
                    ]
                )
            events.append((reviewed_at, 1, "review", decision_id, review))
            outcome_at = reviewed_at + timedelta(hours=rng.randrange(1, 24))
        else:
            outcome_at = when + timedelta(minutes=rng.randrange(2, 30))
        if n in (41, 58):
            continue  # Never closed.
        events.append(
            (outcome_at, 2, "outcome", decision_id, {"outcome": "approved" if final == "approve" else "declined"})
        )

    # Plant the review gaps on specific overrides and reviews.
    overrides = [e for e in events if e[2] == "review" and e[4]["action"] == "override"]
    for event in overrides[-3:-1]:
        event[4].pop("reason", None)
    reviews = [e for e in events if e[2] == "review" and e[4]["action"] == "accept"]
    if reviews:
        reviews[len(reviews) // 2][4]["reviewer"] = ""

    for when, _, kind, decision_id, payload in sorted(events, key=lambda e: (e[0], e[1])):
        if kind == "decision":
            ledger.record_decision(payload, decision_id=decision_id, at=when)
        elif kind == "review":
            ledger.record_review(decision_id, payload, at=when)
        else:
            ledger.record_outcome(decision_id, payload, at=when)
    return ledger


def tamper_copy(source: str | Path, target: str | Path, decision_id: str = "LT-2026-0046") -> str:
    """Copy a ledger and flip one decision's output, as someone editing the file would."""
    import json
    import shutil

    source, target = Path(source), Path(target)
    shutil.copytree(source, target)
    lines = (target / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        data = json.loads(line)
        if data.get("kind") == "decision" and data.get("decision_id") == decision_id:
            before = data["payload"]["output"]
            data["payload"]["output"] = "approve" if before == "decline" else "decline"
            lines[i] = json.dumps(data, sort_keys=True, ensure_ascii=False)
            (target / "ledger.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
            return f"{decision_id}: output {before} -> {data['payload']['output']}"
    raise LedgerError(f"no decision {decision_id}")
