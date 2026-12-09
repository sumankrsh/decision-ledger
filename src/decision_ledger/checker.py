"""Rebuild each decision's trail from the ledger and check it against a policy."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .ledger import LEDGER_FILE, Entry, Ledger, VerifyResult, verify_file
from .policy import SEVERITIES, Policy, get_path, is_present

SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass
class Trail:
    """One decision with its reviews and outcomes, in ledger order."""

    decision: Entry
    reviews: list[Entry] = field(default_factory=list)
    outcomes: list[Entry] = field(default_factory=list)
    erasure: Entry | None = None

    @property
    def id(self) -> str:
        return str(self.decision.decision_id)

    @property
    def erased(self) -> bool:
        return self.decision.erased

    @property
    def system(self) -> str | None:
        value = get_path(self.decision.payload, "system")
        return str(value) if value is not None else None

    @property
    def model_label(self) -> str:
        name = get_path(self.decision.payload, "model.name")
        version = get_path(self.decision.payload, "model.version")
        if name is None and version is None:
            return "(not recorded)"
        return f"{name or '?'} {version or '?'}"

    @property
    def last_review(self) -> Entry | None:
        live = [r for r in self.reviews if not r.erased]
        return live[-1] if live else (self.reviews[-1] if self.reviews else None)

    @property
    def overridden(self) -> bool:
        return any((r.payload or {}).get("action") == "override" for r in self.reviews)

    @property
    def final_outcome(self) -> Any:
        for entry in reversed(self.outcomes):
            if entry.payload is not None:
                return entry.payload.get("outcome")
        return None


def build_trails(entries: list[Entry]) -> list[Trail]:
    trails: dict[str, Trail] = {}
    by_seq: dict[int, Entry] = {}
    for entry in entries:
        by_seq[entry.seq] = entry
        if entry.kind == "decision" and entry.decision_id:
            trails[entry.decision_id] = Trail(entry)
        elif entry.kind in ("review", "outcome") and entry.decision_id in trails:
            target = trails[entry.decision_id]
            (target.reviews if entry.kind == "review" else target.outcomes).append(entry)
        elif entry.kind == "erasure" and entry.payload:
            for seq in entry.payload.get("seqs", []):
                erased = by_seq.get(int(seq))
                if erased is not None and erased.kind == "decision" and erased.decision_id in trails:
                    trails[erased.decision_id].erasure = entry
    return list(trails.values())


@dataclass
class Finding:
    rule: str
    severity: str
    decision_id: str | None
    seq: int | None
    message: str
    article: str


@dataclass
class Coverage:
    requirement: str
    field: str
    on: str
    article: str
    applicable: int = 0
    present: int = 0

    @property
    def missing(self) -> int:
        return self.applicable - self.present


@dataclass
class ModelStats:
    label: str
    decisions: int = 0
    reviewed: int = 0
    overridden: int = 0

    @property
    def override_rate(self) -> float | None:
        return self.overridden / self.reviewed if self.reviewed else None


@dataclass
class CheckResult:
    policy: Policy
    as_of: datetime
    verify: VerifyResult
    trails: list[Trail]
    findings: list[Finding]
    coverage: list[Coverage]
    models: list[ModelStats]
    outputs: Counter
    first_at: str | None
    last_at: str | None

    def counts(self) -> dict[str, int]:
        counts = Counter(f.severity for f in self.findings)
        return {s: counts.get(s, 0) for s in SEVERITIES}

    @property
    def live(self) -> list[Trail]:
        return [t for t in self.trails if not t.erased]

    @property
    def reviewed(self) -> int:
        return sum(1 for t in self.live if t.reviews)

    @property
    def overridden(self) -> int:
        return sum(1 for t in self.live if t.overridden)

    def worst(self) -> str | None:
        if not self.findings:
            return None
        return min((f.severity for f in self.findings), key=SEVERITY_RANK.__getitem__)

    def fails(self, threshold: str) -> bool:
        if threshold == "never":
            return False
        limit = SEVERITY_RANK[threshold]
        return any(SEVERITY_RANK[f.severity] <= limit for f in self.findings)


def _days(delta: timedelta) -> float:
    return delta.total_seconds() / 86400


def check(entries: list[Entry], verify: VerifyResult, policy: Policy, as_of: datetime) -> CheckResult:
    trails = build_trails(entries)
    findings: list[Finding] = []
    for problem in verify.problems:
        findings.append(
            Finding("DL001", "critical", None, problem.seq, f"{problem.code}: {problem.message}", "integrity")
        )

    coverage = {r.id: Coverage(r.id, r.field, r.on, r.article) for r in policy.requirements}
    models: dict[str, ModelStats] = {}
    outputs: Counter = Counter()
    retention = policy.retention

    for trail in trails:
        decision = trail.decision
        age = _days(as_of - decision.time)
        # Retention applies to erased and live trails alike.
        if trail.erased:
            if trail.erasure is not None:
                kept = _days(trail.erasure.time - decision.time)
                if kept < retention.min_days:
                    findings.append(
                        Finding(
                            "DL501",
                            "high",
                            trail.id,
                            decision.seq,
                            f"erased after {kept:.0f} days; the policy keeps records for at least {retention.min_days}",
                            retention.article,
                        )
                    )
            continue
        max_days = retention.max_for(trail.system)
        if max_days is not None and age > max_days:
            findings.append(
                Finding(
                    "DL502",
                    "medium",
                    trail.id,
                    decision.seq,
                    f"{age:.0f} days old, past the {max_days}-day retention limit; run purge",
                    "storage limit",
                )
            )

        payloads: dict[str, list[Entry]] = {"decision": [decision], "review": trail.reviews, "outcome": trail.outcomes}
        for requirement in policy.requirements:
            for entry in payloads[requirement.on]:
                if entry.erased or not requirement.applies(entry.payload or {}):
                    continue
                cov = coverage[requirement.id]
                cov.applicable += 1
                if is_present(get_path(entry.payload, requirement.field)):
                    cov.present += 1
                else:
                    findings.append(
                        Finding(
                            requirement.id,
                            requirement.severity,
                            trail.id,
                            entry.seq,
                            f"{requirement.on} has no {requirement.field}",
                            requirement.article,
                        )
                    )

        payload = decision.payload or {}
        reason = policy.review.needs_review(payload)
        if reason and not trail.reviews:
            findings.append(
                Finding(
                    "DL401",
                    policy.review.severity,
                    trail.id,
                    decision.seq,
                    f"needs human review ({reason}) but none is recorded",
                    policy.review.article,
                )
            )
        if trail.reviews and trail.outcomes:
            first_outcome = trail.outcomes[0].seq
            if all(r.seq > first_outcome for r in trail.reviews) and reason:
                findings.append(
                    Finding(
                        "DL403",
                        "medium",
                        trail.id,
                        first_outcome,
                        "outcome was recorded before the human review",
                        policy.review.article,
                    )
                )
        if not trail.outcomes and policy.open_after_days is not None and age > policy.open_after_days:
            findings.append(
                Finding(
                    "DL402",
                    "medium",
                    trail.id,
                    decision.seq,
                    f"no outcome recorded {age:.0f} days after the decision",
                    "Art. 26(5)",
                )
            )

        label = trail.model_label
        stats = models.setdefault(label, ModelStats(label))
        stats.decisions += 1
        if trail.reviews:
            stats.reviewed += 1
            if trail.overridden:
                stats.overridden += 1
        outputs[str(payload.get("output", "(none)"))] += 1

    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.rule, f.seq or 0))
    times = [e.at for e in entries if e.kind == "decision"]
    return CheckResult(
        policy=policy,
        as_of=as_of,
        verify=verify,
        trails=trails,
        findings=findings,
        coverage=list(coverage.values()),
        models=sorted(models.values(), key=lambda m: m.label),
        outputs=outputs,
        first_at=min(times) if times else None,
        last_at=max(times) if times else None,
    )


def check_folder(folder: str | Path, policy: Policy, as_of: datetime, **verify_args: Any) -> CheckResult:
    folder = Path(folder)
    verify = verify_file(folder / LEDGER_FILE, **verify_args)
    entries = Ledger(folder).entries() if not any(p.code == "unreadable" for p in verify.problems) else []
    return check(entries, verify, policy, as_of)


def rules_table(policy: Policy) -> list[tuple[str, str, str, str]]:
    """(id, severity, what it checks, article) for every rule the checker runs."""
    rows = [("DL001", "critical", "The ledger verifies: every hash, link and payload digest matches", "integrity")]
    for r in policy.requirements:
        cond = f" when {', '.join(f'{k} is {v}' for k, v in r.when.items())}" if r.when else ""
        rows.append((r.id, r.severity, f"Each {r.on} has {r.field}{cond}", r.article))
    review = policy.review
    triggers = []
    if review.outputs:
        outs = review.outputs
        triggers.append("output is " + (", ".join(outs[:-1]) + " or " + outs[-1] if len(outs) > 1 else outs[0]))
    if review.confidence_below is not None:
        triggers.append(f"confidence < {review.confidence_below}")
    rows.append(
        (
            "DL401",
            review.severity,
            "A person reviewed it when " + ", or ".join(triggers or ["required"]),
            review.article,
        )
    )
    if policy.open_after_days is not None:
        rows.append(("DL402", "medium", f"An outcome is recorded within {policy.open_after_days} days", "Art. 26(5)"))
    rows.append(("DL403", "medium", "The review comes before the outcome", review.article))
    rows.append(
        ("DL501", "high", f"Nothing is erased before {policy.retention.min_days} days", policy.retention.article)
    )
    rows.append(("DL502", "medium", "Nothing is kept past the retention limit", "storage limit"))
    return rows
