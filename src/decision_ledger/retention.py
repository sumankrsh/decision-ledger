"""Plan and apply retention: erase the payloads of decisions past their retention limit."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .checker import build_trails
from .ledger import Ledger, LedgerError, iso
from .policy import Policy


@dataclass
class PurgeItem:
    decision_id: str
    system: str | None
    decided_at: str
    age_days: int
    max_days: int
    seqs: list[int]


def plan_purge(ledger: Ledger, policy: Policy, as_of: datetime) -> list[PurgeItem]:
    """Decisions whose whole trail (decision, reviews, outcomes) is due for erasure."""
    items = []
    for trail in build_trails(ledger.entries()):
        if trail.erased:
            continue
        max_days = policy.retention.max_for(trail.system)
        if max_days is None:
            continue
        age = (as_of - trail.decision.time).total_seconds() / 86400
        if age <= max_days:
            continue
        # Never erase a trail that has any entry younger than the minimum.
        youngest = max(e.time for e in [trail.decision, *trail.reviews, *trail.outcomes])
        if (as_of - youngest).total_seconds() / 86400 < policy.retention.min_days:
            continue
        seqs = [e.seq for e in [trail.decision, *trail.reviews, *trail.outcomes] if not e.erased]
        items.append(PurgeItem(trail.id, trail.system, trail.decision.at, int(age), max_days, seqs))
    return items


def apply_purge(ledger: Ledger, policy: Policy, as_of: datetime, items: list[PurgeItem]) -> int:
    seqs = [seq for item in items for seq in item.seqs]
    if not seqs:
        raise LedgerError("nothing is due for erasure")
    ledger.erase(
        seqs,
        reason=f"retention: {len(items)} decisions past their limit as of {iso(as_of)[:10]}",
        policy=policy.name,
        at=as_of,
    )
    return len(seqs)
