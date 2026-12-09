from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path

import pytest
import yaml

from decision_ledger import Ledger, LedgerError, verify_file
from decision_ledger.checker import check, check_folder
from decision_ledger.demo import build_demo
from decision_ledger.ledger import parse_time
from decision_ledger.policy import default_policy_text, load_policy, parse_policy
from decision_ledger.retention import apply_purge, plan_purge

from .conftest import EXAMPLES, decision

AS_OF = parse_time("2026-12-01")


def run(ledger: Ledger, policy=None, as_of=AS_OF):
    return check(ledger.entries(), verify_file(ledger.path), policy or load_policy(), as_of)


def rules(result) -> Counter:
    return Counter(f.rule for f in result.findings)


def test_complete_trail_has_no_findings(ledger: Ledger) -> None:
    decision(ledger, "D1", output="decline", confidence=0.7, at="2026-11-01T10:00:00Z")
    ledger.record_review("D1", reviewer="officer-1", action="accept", at="2026-11-01T11:00:00Z")
    ledger.record_outcome("D1", outcome="declined", at="2026-11-01T12:00:00Z")
    result = run(ledger)
    assert result.findings == []
    assert all(c.missing == 0 for c in result.coverage)


def test_missing_fields_map_to_articles(ledger: Ledger) -> None:
    decision(ledger, "D1", model={"name": "triage-score"}, explanation=None, at="2026-11-01T10:00:00Z")
    ledger.record_outcome("D1", outcome="approved", at="2026-11-01T10:05:00Z")
    result = run(ledger)
    by_rule = {f.rule: f for f in result.findings}
    assert set(by_rule) == {"DL104", "DL108"}
    assert by_rule["DL104"].article == "Art. 12(2)(a)" and by_rule["DL104"].severity == "high"
    assert by_rule["DL108"].article == "Art. 86"


def test_review_rules(ledger: Ledger) -> None:
    decision(ledger, "low", confidence=0.55, at="2026-11-01T10:00:00Z")  # needs review: low confidence
    ledger.record_outcome("low", outcome="approved", at="2026-11-01T10:05:00Z")
    decision(ledger, "late", output="decline", at="2026-11-02T10:00:00Z")
    ledger.record_outcome("late", outcome="declined", at="2026-11-02T10:05:00Z")
    ledger.record_review("late", reviewer="o-1", action="accept", at="2026-11-02T11:00:00Z")
    decision(ledger, "ovr", output="decline", at="2026-11-03T10:00:00Z")
    ledger.record_review("ovr", reviewer="", action="override", at="2026-11-03T11:00:00Z")
    ledger.record_outcome("ovr", outcome="approved", at="2026-11-03T12:00:00Z")
    found = {(f.rule, f.decision_id) for f in run(ledger).findings}
    assert found == {("DL401", "low"), ("DL403", "late"), ("DL201", "ovr"), ("DL203", "ovr")}


def test_open_decision_after_deadline(ledger: Ledger) -> None:
    decision(ledger, "old", at="2026-10-01T10:00:00Z")
    decision(ledger, "new", at="2026-11-25T10:00:00Z")
    found = [f for f in run(ledger).findings if f.rule == "DL402"]
    assert [f.decision_id for f in found] == ["old"]


def test_retention_findings(ledger: Ledger, tmp_path: Path) -> None:
    decision(ledger, "early", at="2026-05-01T10:00:00Z")
    decision(ledger, "old", at="2025-01-01T10:00:00Z")
    ledger.record_outcome("early", outcome="approved", at="2026-05-01T10:05:00Z")
    ledger.record_outcome("old", outcome="approved", at="2025-01-01T10:05:00Z")
    ledger.erase([1, 3], reason="mistake", policy="manual", at="2026-06-01T00:00:00Z")
    data = yaml.safe_load(default_policy_text())
    data["retention"]["max_days"] = 365
    result = run(ledger, parse_policy(data, "test"))
    found = {(f.rule, f.decision_id) for f in result.findings}
    assert ("DL501", "early") in found  # erased after 31 days, minimum is 183
    assert ("DL502", "old") in found


def test_tampering_is_a_critical_finding() -> None:
    policy = load_policy(ledger_folder=EXAMPLES / "tampered")
    result = check_folder(EXAMPLES / "tampered", policy, AS_OF)
    critical = [f for f in result.findings if f.severity == "critical"]
    assert len(critical) == 1 and critical[0].rule == "DL001" and "payload-changed" in critical[0].message
    assert result.fails("critical")


def test_bundled_example_findings() -> None:
    """The counts the README quotes."""
    folder = EXAMPLES / "loan-triage"
    result = check_folder(folder, load_policy(ledger_folder=folder), AS_OF)
    assert result.verify.ok and len(result.trails) == 64 and result.verify.entries == 183
    assert rules(result) == Counter(
        {"DL502": 18, "DL105": 6, "DL401": 3, "DL203": 2, "DL402": 2, "DL201": 1, "DL108": 1}
    )
    assert result.counts() == {"critical": 0, "high": 4, "medium": 29, "low": 0}
    rates = {m.label: (m.reviewed, m.overridden) for m in result.models}
    assert rates == {"triage-score 1.4.0": (33, 5), "triage-score 1.5.0": (24, 9)}
    assert result.fails("high") and not result.fails("critical") and not result.fails("never")


def test_purge_then_check(tmp_path: Path) -> None:
    folder = tmp_path / "loan"
    shutil.copytree(EXAMPLES / "loan-triage", folder)
    ledger = Ledger(folder)
    policy = load_policy(ledger_folder=folder)
    items = plan_purge(ledger, policy, AS_OF)
    assert len(items) == 18 and all(i.age_days > 240 for i in items)
    assert apply_purge(ledger, policy, AS_OF, items) == 53
    result = check_folder(folder, policy, AS_OF)
    assert result.verify.ok and result.verify.erased == 53
    assert "DL502" not in rules(result) and "DL501" not in rules(result)
    assert len(result.findings) == 15
    assert plan_purge(ledger, policy, AS_OF) == []


def test_purge_respects_minimum_retention(ledger: Ledger) -> None:
    decision(ledger, "D1", at="2026-01-01T10:00:00Z")
    ledger.record_outcome("D1", outcome="approved", at="2026-11-20T10:00:00Z")  # a late correction
    data = yaml.safe_load(default_policy_text())
    data["retention"]["max_days"] = 200
    assert plan_purge(ledger, parse_policy(data, "t"), AS_OF) == []


def test_policy_validation(tmp_path: Path) -> None:
    data = yaml.safe_load(default_policy_text())
    data["retention"]["max_days"] = 90
    with pytest.raises(LedgerError, match="shorter than min_days"):
        parse_policy(data, "t")
    data = yaml.safe_load(default_policy_text())
    data["requirements"][0]["kind"] = "decisions"
    with pytest.raises(LedgerError, match="unknown kind"):
        parse_policy(data, "t")
    bad = tmp_path / "p.yaml"
    bad.write_text("requirements: [\n")
    with pytest.raises(LedgerError, match="not valid YAML"):
        load_policy(bad)


def test_demo_is_reproducible(tmp_path: Path) -> None:
    build_demo(tmp_path / "again", seed=7)
    for name in ("ledger.jsonl", "policy.yaml"):
        assert (tmp_path / "again" / name).read_bytes() == (EXAMPLES / "loan-triage" / name).read_bytes()
    with pytest.raises(LedgerError, match="already holds"):
        build_demo(tmp_path / "again")
