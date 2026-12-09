from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from decision_ledger import Ledger, LedgerError, verify_file
from decision_ledger.ledger import GENESIS

from .conftest import decision


def rewrite(path: Path, change) -> None:
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    lines = change(lines)
    path.write_text("".join(json.dumps(line, sort_keys=True) + "\n" for line in lines))


def codes(result) -> set[str]:
    return {p.code for p in result.problems}


def test_entries_chain_and_verify(ledger: Ledger) -> None:
    first = decision(ledger, "D1")
    review = ledger.record_review("D1", reviewer="officer-1", action="accept", at="2026-03-01T11:00:00Z")
    outcome = ledger.record_outcome("D1", outcome="approved", at="2026-03-01T12:00:00Z")
    assert first.prev == GENESIS
    assert review.prev == first.hash and outcome.prev == review.hash
    assert [first.seq, review.seq, outcome.seq] == [1, 2, 3]
    result = verify_file(ledger.path)
    assert result.ok and result.entries == 3 and result.decisions == 1
    assert result.head == outcome.hash


def test_edited_payload_is_detected(ledger: Ledger) -> None:
    decision(ledger, "D1", output="decline")
    decision(ledger, "D2")

    def flip(lines):
        lines[0]["payload"]["output"] = "approve"
        return lines

    rewrite(ledger.path, flip)
    result = verify_file(ledger.path)
    assert codes(result) == {"payload-changed"}
    assert result.problems[0].seq == 1


def test_edited_header_is_detected(ledger: Ledger) -> None:
    decision(ledger, "D1")
    decision(ledger, "D2")

    def backdate(lines):
        lines[1]["at"] = "2025-01-01T00:00:00Z"
        return lines

    rewrite(ledger.path, backdate)
    assert "header-changed" in codes(verify_file(ledger.path))


def test_deleted_entry_breaks_the_chain(ledger: Ledger) -> None:
    for n in range(3):
        decision(ledger, f"D{n}")
    rewrite(ledger.path, lambda lines: [lines[0], lines[2]])
    assert {"sequence", "broken-link"} <= codes(verify_file(ledger.path))


def test_truncation_needs_a_saved_head(ledger: Ledger) -> None:
    for n in range(3):
        decision(ledger, f"D{n}")
    _, head = ledger.head()
    rewrite(ledger.path, lambda lines: lines[:2])
    assert verify_file(ledger.path).ok  # A shorter chain is still a valid chain...
    assert codes(verify_file(ledger.path, expect_head=head)) == {"head-mismatch"}  # ...unless the head was saved.


def test_unreadable_line_is_reported(ledger: Ledger) -> None:
    decision(ledger, "D1")
    with ledger.path.open("a") as handle:
        handle.write("{not json\n")
    assert "unreadable" in codes(verify_file(ledger.path))


def test_write_rules(ledger: Ledger) -> None:
    decision(ledger, "D1")
    with pytest.raises(LedgerError, match="already recorded"):
        decision(ledger, "D1")
    with pytest.raises(LedgerError, match="no decision"):
        ledger.record_review("missing", reviewer="x", action="accept")
    with pytest.raises(LedgerError, match="action must be one of"):
        ledger.record_review("D1", reviewer="x", action="approve")
    with pytest.raises(LedgerError, match="invalid decision id"):
        ledger.record_decision({"output": "x"}, decision_id="has spaces")
    with pytest.raises(LedgerError, match="not JSON serialisable"):
        ledger.record_decision({"output": object()})
    auto = ledger.record_decision({"output": "approve"})
    assert auto.decision_id and auto.decision_id.startswith("D-000002-")


def test_erasure_keeps_the_chain_verifiable(ledger: Ledger) -> None:
    decision(ledger, "D1")
    ledger.record_outcome("D1", outcome="approved")
    decision(ledger, "D2")
    record = ledger.erase([1, 2], reason="retention", policy="test")
    entries = ledger.entries()
    assert entries[0].erased and entries[1].erased and not entries[2].erased
    assert entries[0].hash and entries[0].payload_digest  # header kept
    assert record.kind == "erasure" and record.payload == {"seqs": [1, 2], "reason": "retention", "policy": "test"}
    result = verify_file(ledger.path)
    assert result.ok and result.erased == 2
    with pytest.raises(LedgerError, match="erasure record"):
        ledger.erase([record.seq], reason="x", policy="x")
    # The same Ledger object keeps appending correctly after the rewrite.
    decision(ledger, "D3")
    assert verify_file(ledger.path).ok


def test_payload_removed_without_erasure_record_is_tampering(ledger: Ledger) -> None:
    decision(ledger, "D1")
    decision(ledger, "D2")

    def strip(lines):
        lines[0]["payload"] = None
        lines[0]["salt"] = None
        return lines

    rewrite(ledger.path, strip)
    assert codes(verify_file(ledger.path)) == {"erased-without-record"}


def test_two_writers_on_one_folder_stay_in_order(tmp_path: Path) -> None:
    a = Ledger(tmp_path / "shared")
    b = Ledger(tmp_path / "shared")
    decision(a, "A1")
    decision(b, "B1")  # b catches up with a's entry before writing
    a.record_outcome("B1", outcome="approved")  # a catches up with b's decision
    assert [e.seq for e in a.entries()] == [1, 2, 3]
    assert verify_file(a.path).ok


def test_concurrent_threads(ledger: Ledger) -> None:
    def write(prefix: str) -> None:
        for n in range(25):
            ledger.record_decision({"output": "approve"}, decision_id=f"{prefix}-{n}")

    threads = [threading.Thread(target=write, args=(p,)) for p in "ABCD"]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = verify_file(ledger.path)
    assert result.ok and result.entries == 100


def test_partial_last_line_blocks_writes(ledger: Ledger, tmp_path: Path) -> None:
    decision(ledger, "D1")
    with ledger.path.open("a") as handle:
        handle.write('{"v": 1')
    with pytest.raises(LedgerError, match="partial line"):
        Ledger(ledger.folder).record_decision({"output": "x"})
