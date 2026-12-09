"""The ledger: an append-only, hash-chained JSON Lines file of decision events.

Each line holds a header and a payload. The header (sequence number, time, kind,
decision id, the digest of the payload and the previous entry's hash) is what the
chain hashes. The payload digest is salted per entry, so a payload can be erased
under a retention rule while every header, and so the whole chain, still verifies.
An erased payload must be matched by a later `erasure` entry that names it;
a payload that disappears without one is reported as tampering.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:  # POSIX file locking; on other platforms appends are not locked.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64
LEDGER_FILE = "ledger.jsonl"
LOCK_FILE = ".lock"
FORMAT_VERSION = 1
KINDS = ("decision", "review", "outcome", "erasure")
REVIEW_ACTIONS = ("accept", "override", "escalate")
ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
HEADER_KEYS = ("v", "seq", "at", "kind", "decision_id", "payload_digest", "prev")


class LedgerError(Exception):
    """The ledger could not be read, or a write was refused."""


def canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def payload_digest(salt: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(salt.encode() + b"\n" + canonical(payload)).hexdigest()


def header_hash(header: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({k: header.get(k) for k in HEADER_KEYS})).hexdigest()


def utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: str | datetime) -> datetime:
    """Parse an ISO 8601 time or a plain date. Times without a zone are taken as UTC."""
    if isinstance(value, datetime):
        result = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            result = datetime.fromisoformat(text)
        except ValueError as exc:
            raise LedgerError(f"not a date or time: {value!r}") from exc
    if result.tzinfo is None:
        result = result.replace(tzinfo=UTC)
    return result.astimezone(UTC)


@dataclass
class Entry:
    seq: int
    at: str
    kind: str
    decision_id: str | None
    payload_digest: str
    prev: str
    hash: str
    salt: str | None
    payload: dict[str, Any] | None
    v: int = FORMAT_VERSION

    @property
    def erased(self) -> bool:
        return self.payload is None

    @property
    def time(self) -> datetime:
        return parse_time(self.at)

    def header(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in HEADER_KEYS}

    def to_line(self) -> str:
        data = self.header()
        data["hash"] = self.hash
        data["salt"] = self.salt
        data["payload"] = self.payload
        return json.dumps(data, sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Entry:
        try:
            return cls(
                v=int(data["v"]),
                seq=int(data["seq"]),
                at=str(data["at"]),
                kind=str(data["kind"]),
                decision_id=data.get("decision_id"),
                payload_digest=str(data["payload_digest"]),
                prev=str(data["prev"]),
                hash=str(data["hash"]),
                salt=data.get("salt"),
                payload=data.get("payload"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerError(f"entry is missing a header field: {exc}") from exc


def read_entries(path: Path) -> Iterator[tuple[int, Entry | None, str]]:
    """Yield (line number, entry or None if unreadable, error message) for each line."""
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                if not isinstance(data, dict):
                    raise LedgerError("line is not a JSON object")
                yield number, Entry.from_dict(data), ""
            except (json.JSONDecodeError, LedgerError) as exc:
                yield number, None, str(exc)


# --- verification -----------------------------------------------------------


@dataclass
class Problem:
    seq: int | None
    line: int
    code: str
    message: str
    decision_id: str | None = None


@dataclass
class VerifyResult:
    entries: int = 0
    decisions: int = 0
    erased: int = 0
    head: str = GENESIS
    head_seq: int = 0
    first_seq: int = 1
    anchor: str = GENESIS
    problems: list[Problem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_file(
    path: Path,
    *,
    anchor: str = GENESIS,
    first_seq: int = 1,
    expect_head: str | None = None,
    erasures_may_be_outside: bool = False,
) -> VerifyResult:
    """Check every link, hash and payload digest in a ledger file (or an exported slice of one)."""
    result = VerifyResult(anchor=anchor, first_seq=first_seq, head=anchor, head_seq=first_seq - 1)
    if not path.exists():
        result.problems.append(Problem(None, 0, "missing", f"{path} does not exist"))
        return result
    prev = anchor
    expected_seq = first_seq
    erased_at: dict[int, int] = {}
    erasure_targets: set[int] = set()
    decision_ids: set[str] = set()
    for line, entry, error in read_entries(path):
        if entry is None:
            result.problems.append(Problem(None, line, "unreadable", f"line {line}: {error}"))
            continue
        result.entries += 1
        if entry.seq != expected_seq:
            result.problems.append(
                Problem(entry.seq, line, "sequence", f"expected entry {expected_seq}, found {entry.seq}")
            )
        if entry.prev != prev:
            result.problems.append(
                Problem(entry.seq, line, "broken-link", "previous-hash link does not match the entry before it")
            )
        if header_hash(entry.header()) != entry.hash:
            result.problems.append(
                Problem(entry.seq, line, "header-changed", "header does not match its hash: it was edited")
            )
        if entry.kind not in KINDS:
            result.problems.append(Problem(entry.seq, line, "unknown-kind", f"unknown kind {entry.kind!r}"))
        if entry.erased:
            result.erased += 1
            erased_at[entry.seq] = line
        elif entry.salt is None or payload_digest(entry.salt, entry.payload or {}) != entry.payload_digest:
            result.problems.append(
                Problem(entry.seq, line, "payload-changed", "payload does not match its digest: it was edited")
            )
        if entry.kind == "decision" and entry.decision_id:
            decision_ids.add(entry.decision_id)
        if entry.kind == "erasure" and entry.payload:
            erasure_targets.update(int(s) for s in entry.payload.get("seqs", []))
        for problem in result.problems:
            if problem.seq == entry.seq and problem.decision_id is None:
                problem.decision_id = entry.decision_id
        prev = entry.hash
        expected_seq = entry.seq + 1
        result.head = entry.hash
        result.head_seq = entry.seq
    for seq, line in sorted(erased_at.items()):
        if seq in erasure_targets:
            continue
        if erasures_may_be_outside:
            result.notes.append(f"entry {seq} was erased; its erasure entry is after this export")
        else:
            result.problems.append(
                Problem(seq, line, "erased-without-record", "payload removed with no erasure entry naming it")
            )
    if expect_head and expect_head != result.head:
        result.problems.append(
            Problem(
                result.head_seq,
                0,
                "head-mismatch",
                f"last entry hash {result.head[:16]}… is not the expected head {expect_head[:16]}…: "
                "entries were removed or added",
            )
        )
    result.decisions = len(decision_ids)
    return result


# --- writing -----------------------------------------------------------------


class Ledger:
    """A ledger folder. Safe for several processes appending at once on POSIX systems."""

    def __init__(self, folder: str | Path, *, salt_source: Callable[[], str] | None = None) -> None:
        self.folder = Path(folder)
        self.path = self.folder / LEDGER_FILE
        self._salt = salt_source or (lambda: secrets.token_hex(16))
        self._offset = 0
        self._seq = 0
        self._head = GENESIS
        self._decisions: dict[str, int] = {}
        self._thread_lock = threading.Lock()

    # The in-memory index only tracks what has been read so far; each write first
    # catches up with anything another process appended.
    def _catch_up(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("rb") as handle:
            handle.seek(self._offset)
            for raw in handle:
                if not raw.endswith(b"\n"):
                    raise LedgerError(f"{self.path} ends with a partial line; run verify")
                self._offset += len(raw)
                if not raw.strip():
                    continue
                try:
                    entry = Entry.from_dict(json.loads(raw))
                except (json.JSONDecodeError, LedgerError) as exc:
                    raise LedgerError(f"{self.path} has an unreadable entry; run verify ({exc})") from exc
                self._seq = entry.seq
                self._head = entry.hash
                if entry.kind == "decision" and entry.decision_id:
                    self._decisions[entry.decision_id] = entry.seq

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.folder.mkdir(parents=True, exist_ok=True)
        with self._thread_lock, (self.folder / LOCK_FILE).open("a") as lock:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    def head(self) -> tuple[int, str]:
        with self._locked():
            self._catch_up()
            return self._seq, self._head

    def has_decision(self, decision_id: str) -> bool:
        with self._locked():
            self._catch_up()
            return decision_id in self._decisions

    def _append(self, kind: str, decision_id: str | None, payload: dict[str, Any], at: Any) -> Entry:
        if not isinstance(payload, dict):
            raise LedgerError("payload must be a JSON object")
        try:
            canonical(payload)
        except (TypeError, ValueError) as exc:
            raise LedgerError(f"payload is not JSON serialisable: {exc}") from exc
        when = iso(parse_time(at)) if at is not None else iso(utc_now())
        with self._locked():
            self._catch_up()
            if kind == "decision":
                if decision_id is None:
                    decision_id = f"D-{self._seq + 1:06d}-{secrets.token_hex(3)}"
                if not ID_PATTERN.match(decision_id):
                    raise LedgerError(f"invalid decision id {decision_id!r}")
                if decision_id in self._decisions:
                    raise LedgerError(f"decision {decision_id} is already recorded")
            elif kind in ("review", "outcome"):
                if decision_id not in self._decisions:
                    raise LedgerError(f"no decision {decision_id!r} in the ledger")
            salt = self._salt()
            entry = Entry(
                seq=self._seq + 1,
                at=when,
                kind=kind,
                decision_id=decision_id,
                payload_digest=payload_digest(salt, payload),
                prev=self._head,
                hash="",
                salt=salt,
                payload=payload,
            )
            entry.hash = header_hash(entry.header())
            data = (entry.to_line() + "\n").encode("utf-8")
            with self.path.open("ab") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            self._offset += len(data)
            self._seq = entry.seq
            self._head = entry.hash
            if kind == "decision":
                self._decisions[decision_id] = entry.seq  # type: ignore[index]
            return entry

    def record_decision(
        self,
        payload: dict[str, Any] | None = None,
        *,
        decision_id: str | None = None,
        at: Any = None,
        **fields: Any,
    ) -> Entry:
        """Record what the AI system decided. Fields are free-form; `check` reports missing ones."""
        return self._append("decision", decision_id, {**(payload or {}), **fields}, at)

    def record_review(
        self, decision_id: str, payload: dict[str, Any] | None = None, *, at: Any = None, **fields: Any
    ) -> Entry:
        """Record a person's review: `reviewer`, `action` (accept, override, escalate) and `reason`."""
        data = {**(payload or {}), **fields}
        action = data.get("action")
        if action is not None and action not in REVIEW_ACTIONS:
            raise LedgerError(f"review action must be one of {', '.join(REVIEW_ACTIONS)}, not {action!r}")
        return self._append("review", decision_id, data, at)

    def record_outcome(
        self, decision_id: str, payload: dict[str, Any] | None = None, *, at: Any = None, **fields: Any
    ) -> Entry:
        """Record the final outcome of a decision, after any review."""
        return self._append("outcome", decision_id, {**(payload or {}), **fields}, at)

    def append_event(self, event: dict[str, Any]) -> Entry:
        """Append one event in the import format: {"kind", "decision_id", "at", ...fields}."""
        data = dict(event)
        kind = data.pop("kind", None)
        decision_id = data.pop("decision_id", None)
        at = data.pop("at", None)
        if kind == "decision":
            return self.record_decision(data, decision_id=decision_id, at=at)
        if kind == "review":
            return self.record_review(str(decision_id), data, at=at)
        if kind == "outcome":
            return self.record_outcome(str(decision_id), data, at=at)
        raise LedgerError(f"event kind must be decision, review or outcome, not {kind!r}")

    def entries(self) -> list[Entry]:
        if not self.path.exists():
            return []
        result = []
        for line, entry, error in read_entries(self.path):
            if entry is None:
                raise LedgerError(f"{self.path} line {line}: {error}; run verify")
            result.append(entry)
        return result

    def erase(self, seqs: list[int], *, reason: str, policy: str, at: Any = None) -> Entry:
        """Remove the payloads of the given entries and record an erasure entry naming them.

        Headers stay, so the chain still verifies. The file is rewritten atomically.
        """
        targets = sorted(set(seqs))
        if not targets:
            raise LedgerError("nothing to erase")
        with self._locked():
            self._catch_up()
            entries = self.entries()
            by_seq = {e.seq: e for e in entries}
            for seq in targets:
                entry = by_seq.get(seq)
                if entry is None:
                    raise LedgerError(f"no entry {seq}")
                if entry.kind == "erasure":
                    raise LedgerError(f"entry {seq} is an erasure record and is kept")
        record = self._append("erasure", None, {"seqs": targets, "reason": reason, "policy": policy}, at)
        with self._locked():
            entries = self.entries()
            tmp = self.path.with_suffix(".jsonl.tmp")
            with tmp.open("w", encoding="utf-8") as handle:
                for entry in entries:
                    if entry.seq in targets:
                        entry.payload = None
                        entry.salt = None
                    handle.write(entry.to_line() + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            self._offset = self.path.stat().st_size
        return record
