"""Load and validate a policy: required fields, review rules and retention."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .ledger import LedgerError

SEVERITIES = ("critical", "high", "medium", "low")
POLICY_FILE = "policy.yaml"


@dataclass
class Requirement:
    id: str
    on: str
    field: str
    severity: str
    article: str
    why: str
    when: dict[str, Any] = field(default_factory=dict)

    def applies(self, payload: dict[str, Any]) -> bool:
        return all(get_path(payload, key) == value for key, value in self.when.items())


@dataclass
class ReviewRule:
    outputs: list[str] = field(default_factory=list)
    confidence_below: float | None = None
    severity: str = "high"
    article: str = ""

    def needs_review(self, payload: dict[str, Any]) -> str | None:
        """Return why a decision needs review, or None."""
        output = payload.get("output")
        if output is not None and str(output) in self.outputs:
            return f"output is {output}"
        confidence = payload.get("confidence")
        if self.confidence_below is not None:
            if not isinstance(confidence, int | float) or isinstance(confidence, bool):
                return "no confidence recorded"
            if confidence < self.confidence_below:
                return f"confidence {confidence:.2f} is below {self.confidence_below:.2f}"
        return None


@dataclass
class Retention:
    min_days: int = 183
    max_days: int | None = None
    systems: dict[str, int] = field(default_factory=dict)
    article: str = ""

    def max_for(self, system: str | None) -> int | None:
        if system and system in self.systems:
            return self.systems[system]
        return self.max_days


@dataclass
class Policy:
    name: str
    description: str
    requirements: list[Requirement]
    review: ReviewRule
    open_after_days: int | None
    retention: Retention
    source: str


def get_path(data: dict[str, Any] | None, dotted: str) -> Any:
    value: Any = data
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def is_present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str | list | dict) and not value:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return True


def default_policy_text() -> str:
    return resources.files("decision_ledger").joinpath("policies/eu-ai-act.yaml").read_text(encoding="utf-8")


def _int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise LedgerError(f"policy: {name} must be a whole number of days, not {value!r}")
    return value


def parse_policy(data: Any, source: str) -> Policy:
    if not isinstance(data, dict):
        raise LedgerError(f"policy {source} is not a YAML mapping")
    requirements = []
    seen = set()
    for raw in data.get("requirements") or []:
        if not isinstance(raw, dict):
            raise LedgerError(f"policy {source}: each requirement must be a mapping")
        missing = [k for k in ("id", "kind", "field") if not raw.get(k)]
        if missing:
            raise LedgerError(f"policy {source}: requirement is missing {', '.join(missing)}")
        if raw["kind"] not in ("decision", "review", "outcome"):
            raise LedgerError(f"policy {source}: requirement {raw['id']} has unknown kind {raw['kind']!r}")
        severity = raw.get("severity", "medium")
        if severity not in SEVERITIES:
            raise LedgerError(f"policy {source}: requirement {raw['id']} has unknown severity {severity!r}")
        if raw["id"] in seen:
            raise LedgerError(f"policy {source}: requirement id {raw['id']} is used twice")
        seen.add(raw["id"])
        requirements.append(
            Requirement(
                id=str(raw["id"]),
                on=raw["kind"],
                field=str(raw["field"]),
                severity=severity,
                article=str(raw.get("article", "")),
                why=str(raw.get("why", "")),
                when=dict(raw.get("when") or {}),
            )
        )
    review_raw = data.get("review") or {}
    review = ReviewRule(
        outputs=[str(o) for o in review_raw.get("outputs") or []],
        confidence_below=review_raw.get("confidence_below"),
        severity=review_raw.get("severity", "high"),
        article=str(review_raw.get("article", "")),
    )
    if review.severity not in SEVERITIES:
        raise LedgerError(f"policy {source}: review severity {review.severity!r} is unknown")
    retention_raw = data.get("retention") or {}
    retention = Retention(
        min_days=_int(retention_raw.get("min_days", 183), "retention.min_days"),
        max_days=_int(retention_raw["max_days"], "retention.max_days")
        if retention_raw.get("max_days") is not None
        else None,
        systems={str(k): _int(v, f"retention.systems.{k}") for k, v in (retention_raw.get("systems") or {}).items()},
        article=str(retention_raw.get("article", "")),
    )
    for name, days in [("max_days", retention.max_days), *retention.systems.items()]:
        if days is not None and days < retention.min_days:
            raise LedgerError(
                f"policy {source}: retention {name} ({days} days) is shorter than min_days ({retention.min_days})"
            )
    open_after = data.get("open_after_days")
    return Policy(
        name=str(data.get("name", "custom")),
        description=str(data.get("description", "")),
        requirements=requirements,
        review=review,
        open_after_days=_int(open_after, "open_after_days") if open_after is not None else None,
        retention=retention,
        source=source,
    )


def load_policy(path: str | Path | None = None, ledger_folder: str | Path | None = None) -> Policy:
    """Load a policy file; else the ledger folder's policy.yaml; else the bundled default."""
    if path is None and ledger_folder is not None and (Path(ledger_folder) / POLICY_FILE).exists():
        path = Path(ledger_folder) / POLICY_FILE
    if path is None:
        return parse_policy(yaml.safe_load(default_policy_text()), "built-in eu-ai-act")
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise LedgerError(f"policy file {path} not found") from exc
    except yaml.YAMLError as exc:
        raise LedgerError(f"policy file {path} is not valid YAML: {exc}") from exc
    return parse_policy(data, str(path))
