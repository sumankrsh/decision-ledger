from __future__ import annotations

import csv
import json
import shutil
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from typer.testing import CliRunner

from decision_ledger import Ledger
from decision_ledger.cli import app
from decision_ledger.export import export_pack
from decision_ledger.ledger import parse_time
from decision_ledger.policy import load_policy
from decision_ledger.sidecar import make_server

from .conftest import EXAMPLES

runner = CliRunner()


def invoke(*args: str):
    return runner.invoke(app, [str(a) for a in args])


def test_cli_verify_exit_codes() -> None:
    ok = invoke("verify", EXAMPLES / "loan-triage")
    assert ok.exit_code == 0 and "OK" in ok.output and "183 entries" in ok.output
    bad = invoke("verify", EXAMPLES / "tampered")
    assert bad.exit_code == 1 and "payload-changed" in bad.output and "entry 128" in bad.output


def test_cli_check_writes_reports(tmp_path: Path) -> None:
    html, md = tmp_path / "r.html", tmp_path / "r.md"
    result = invoke("check", EXAMPLES / "loan-triage", "--as-of", "2026-12-01", "--html", html, "--md", md)
    assert result.exit_code == 1  # high findings, default --fail-on high
    assert "33 findings (4 high, 29 medium)" in result.output
    assert "DL502 ... and 15 more like this" in result.output
    text = html.read_text()
    assert "<script" not in text and "LT-2026-0031" in text and "Art. 14(4)(d)" in text
    assert "| triage-score 1.5.0 | 26 | 24 | 9 | 38% |" in md.read_text()
    relaxed = invoke("check", EXAMPLES / "loan-triage", "--as-of", "2026-12-01", "--fail-on", "never")
    assert relaxed.exit_code == 0


def test_cli_record_show_and_import(tmp_path: Path) -> None:
    folder = tmp_path / "l"
    r = invoke("record", folder, "decision", "--id", "C-1", "--json", '{"system": "s", "output": "decline"}')
    assert r.exit_code == 0, r.output
    r = invoke("record", folder, "review", "--json", '{"reviewer": "x"}')
    assert r.exit_code == 2 and "needs --id" in r.output
    events = tmp_path / "events.jsonl"
    events.write_text(
        '{"kind": "review", "decision_id": "C-1", "reviewer": "o-2", "action": "override", "reason": "r"}\n'
        '{"kind": "outcome", "decision_id": "C-1", "outcome": "approved"}\n'
        '{"kind": "outcome", "decision_id": "nope", "outcome": "approved"}\n'
    )
    r = invoke("import", folder, events)
    assert r.exit_code == 2 and "line 3" in r.output and "2 events before it were recorded" in r.output
    shown = invoke("show", folder, "C-1")
    assert "reviewer: o-2" in shown.output and "outcome: approved" in shown.output
    assert invoke("show", folder, "missing").exit_code == 2


def test_cli_purge_dry_run_changes_nothing(tmp_path: Path) -> None:
    folder = tmp_path / "loan"
    shutil.copytree(EXAMPLES / "loan-triage", folder)
    before = (folder / "ledger.jsonl").read_bytes()
    r = invoke("purge", folder, "--as-of", "2026-12-01", "--dry-run")
    assert "Would erase 53 entries for 18 decisions." in r.output
    assert (folder / "ledger.jsonl").read_bytes() == before
    r = invoke("purge", folder, "--as-of", "2026-12-01")
    assert "Chain after erasure: verifies" in r.output
    shown = invoke("show", folder, "LT-2026-0001")
    assert "payload erased under retention" in shown.output and "Erased by entry 184" in shown.output


def test_purge_refuses_a_ledger_that_does_not_verify(tmp_path: Path) -> None:
    folder = tmp_path / "t"
    shutil.copytree(EXAMPLES / "tampered", folder)
    r = invoke("purge", folder, "--as-of", "2026-12-01")
    assert r.exit_code == 2 and "does not verify" in r.output


def test_export_pack_verifies_and_detects_edits(tmp_path: Path) -> None:
    entries = Ledger(EXAMPLES / "loan-triage").entries()
    out = tmp_path / "pack"
    result, _ = export_pack(
        entries,
        out,
        load_policy(ledger_folder=EXAMPLES / "loan-triage"),
        start=parse_time("2026-07-01"),
        end=parse_time("2026-09-30T23:59:59Z"),
        as_of=parse_time("2026-12-01"),
    )
    assert result.first_seq > 1 and result.decisions == 20
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["anchor_prev"] == entries[result.first_seq - 2].hash
    rows = list(csv.DictReader((out / "decisions.csv").open()))
    assert len(rows) == 20 and rows[0]["decision_id"] == "LT-2026-0039"
    assert invoke("verify", out).exit_code == 0
    # An edited CSV no longer matches the manifest.
    (out / "decisions.csv").write_text((out / "decisions.csv").read_text().replace("declined", "approved", 1))
    r = invoke("verify", out)
    assert r.exit_code == 1 and "decisions.csv does not match" in r.output
    # A forged anchor breaks the first link.
    manifest["anchor_prev"] = "f" * 64
    (out / "manifest.json").write_text(json.dumps(manifest))
    assert "broken-link" in invoke("verify", out).output


def test_cli_policy_and_rules() -> None:
    assert "min_days: 183" in invoke("policy").output
    out = invoke("rules").output
    assert "DL001" in out and "DL502" in out


@pytest.fixture
def sidecar(tmp_path: Path):
    server = make_server(Ledger(tmp_path / "side"), port=0, token="test-token-not-secret")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", tmp_path / "side"
    server.shutdown()
    server.server_close()


def call(url: str, method: str = "GET", body=None, token: str | None = "test-token-not-secret"):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_sidecar_round_trip(sidecar) -> None:
    base, folder = sidecar
    status, body = call(f"{base}/v1/decisions", "POST", {"decision_id": "S-1", "system": "s", "output": "decline"})
    assert status == 201 and body["seq"] == 1
    assert call(f"{base}/v1/decisions/S-1/reviews", "POST", {"reviewer": "o", "action": "accept"})[0] == 201
    assert call(f"{base}/v1/decisions/S-1/outcome", "POST", {"outcome": "declined"})[0] == 201
    status, trail = call(f"{base}/v1/decisions/S-1")
    assert status == 200 and trail["reviews"][0]["payload"]["reviewer"] == "o"
    status, head = call(f"{base}/v1/head")
    assert head["seq"] == 3
    assert call(f"{base}/v1/verify")[1]["ok"] is True
    assert call(f"{base}/v1/decisions/nope/outcome", "POST", {"outcome": "x"})[0] == 404
    assert call(f"{base}/v1/decisions/S-1/reviews", "POST", {"action": "bad"})[0] == 400
    assert call(f"{base}/v1/head", token=None)[0] == 401
    assert call(f"{base}/v1/head", token="wrong")[0] == 401


def test_cli_head_output_works_as_expected_head(tmp_path: Path) -> None:
    folder = tmp_path / "loan"
    shutil.copytree(EXAMPLES / "loan-triage", folder)
    saved = invoke("head", folder).output.strip()
    assert saved.startswith("183 ")
    assert invoke("verify", folder, "--expect-head", saved).exit_code == 0
    lines = (folder / "ledger.jsonl").read_text().splitlines(keepends=True)
    (folder / "ledger.jsonl").write_text("".join(lines[:-2]))
    result = invoke("verify", folder, "--expect-head", saved)
    assert result.exit_code == 1 and "head-mismatch" in result.output
