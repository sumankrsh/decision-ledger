# decision-ledger

Keep a tamper-evident record of every AI-assisted decision, who reviewed it and what was finally done, and check that record against the EU AI Act's record-keeping duties.

![decision-ledger verifies a copy of a synthetic loan-triage ledger where one decline was changed to an approve, and names the edited entry. It then checks the real ledger of 64 synthetic decisions: 33 findings, including three declines with no human review, overrides with no reason, decisions logged without a prompt version after a model release, and 18 decisions past their retention limit.](docs/demo.svg)

▶ [Watch the 55-second demo video](https://github.com/sumankrsh/decision-ledger/releases/latest/download/demo.mp4)

## The problem

When an AI system helps decide a loan, a claim or a job application, someone will later ask what happened: the customer, an auditor, a regulator or your own model-risk team. Answering needs more than application logs. It needs, for that one decision: what went in, which model and prompt version produced which output, how confident it was, which person reviewed it, whether they overrode it and why, and what was finally done.

In most teams those facts sit in different systems, and the log that holds them can be edited by anyone with write access. The EU AI Act makes this concrete for high-risk systems:

- **Article 12** requires logs that let you trace what the system did and spot when it changed.
- **Article 14** requires that people can oversee and override the output, and **Article 26(2)** that deployers assign that oversight to named people.
- **Article 26(6)** requires deployers to keep the logs for at least six months; **Article 19(1)** says the same for providers.
- **Article 86** gives a person affected by a decision the right to an explanation of the AI system's role in it.

At the same time, data protection rules say personal data should not be kept longer than needed. A log that can never lose a byte and a log that must forget have to be the same log.

`decision-ledger` is a small library, CLI and HTTP sidecar that records each decision, review and outcome in an append-only, hash-chained file, checks each decision's record against a policy that maps every field to an article, erases old payloads without breaking the chain, and exports a date range as a pack an auditor can verify on their own.

## Quickstart

```bash
git clone https://github.com/sumankrsh/decision-ledger && cd decision-ledger
pip install .
decision-ledger check examples/loan-triage --as-of 2026-12-01 --html report.html
```

The example is a ledger written by a synthetic loan-triage service: 64 decisions from January to October 2026, 183 entries in all. A rule-based model scores each application, a drafting step writes a short explanation, and credit officers review declines and low-confidence approvals. Model 1.5.0 replaced 1.4.0 on 1 July. Some record-keeping gaps were planted on purpose. No API key or network is needed.

The check exits 1 because there are high findings, and ends with:

```
33 findings (4 high, 29 medium) in 64 decisions
```

| Rule | Found | What it means in the example |
|---|---|---|
| DL401 | 3 | Three declines went out with no human review (an "auto-decline" path). |
| DL201 | 1 | A review was recorded with an empty reviewer. |
| DL105 | 6 | The first six decisions after the 1.5.0 release were logged without a prompt version. |
| DL203 | 2 | Two overrides have no reason. |
| DL402 | 2 | Two decisions were never closed with an outcome. |
| DL108 | 1 | One decision has no explanation. |
| DL502 | 18 | 18 decisions are past the 240-day retention limit set in the example's `policy.yaml`. |

Open `report.html` for field coverage per article and override rates by model version. In this synthetic data, credit officers overrode 5 of 33 reviewed decisions from model 1.4.0 (15%) and 9 of 24 from 1.5.0 (38%); the generator was set up to produce that rise, so it shows what the report surfaces, not a real effect.

Then see what tampering looks like, apply retention, and export a quarter for an auditor:

```bash
decision-ledger verify examples/tampered
cp -r examples/loan-triage my-ledger
decision-ledger purge my-ledger --as-of 2026-12-01
decision-ledger verify my-ledger
decision-ledger export my-ledger audit-pack --from 2026-07-01 --to 2026-09-30
decision-ledger verify audit-pack
```

`examples/tampered` is the same ledger with one decision's output changed from decline to approve. `verify` exits 1 and names it:

```
FAILED examples/tampered: 1 problem in 183 entries
  payload-changed entry 128, LT-2026-0046, line 128: payload does not match its digest: it was edited
```

`purge` erases the payloads of the 18 decisions past their limit (53 entries, with their reviews and outcomes) and appends an erasure entry that names them. The headers stay, so `verify` still passes: `184 entries, 64 decisions, 53 payloads erased under retention`. `export` writes entries 110 to 165 (20 decisions) with a CSV, an HTML report and a manifest of SHA-256 digests; `verify audit-pack` checks the slice against the hash of the entry before it and the files against the manifest.

To write a fresh copy of the example yourself, run `decision-ledger demo my-demo --tampered my-demo-tampered`. Seed 7, the default, writes a byte-identical ledger.

## Record decisions from your service

From Python:

```python
from decision_ledger import Ledger

ledger = Ledger("ledgers/claims")
d = ledger.record_decision(
    system="claims-triage",
    input_ref="claim/CLM-55012",  # a reference, not the input itself
    model={"name": "fraud-signal", "version": "3.2.0"},
    prompt_version="claim-summary-v7",
    output="refer",
    confidence=0.64,
    explanation="Two claims on the same policy within 30 days.",
)
ledger.record_review(
    d.decision_id, reviewer="claims-handler-12", action="override", reason="Follow-up repair on the same incident."
)
ledger.record_outcome(d.decision_id, outcome="paid")
```

`python examples/record_from_python.py my-ledger` runs a complete version of this. Fields are free-form JSON: record what your system has, and `check` tells you what the policy expects that is missing. `action` must be `accept`, `override` or `escalate`. A review or outcome for a decision that isn't in the ledger is refused.

From any language, run the sidecar and post JSON:

```bash
decision-ledger serve ledgers/claims --port 8765
curl -s -X POST localhost:8765/v1/decisions -d '{"decision_id": "C-1", "system": "claims-triage", "output": "refer"}'
curl -s -X POST localhost:8765/v1/decisions/C-1/reviews -d '{"reviewer": "claims-handler-12", "action": "accept"}'
curl -s -X POST localhost:8765/v1/decisions/C-1/outcome -d '{"outcome": "paid"}'
curl -s localhost:8765/v1/decisions/C-1
```

It also serves `GET /v1/head` and `GET /v1/verify`. It listens on 127.0.0.1 unless you pass `--host`. Set `DECISION_LEDGER_TOKEN` to require `Authorization: Bearer <token>` on every request. Request bodies are never written to the server log.

From existing logs, `decision-ledger import LEDGER events.jsonl` appends one event per line (`{"kind": "decision" | "review" | "outcome", "decision_id", "at", ...fields}`); see `examples/events.jsonl`. Single events: `decision-ledger record LEDGER review --id C-1 --json '{"reviewer": "x", "action": "accept"}'`.

In CI or on a schedule:

```yaml
- run: pip install git+https://github.com/sumankrsh/decision-ledger
- run: decision-ledger verify ledgers/claims --expect-head "$(cat ledgers/claims.head)"
- run: decision-ledger check ledgers/claims --html decision-ledger.html --fail-on high
```

**Install:** the package is not on PyPI. Clone the repo and `pip install .`, or `pip install git+https://github.com/sumankrsh/decision-ledger`.

## Features

- **Decision trails, not just log lines.** Each decision, its reviews and its outcome are linked by decision id. `show LEDGER ID` prints the whole trail, which is what you need to answer an explanation request.
- **Tamper evidence.** Each entry's header holds its sequence number, time, kind, decision id, a digest of its payload and the previous entry's hash. `verify` reports edited headers, edited payloads, deleted or reordered entries, unreadable lines, and payloads removed without an erasure record, each with the entry number and decision id.
- **Truncation needs a saved head.** `head` prints the latest hash. Keep it somewhere the ledger's writers can't change (a ticket, a separate store, an email), and `verify --expect-head` will catch entries cut from the end.
- **Retention that keeps the chain.** Payload digests are salted per entry, and the salt is erased with the payload, so an erased short value such as `"declined"` can't be recovered by guessing and hashing. `purge` erases whole trails past `max_days`, never touches a trail with any entry younger than `min_days`, refuses to run on a ledger that doesn't verify, and records what it erased in the chain.
- **Checks mapped to articles.** The built-in policy has 12 field requirements, a review rule (declines and confidence below 0.8 need a person), an open-decision deadline (30 days), review-before-outcome ordering, and minimum and maximum retention. Each rule names the article it supports. `decision-ledger rules` lists them.
- **Your own policy.** `decision-ledger policy > ledgers/claims/policy.yaml` copies the built-in policy into a ledger folder, where `check` and `purge` pick it up. Add requirements with a `when` condition, change severities, set retention per system.
- **Monitoring numbers.** Review coverage, override rate by model version, outputs, and field coverage per requirement, in the terminal, Markdown (`--md`) and a single-file HTML report with no scripts (`--html`).
- **Auditor packs.** `export` writes a contiguous slice of the chain with its anchor hash, `decisions.csv` with one row per decision, an HTML report and a manifest of file digests. The auditor runs `verify` on the pack; they don't need access to your systems.
- **Safe for several writers.** Appends take a file lock, catch up with anything other processes wrote, and fsync before returning.

## How it works

```mermaid
flowchart LR
    S[Your service] -->|library or<br/>HTTP sidecar| L[ledger.jsonl<br/>hash-chained entries]
    L --> V[verify<br/>hashes, links, digests]
    L --> C[check<br/>policy.yaml rules]
    C --> R[Terminal, Markdown,<br/>HTML report]
    L --> P[purge<br/>erase payloads,<br/>keep headers]
    P --> L
    L --> E[export<br/>slice + CSV + manifest]
    E --> V
```

Each line of `ledger.jsonl` is one entry:

```json
{"v": 1, "seq": 128, "at": "2026-08-03T11:07:00Z", "kind": "decision", "decision_id": "LT-2026-0046",
 "payload_digest": "sha256(salt + payload)", "prev": "<hash of entry 127>", "hash": "sha256(header)",
 "salt": "…", "payload": {"system": "loan-triage", "output": "decline", "…": "…"}}
```

The hash covers the header fields only (`v`, `seq`, `at`, `kind`, `decision_id`, `payload_digest`, `prev`), serialised as sorted, compact JSON. Changing a payload breaks its digest; changing a header breaks its hash; removing or reordering an entry breaks the next link. Erasing sets `salt` and `payload` to null and leaves the header, and a later `erasure` entry lists the erased sequence numbers.

`check` rebuilds each decision's trail, then runs the policy: field presence per entry kind, whether a review was required and recorded, review before outcome, outcome within the deadline, and retention against each decision's age as of `--as-of`. Erased trails count only towards retention rules.

Nothing calls a model or the network. The demo's "model" is a scoring formula and its "drafting step" is a template.

Speed, measured with `python scripts/benchmark.py` (2,000 decisions) three times on a 4-core Linux cloud machine: 4,600 to 5,200 appends a second, each fsynced, and 57,000 to 83,000 entries a second for `verify`.

## Configuration

| Command | Does | Main options |
|---|---|---|
| `decision-ledger check LEDGER` | Checks every trail against the policy | `--policy FILE`, `--as-of DATE`, `--html FILE`, `--md FILE`, `--fail-on` (default `high`, or `never`), `--brief`, `--all` |
| `decision-ledger verify LEDGER` | Verifies a ledger or an export pack | `--expect-head HASH` |
| `decision-ledger head LEDGER` | Prints the latest entry number and hash | |
| `decision-ledger show LEDGER ID` | One decision's full trail | |
| `decision-ledger purge LEDGER` | Erases payloads past the retention limit | `--policy FILE`, `--as-of DATE`, `--dry-run` |
| `decision-ledger export LEDGER OUT` | Writes an auditor pack for a date range | `--from DATE`, `--to DATE`, `--policy FILE` |
| `decision-ledger record LEDGER KIND` | Records one decision, review or outcome | `--json OBJECT`, `--id ID`, `--at TIME` |
| `decision-ledger import LEDGER FILE` | Appends events from JSON Lines | |
| `decision-ledger serve LEDGER` | Runs the HTTP sidecar | `--host`, `--port`; `DECISION_LEDGER_TOKEN` |
| `decision-ledger demo FOLDER` | Writes the synthetic loan-triage ledger | `--seed`, `--tampered FOLDER` |
| `decision-ledger policy` | Prints the built-in policy | |
| `decision-ledger rules` | Lists the rules and their articles | `--policy FILE` |

Policy: `check` and `purge` use `--policy` if given, else `policy.yaml` in the ledger folder, else the built-in `eu-ai-act` policy. A requirement looks like this:

```yaml
- id: DL203
  kind: review            # decision, review or outcome
  field: reason           # dotted paths such as model.version work
  when: {action: override}
  severity: medium        # critical, high, medium or low
  article: "Art. 14(4)(d)"
  why: An override without a reason cannot be checked later.
```

Retention: `min_days` (default 183, about six months), optional `max_days`, and `systems: {name: days}` per system. A `max_days` below `min_days` is refused.

Times are ISO 8601; a time with no zone is taken as UTC. `--to` with a plain date includes that whole day.

Exit status: 0 when the command succeeded and no finding is at or above `--fail-on`; 1 when `verify` finds a problem or `check` finds a finding at or above `--fail-on`; 2 for unusable input (no ledger, invalid policy, unknown decision, a bad import line).

## Limitations

- **A hash chain shows edits; it doesn't prevent a full rewrite.** Someone with write access could rebuild every hash after an edit. Saving the head elsewhere (`head`, `--expect-head`, the export manifest) is what makes that detectable. There is no signing or external timestamping.
- **The ledger records what it is told.** It can't know whether a service skipped logging a decision altogether. Compare decision counts with your service's own counts.
- **The article mapping is this tool's reading of the EU AI Act,** not legal advice. Which duties apply depends on whether the system is high-risk and whether you are its provider or deployer. Severities are defaults.
- **Erasure rewrites the file.** Payloads are removed by rewriting `ledger.jsonl` atomically; copies in backups or exports keep their payloads until those are handled too. `purge` erases whole trails by age only; there is no per-person erasure command, because a request to erase must be weighed against the minimum retention period by a person.
- **One file per ledger.** Each append reads only what's new, but `check`, `show`, `export` and the sidecar's `GET /v1/decisions/{id}` read the whole file. Start a new ledger folder per system or per year if files grow large.
- **File locking is POSIX only.** On Windows, appends from several processes at once are not safe; one process (such as the sidecar) should own the ledger. Only Linux is tested in CI.
- **The sidecar is minimal.** No TLS, one optional shared token, and the same rate as the library. Put it behind your own gateway if it listens beyond localhost.
- All example applicants, models, reviewers and outcomes are synthetic, generated by `decision-ledger demo`.

## More tools

Part of a small family of open-source tools for running AI with governance built in:

- **[ai-register](https://github.com/sumankrsh/ai-register)**: scans a codebase and keeps an AI inventory for EU AI Act and ISO/IEC 42001 reviews.
- **[mcp-gatekeeper](https://github.com/sumankrsh/mcp-gatekeeper)**: permissions, approvals and a tamper-evident audit log for MCP tool calls.
- **[enterprise-data-skills](https://github.com/sumankrsh/enterprise-data-skills)**: everyday data checks (SQL review, profiling, PII scans, model cards) for people and agents.
- **[agentbreak](https://github.com/sumankrsh/agentbreak)**: tests whether an attack makes an AI agent take an unauthorised action.
- **[prompt-ci](https://github.com/sumankrsh/prompt-ci)**: keeps prompts as owned, versioned and tested code, with a CI gate on changes.
- **[ai-policy-lint](https://github.com/sumankrsh/ai-policy-lint)**: checks agent configs, MCP configs and prompts against your company's AI policy.
- **[agent-crashlab](https://github.com/sumankrsh/agent-crashlab)**: injects tool failures into an agent and counts what it does twice.
- **[model-cost-pilot](https://github.com/sumankrsh/model-cost-pilot)**: routes each kind of request to the cheapest model that still passes your checks.
- **[contextlens](https://github.com/sumankrsh/contextlens)**: shows what each LLM call's context window held and where tokens were wasted.
- **[meeting-to-actions](https://github.com/sumankrsh/meeting-to-actions)**: turns meeting transcripts into owned, dated actions with the quote behind each one.
- **[model-card-generator](https://github.com/sumankrsh/model-card-generator)**: model cards and model-risk summaries computed from your predictions, with a CI check for missing sections.
- **[underwriting-intake-agent](https://github.com/sumankrsh/underwriting-intake-agent)**: submission intake with source lines, authority checks and a named human decision.
- **[ai-incident-desk](https://github.com/sumankrsh/ai-incident-desk)**: an AI incident register with EU AI Act reporting clocks and a tamper-evident log.
- **[mcp-lockfile](https://github.com/sumankrsh/mcp-lockfile)**: pins MCP tool definitions and fails when they change or hide instructions.
- **[agent-blast-radius](https://github.com/sumankrsh/agent-blast-radius)**: maps what each AI agent can reach and flags toxic combinations of access.
- **decision-ledger**: this tool, tamper-evident records of AI-assisted decisions with retention and article-mapped checks.

See [github.com/sumankrsh](https://github.com/sumankrsh) for newer tools.

## Credits

No code was adapted from other projects. Hash-chained, append-only logs are a long-standing technique (for example in Certificate Transparency and in many audit-log libraries). Several open-source projects offer tamper-evident logging for AI systems or EU AI Act Article 12; this tool focuses on the decision trail (output, human review, outcome), retention that erases payloads without breaking the chain, and a check of each record against named articles.

## Licence

MIT. See [LICENSE](LICENSE).
