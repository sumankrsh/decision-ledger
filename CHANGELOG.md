# Changelog

## 0.1.0 (2026-12-09)

First release.

- Append-only, hash-chained ledger of AI-assisted decisions, reviews and outcomes, with per-entry salted payload digests.
- `verify`: detects edited headers or payloads, deleted or reordered entries, payloads removed without an erasure record, and (with a saved head) truncation.
- `check`: field, review, outcome and retention rules from a YAML policy, each mapped to an EU AI Act article, with terminal, Markdown and single-file HTML reports.
- `purge`: erases payloads past a retention limit, never before the minimum, and keeps the chain verifiable.
- `export`: a date range as a pack (ledger slice, CSV, report, manifest) that verifies on its own.
- `record`, `import`, `show`, `head`, `policy`, `rules`.
- Python library (`Ledger`) and a local HTTP sidecar (`serve`) with optional bearer token.
- `demo`: a synthetic loan-triage service with planted record-keeping gaps, and a tampered copy.
