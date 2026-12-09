"""Markdown and single-file HTML reports of a check."""

from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path

from .checker import CheckResult, Finding, rules_table
from .ledger import iso
from .policy import SEVERITIES


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "n/a"


def summary_lines(result: CheckResult) -> list[tuple[str, str]]:
    v = result.verify
    live = result.live
    chain = "verifies" if v.ok else f"FAILS ({len(v.problems)} problems)"
    rows = [
        (
            "Ledger",
            f"{v.entries} entries, {len(result.trails)} decisions ({len(result.trails) - len(live)} erased under retention)",
        ),
        ("Decisions recorded", f"{(result.first_at or '-')[:10]} to {(result.last_at or '-')[:10]}"),
        ("Hash chain", f"{chain}; head {v.head_seq} {v.head[:16]}"),
        (
            "Human review",
            f"{result.reviewed} of {len(live)} live decisions reviewed ({_pct(result.reviewed, len(live))})",
        ),
        (
            "Overrides",
            f"{result.overridden} of {result.reviewed} reviews overrode the AI output ({_pct(result.overridden, result.reviewed)})",
        ),
        ("Checked as of", iso(result.as_of)),
        ("Policy", f"{result.policy.name} ({result.policy.source})"),
    ]
    return rows


def rule_counts(result: CheckResult) -> list[tuple[str, str, str, int, str]]:
    counts = Counter(f.rule for f in result.findings)
    return [(rid, sev, what, counts.get(rid, 0), art) for rid, sev, what, art in rules_table(result.policy)]


def counts_line(result: CheckResult) -> str:
    c = result.counts()
    total = len(result.findings)
    detail = ", ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s])
    return f"{total} findings" + (f" ({detail})" if detail else "")


def render_markdown(result: CheckResult, title: str = "Decision ledger check") -> str:
    out = [f"# {title}", ""]
    out += ["| | |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in summary_lines(result)]
    out += ["", f"**{counts_line(result)}.**", "", "## Rules", ""]
    out += ["| Rule | Severity | Checks | Article | Findings |", "|---|---|---|---|---|"]
    for rid, sev, what, n, art in rule_counts(result):
        out.append(f"| {rid} | {sev} | {what} | {art} | {n} |")
    out += ["", "## Field coverage", "", "| Rule | Field | Article | Present |", "|---|---|---|---|"]
    for cov in result.coverage:
        out.append(f"| {cov.requirement} | {cov.on}.{cov.field} | {cov.article} | {cov.present} of {cov.applicable} |")
    out += ["", "## Review and overrides by model version", ""]
    out += ["| Model | Decisions | Reviewed | Overridden | Override rate |", "|---|---|---|---|---|"]
    for m in result.models:
        rate = f"{100 * m.override_rate:.0f}%" if m.override_rate is not None else "n/a"
        out.append(f"| {m.label} | {m.decisions} | {m.reviewed} | {m.overridden} | {rate} |")
    out += ["", "## Findings", ""]
    if not result.findings:
        out.append("None.")
    else:
        out += ["| Severity | Rule | Decision | Entry | Finding | Article |", "|---|---|---|---|---|---|"]
        for f in result.findings:
            out.append(
                f"| {f.severity} | {f.rule} | {f.decision_id or '-'} | {f.seq or '-'} | {f.message} | {f.article} |"
            )
    out += [
        "",
        "Article references are this tool's reading of the EU AI Act (Regulation (EU) 2024/1689), not legal advice.",
        "",
    ]
    return "\n".join(out)


CSS = """
:root{--bg:#f7f5f0;--fg:#1f1d1a;--muted:#6b665d;--line:#ddd7cb;--card:#fff;--accent:#2f5d50;
--crit:#9b1c1c;--high:#b4501a;--med:#8a6d00;--low:#4b5f73;--ok:#2f6b3a}
@media (prefers-color-scheme:dark){:root{--bg:#171614;--fg:#ece8df;--muted:#a39d91;--line:#35322c;
--card:#201f1c;--accent:#7fb8a5;--crit:#f08a8a;--high:#f0a070;--med:#e0c060;--low:#a8bccf;--ok:#8fd19a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.sub{color:var(--muted);margin:0 0 20px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:18px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.tile span{color:var(--muted);font-size:13px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card);font-size:14px}
th,td{border-bottom:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
td.n{text-align:right;font-variant-numeric:tabular-nums}code{font-size:13px}
.sev{font-weight:600}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}
.ok{color:var(--ok);font-weight:600}.bad{color:var(--crit);font-weight:600}
.bar{display:inline-block;height:8px;border-radius:4px;background:var(--accent);vertical-align:middle}
.note{color:var(--muted);font-size:13px;margin-top:28px}
"""


def _tile(value: str, label: str, cls: str = "") -> str:
    return f'<div class="tile"><b class="{cls}">{escape(value)}</b><span>{escape(label)}</span></div>'


def _finding_row(f: Finding) -> str:
    return (
        f'<tr><td class="sev {f.severity}">{f.severity}</td><td><code>{f.rule}</code></td>'
        f"<td><code>{escape(f.decision_id or '-')}</code></td><td class=n>{f.seq or '-'}</td>"
        f"<td>{escape(f.message)}</td><td>{escape(f.article)}</td></tr>"
    )


def render_html(result: CheckResult, title: str = "Decision ledger check") -> str:
    v = result.verify
    c = result.counts()
    live = result.live
    tiles = [
        _tile(str(len(result.trails)), "decisions recorded"),
        _tile("verifies" if v.ok else "FAILS", "hash chain", "ok" if v.ok else "bad"),
        _tile(_pct(result.reviewed, len(live)), "of live decisions reviewed"),
        _tile(_pct(result.overridden, result.reviewed), "of reviews overrode the AI"),
        _tile(
            str(c["critical"] + c["high"]), "critical and high findings", "bad" if c["critical"] + c["high"] else "ok"
        ),
        _tile(str(len(result.trails) - len(live)), "erased under retention"),
    ]
    summary = "".join(f"<tr><th>{escape(k)}</th><td>{escape(val)}</td></tr>" for k, val in summary_lines(result))
    rules = "".join(
        f'<tr><td><code>{rid}</code></td><td class="sev {sev}">{sev}</td><td>{escape(what)}</td>'
        f"<td>{escape(art)}</td><td class=n>{n}</td></tr>"
        for rid, sev, what, n, art in rule_counts(result)
    )
    cov_rows = []
    for cov in result.coverage:
        share = cov.present / cov.applicable if cov.applicable else 1.0
        cov_rows.append(
            f"<tr><td><code>{cov.requirement}</code></td><td><code>{escape(cov.on)}.{escape(cov.field)}</code></td>"
            f"<td>{escape(cov.article)}</td><td class=n>{cov.present} of {cov.applicable}</td>"
            f'<td><span class="bar" style="width:{int(120 * share)}px"></span></td></tr>'
        )
    model_rows = "".join(
        f"<tr><td>{escape(m.label)}</td><td class=n>{m.decisions}</td><td class=n>{m.reviewed}</td>"
        f"<td class=n>{m.overridden}</td><td class=n>"
        f"{f'{100 * m.override_rate:.0f}%' if m.override_rate is not None else 'n/a'}</td></tr>"
        for m in result.models
    )
    output_rows = "".join(
        f"<tr><td>{escape(k)}</td><td class=n>{n}</td></tr>" for k, n in sorted(result.outputs.items())
    )
    findings = "".join(_finding_row(f) for f in result.findings) or '<tr><td colspan="6">None.</td></tr>'
    problems = ""
    if v.problems:
        problems = (
            "<h2>Integrity problems</h2><ul>"
            + "".join(
                f"<li>Entry {p.seq if p.seq is not None else '-'} (line {p.line}): {escape(p.code)}: {escape(p.message)}</li>"
                for p in v.problems
            )
            + "</ul>"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title><style>{CSS}</style></head><body><main>
<h1>{escape(title)}</h1>
<p class="sub">{escape(counts_line(result))} · checked as of {escape(iso(result.as_of))} against policy {escape(result.policy.name)}</p>
<div class="tiles">{"".join(tiles)}</div>
<div class="wrap"><table>{summary}</table></div>
{problems}
<h2>Rules</h2><div class="wrap"><table><tr><th>Rule</th><th>Severity</th><th>Checks</th><th>Article</th><th>Findings</th></tr>{rules}</table></div>
<h2>Field coverage</h2><div class="wrap"><table><tr><th>Rule</th><th>Field</th><th>Article</th><th>Present</th><th></th></tr>{"".join(cov_rows)}</table></div>
<h2>Review and overrides by model version</h2>
<div class="wrap"><table><tr><th>Model</th><th>Decisions</th><th>Reviewed</th><th>Overridden</th><th>Override rate</th></tr>{model_rows}</table></div>
<h2>AI outputs</h2><div class="wrap"><table><tr><th>Output</th><th>Decisions</th></tr>{output_rows}</table></div>
<h2>Findings</h2>
<div class="wrap"><table><tr><th>Severity</th><th>Rule</th><th>Decision</th><th>Entry</th><th>Finding</th><th>Article</th></tr>{findings}</table></div>
<p class="note">Article references are this tool's reading of the EU AI Act (Regulation (EU) 2024/1689), not legal advice.
Counts cover decisions whose payloads are still held; erased decisions count only towards retention checks.</p>
</main></body></html>
"""


def write_html(result: CheckResult, path: Path, title: str = "Decision ledger check") -> None:
    path.write_text(render_html(result, title), encoding="utf-8")


def write_markdown(result: CheckResult, path: Path, title: str = "Decision ledger check") -> None:
    path.write_text(render_markdown(result, title), encoding="utf-8")
