"""HTML / Markdown / JSON reports. Aggregate first, unknowns visible, no score."""
from __future__ import annotations

import html

from .models import EVIDENCE_STATES, dump_json

STATE_LABEL = {"observed": "Observed", "inferred": "Inferred",
               "unknown": "Unknown", "not_checked": "Not checked"}


def to_json(report):
    return dump_json(report)


def _pct(rate):
    return f"{rate * 100:.1f}%"


def _md_cell(value, code=False):
    """One Markdown table cell from untrusted registry text: no row breaks,
    no column breaks, no raw HTML. Inside a code span (code=True) backticks
    are also removed so the span cannot be escaped; in prose they are kept,
    since deprecation messages legitimately quote package names with them."""
    text = str(value).replace("\\", "\\\\").replace("|", "\\|")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    if code:
        text = text.replace("`", "'")
    return " ".join(text.splitlines())


def to_markdown(report):
    s, ev = report["summary"], report["summary"]["evidence"]
    lines = ["# Unforkable Audit", "",
             "Find the parts of your software supply chain you cannot fork — before "
             "the only person who can ship a fix disappears.", "",
             f"- Snapshot: `{report['snapshot_created_at']}` · Packages: **{s['packages']}** "
             f"· Findings: **{s['findings']}**",
             "- No single score is computed: unknown evidence stays visible.", "",
             "## Evidence states", "", "| State | Count | Share |", "|---|---:|---:|"]
    for state in EVIDENCE_STATES:
        lines.append(f"| {STATE_LABEL[state]} | {ev['counts'][state]} | {_pct(ev['rates'][state])} |")
    lines += ["", "## Findings", "",
              "| Severity | Rule | Package | Evidence | Detail | Remediation |",
              "|---|---|---|---|---|---|"]
    for f in report["findings"]:
        cell = _md_cell
        lines.append(f"| {f['severity']} | {f['rule_id']} {cell(f['title'])} | "
                     f"`{f['ecosystem']}:{cell(f['name'], code=True)}` | {STATE_LABEL[f['state']]} | "
                     f"{cell(f['detail'])} | {cell(f['remediation'])} |")
    if not report["findings"]:
        lines.append("| — | No findings from the checked public signals | — | — | "
                     "Absence of findings is not proof of continuity. | — |")
    if report.get("drill"):
        d = report["drill"]
        lines += ["", "## Removal drill", "",
                  f"Removed: {', '.join('`%s`' % _md_cell(r, code=True) for r in d['removed'])}", "",
                  f"Breaks (observed path): **{d['summary']['breaks']}** · "
                  f"Remains: **{d['summary']['remains']}** · Unknown: **{d['summary']['unknown']}**",
                  "", d["note"], "", "| Package | Overall | Publish | Repository | Domain |",
                  "|---|---|---|---|---|"]
        for r in d["results"]:
            c = r["components"]
            lines.append(f"| `{r['ecosystem']}:{_md_cell(r['name'], code=True)}` | {r['overall']} | "
                         f"{c['publish']['status']} | {c['repository']['status']} | "
                         f"{c['domain']['status']} |")
    lines += ["", "## Limits", "",
              "- Public signals only. Private succession plans, collaborators and branch "
              "protection are not visible.",
              "- PyPI JSON lists direct Owner/Maintainer roles and any organization, "
              "but not organization teams or team-derived access; those paths stay Unknown.",
              "- Deprecation, yanked, staleness and provenance findings judge the registry "
              "latest version; when your lockfile installs a different version, UA028 says so.",
              "- This tool does not transfer ownership, grant publish rights, or prove a "
              "package is safe. Accounts are not humans; identities are never merged "
              "across platforms by similar names.", ""]
    return "\n".join(lines)


_CSS = """
:root{--bg:#f7f5f1;--card:#fff;--ink:#1c1a17;--muted:#6b655c;--line:#e4ded3;--accent:#8a3324}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 22px 70px}
h1{font-size:34px;margin:0 0 6px;letter-spacing:-.02em}h2{margin:36px 0 12px;font-size:21px}
.lede{color:var(--muted);max-width:720px;margin:0 0 8px}.meta{color:var(--muted);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.card b{font-size:28px;display:block}.card span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);
border-radius:12px;overflow:hidden;font-size:14px}th,td{text-align:left;padding:10px 12px;
border-bottom:1px solid var(--line);vertical-align:top}th{background:#efe9df;font-size:12px;
text-transform:uppercase;letter-spacing:.06em}code{background:#efe9df;padding:1px 5px;border-radius:5px;
font-size:13px;word-break:break-all}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;font-weight:600}
.critical,.high{background:#f6d9d2;color:#7c2415}.medium{background:#f7e6c4;color:#6d4d05}
.low{background:#e6e2d8;color:#4c463c}.info{background:#dfe8dd;color:#2f5233}
.unknown{background:#e2ddf2;color:#41356e}.observed{background:#dfe8dd;color:#2f5233}
.inferred{background:#f7e6c4;color:#6d4d05}.not_checked{background:#e6e2d8;color:#4c463c}
.note{background:#fff8ec;border:1px solid #ead9b8;border-radius:12px;padding:14px 18px}
small{color:var(--muted)}details{margin:8px 0}summary{cursor:pointer;font-weight:600}
table.findings{table-layout:fixed}table.findings td{overflow-wrap:break-word}
table.findings code{word-break:normal;overflow-wrap:anywhere}
"""


def to_html(report):
    e = lambda v: html.escape("" if v is None else str(v), quote=True)  # noqa: E731
    s, ev = report["summary"], report["summary"]["evidence"]
    cards = [("Packages", s["packages"]), ("Findings", s["findings"]),
             ("High + critical", s["by_severity"].get("high", 0) + s["by_severity"].get("critical", 0)),
             ("Unknown evidence", _pct(ev["rates"]["unknown"])),
             ("Not checked", _pct(ev["rates"]["not_checked"]))]
    out = ["<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
           "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
           "<title>Unforkable Audit</title><style>", _CSS, "</style></head><body><main>",
           "<h1>Unforkable Audit</h1>",
           "<p class=\"lede\">Find the parts of your software supply chain you cannot fork — "
           "before the only person who can ship a fix disappears. Code can be forked; the "
           "package name, publish rights, release path and domain cannot.</p>",
           f"<p class=\"meta\">Snapshot {e(report['snapshot_created_at'])} · "
           f"unforkable-audit {e(report['tool_version'])} · read-only public signals · "
           "no single score: unknown evidence stays visible</p>",
           "<div class=\"cards\">" + "".join(
               f"<div class=\"card\"><b>{e(v)}</b><span>{e(k)}</span></div>" for k, v in cards) + "</div>",
           "<h2>Evidence states</h2><table><tr><th>Field</th>" +
           "".join(f"<th>{STATE_LABEL[x]}</th>" for x in EVIDENCE_STATES) + "</tr>"]
    for field, data in ev["per_field"].items():
        out.append(f"<tr><td><code>{e(field)}</code></td>" + "".join(
            f"<td>{data['counts'][x]} ({_pct(data['rates'][x])})</td>" for x in EVIDENCE_STATES) + "</tr>")
    out.append("</table><h2>Findings</h2>")
    if report["findings"]:
        out.append("<table class=\"findings\"><colgroup><col style=\"width:9%\">"
                   "<col style=\"width:17%\"><col style=\"width:16%\"><col style=\"width:11%\">"
                   "<col style=\"width:25%\"><col style=\"width:22%\"></colgroup>"
                   "<tr><th>Severity</th><th>Rule</th><th>Package</th><th>Evidence</th>"
                   "<th>What was seen</th><th>Remediation task</th></tr>")
        for f in report["findings"]:
            out.append(f"<tr><td><span class=\"pill {e(f['severity'])}\">{e(f['severity'])}</span></td>"
                       f"<td><code>{e(f['rule_id'])}</code><br>{e(f['title'])}</td>"
                       f"<td><code>{e(f['ecosystem'])}:{e(f['name'])}</code></td>"
                       f"<td><span class=\"pill {e(f['state'])}\">{STATE_LABEL[f['state']]}</span></td>"
                       f"<td>{e(f['detail'])}</td><td>{e(f['remediation'])}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class=\"note\">No findings from the checked public signals. "
                   "That is not proof of continuity.</p>")
    if report.get("drill"):
        d = report["drill"]
        out.append("<h2>Removal drill</h2><p>Removed: " +
                   ", ".join(f"<code>{e(r)}</code>" for r in d["removed"]) +
                   f"</p><p class=\"note\">{e(d['note'])} Breaks: <b>{d['summary']['breaks']}</b> · "
                   f"Remains: <b>{d['summary']['remains']}</b> · Unknown: <b>{d['summary']['unknown']}</b></p>"
                   "<table><tr><th>Package</th><th>Overall</th><th>Publish</th>"
                   "<th>Repository</th><th>Domain</th></tr>")
        for r in d["results"]:
            c = r["components"]
            out.append(f"<tr><td><code>{e(r['ecosystem'])}:{e(r['name'])}</code></td>"
                       f"<td><b>{e(r['overall'])}</b></td>" + "".join(
                           f"<td>{e(c[k]['status'])}<br><small>{e(c[k]['reason'])}</small></td>"
                           for k in ("publish", "repository", "domain")) + "</tr>")
        out.append("</table>")
    out.append("<h2>Packages and sources</h2>")
    for pkg in report["packages"]:
        reg, repo = pkg.get("registry") or {}, pkg.get("repo") or {}
        out.append(f"<details><summary><code>{e(pkg['ecosystem'])}:{e(pkg['name'])}</code> "
                   f"<small>latest {e(reg.get('latest_version') or '?')}"
                   + (f" · installed {e(', '.join(pkg.get('requested_versions') or []))}"
                      if pkg.get("requested_versions") else "")
                   + f" · {e(repo.get('full_name') or 'no repo')}</small></summary>"
                   "<table><tr><th>Evidence field</th><th>State</th><th>Note</th></tr>")
        for item in pkg.get("evidence", []):
            out.append(f"<tr><td><code>{e(item['field'])}</code></td>"
                       f"<td><span class=\"pill {e(item['state'])}\">{STATE_LABEL[item['state']]}</span></td>"
                       f"<td>{e(item.get('note'))}</td></tr>")
        out.append("</table><p><small>Sources: " + "<br>".join(
            f"{e(x['url'])} · {e(x['fetched_at'])} · sha256 {e((x.get('sha256') or '')[:16])}…"
            for x in pkg.get("sources", [])) + "</small></p>")
        for err in pkg.get("errors", []):
            out.append(f"<p class=\"note\">{e(err)}</p>")
        out.append("</details>")
    out.append("<h2>Limits</h2><p class=\"note\">Public signals only. Private succession plans, "
               "collaborators and branch protection are not visible. PyPI JSON lists direct "
               "Owner/Maintainer roles and any organization, but not teams or team-derived access. "
               "This tool does not transfer ownership, grant publish rights, or prove a package "
               "is safe. Accounts are not humans, and identities are never merged across "
               "platforms by similar names. Findings describe structure, not maintainers.</p>"
               "</main></body></html>")
    return "\n".join(out) + "\n"
