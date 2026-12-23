"""JSON and self-contained HTML reports for Log Sentinel findings."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone


def build_report(findings, *, files, events_parsed, lines_unparsed) -> dict:
    return {
        "tool": "log-sentinel",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": list(files),
        "events_parsed": events_parsed,
        "lines_unparsed": lines_unparsed,
        "summary": {
            "total_findings": len(findings),
            "by_rule": dict(Counter(f.rule for f in findings)),
            "by_severity": dict(Counter(f.severity for f in findings)),
            "source_ips": sorted({f.source_ip for f in findings}),
        },
        "findings": [f.to_dict() for f in findings],
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


_SEVERITY_STYLE = {
    "high": "background:#7f1d2d;color:#ffd7dd",
    "medium": "background:#6b4e12;color:#ffe9bd",
}


def to_html(report: dict) -> str:
    summary = report["summary"]
    rows = []
    for finding in report["findings"]:
        evidence = "<br>".join(
            f"<code>{html.escape(line)}</code>" for line in finding["evidence"]
        )
        style = _SEVERITY_STYLE.get(finding["severity"], "")
        rows.append(
            "<tr>"
            f"<td><span class='badge' style='{style}'>{html.escape(finding['severity'])}</span></td>"
            f"<td>{html.escape(finding['rule'])}</td>"
            f"<td><code>{html.escape(finding['source_ip'])}</code></td>"
            f"<td>{finding['count']}</td>"
            f"<td>{html.escape(finding['first_seen'])}<br>{html.escape(finding['last_seen'])}</td>"
            f"<td>{html.escape(finding['detail'])}"
            + (f"<details><summary>evidence</summary>{evidence}</details>" if evidence else "")
            + "</td></tr>"
        )
    body_rows = "\n".join(rows) or (
        "<tr><td colspan='6'>No findings — nothing matched the detection rules.</td></tr>"
    )
    by_rule = ", ".join(
        f"{html.escape(rule)}: {count}"
        for rule, count in sorted(summary["by_rule"].items())
    ) or "none"
    files = ", ".join(html.escape(str(f)) for f in report["files"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Sentinel report</title>
<style>
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
         margin: 2rem auto; max-width: 1100px; padding: 0 1rem;
         background: #0b1020; color: #e8ecf8; line-height: 1.5; }}
  h1 {{ margin-bottom: .25rem; }}
  .meta {{ color: #9aa6c7; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1.25rem; }}
  th, td {{ border: 1px solid #28335c; padding: .55rem .7rem;
            text-align: left; vertical-align: top; font-size: .92rem; }}
  th {{ background: #141b33; }}
  code {{ font-family: ui-monospace, Consolas, monospace; font-size: .82rem;
          word-break: break-all; }}
  .badge {{ padding: .1rem .55rem; border-radius: 999px; font-weight: 700;
            font-size: .8rem; text-transform: uppercase; }}
  details {{ margin-top: .4rem; color: #9aa6c7; }}
  footer {{ color: #9aa6c7; margin-top: 2rem; font-size: .88rem; }}
</style>
</head>
<body>
<h1>🛡️ Log Sentinel report</h1>
<p class="meta">Generated {html.escape(report['generated_at'])} ·
  Files: {files} · Events parsed: {report['events_parsed']} ·
  Lines unparsed: {report['lines_unparsed']}</p>
<p><strong>{summary['total_findings']} finding(s)</strong> — by rule: {by_rule}</p>
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Source IP</th><th>Count</th>
<th>First / last seen (UTC)</th><th>Detail</th></tr></thead>
<tbody>
{body_rows}
</tbody>
</table>
<footer>Generated locally by Log Sentinel — no data left this machine.</footer>
</body>
</html>
"""
