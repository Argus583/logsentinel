"""Reports: console summary, JSON and a standalone HTML page."""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import asdict

from .detector import Finding
from .rules import SEVERITY_ORDER


def summarize(findings: list[Finding], total_entries: int, skipped: int) -> dict:
    by_severity = Counter(f.severity for f in findings)
    return {
        "total_requests": total_entries,
        "skipped_lines": skipped,
        "total_findings": len(findings),
        "by_severity": {s: by_severity.get(s, 0) for s in ("high", "medium", "low")},
        "by_rule": dict(Counter(f.rule_id for f in findings).most_common()),
        "top_ips": Counter(f.ip for f in findings).most_common(5),
    }


def to_console(findings: list[Finding], summary: dict) -> str:
    lines = [
        "LogSentinel report",
        "=" * 60,
        f"Requests analysed : {summary['total_requests']}",
        f"Unparsed lines    : {summary['skipped_lines']}",
        f"Findings          : {summary['total_findings']} "
        f"(high {summary['by_severity']['high']}, medium {summary['by_severity']['medium']}, "
        f"low {summary['by_severity']['low']})",
        "",
        "Top suspicious IPs:",
    ]
    lines += [f"  {ip:<18} {count} findings" for ip, count in summary["top_ips"]] or ["  none"]
    lines += ["", "Findings by rule:"]
    lines += [f"  {rule:<20} {count}" for rule, count in summary["by_rule"].items()] or ["  none"]
    lines += ["", "Details:"]
    for f in findings:
        lines.append(
            f"  [{f.severity.upper():<6}] {f.time:%Y-%m-%d %H:%M:%S} {f.ip:<16} "
            f"{f.rule_id:<20} line {f.line_no}: {f.evidence}"
        )
    return "\n".join(lines)


def to_json(findings: list[Finding], summary: dict) -> str:
    items = []
    for f in findings:
        item = asdict(f)
        item["time"] = f.time.isoformat()
        items.append(item)
    return json.dumps({"summary": summary, "findings": items}, indent=2, ensure_ascii=False)


def to_html(findings: list[Finding], summary: dict) -> str:
    # Every value from the log is escaped: the log itself contains attacker payloads (XSS).
    esc = html.escape
    colors = {"high": "#c62828", "medium": "#ef6c00", "low": "#546e7a"}
    rows = "\n".join(
        f"<tr><td><span class='sev' style='background:{colors[f.severity]}'>{esc(f.severity)}</span></td>"
        f"<td>{esc(f.time.strftime('%Y-%m-%d %H:%M:%S'))}</td><td>{esc(f.ip)}</td>"
        f"<td>{esc(f.name)}</td><td>{esc(f.mitre)}</td><td>{esc(f.owasp)}</td>"
        f"<td>{f.line_no}</td><td><code>{esc(f.evidence)}</code></td></tr>"
        for f in sorted(findings, key=lambda x: (-SEVERITY_ORDER[x.severity], x.time))
    )
    top_ips = "".join(f"<li>{esc(ip)} — {n}</li>" for ip, n in summary["top_ips"]) or "<li>none</li>"
    sev = summary["by_severity"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LogSentinel report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}
.cards{{display:flex;gap:1rem;margin:1rem 0}}
.card{{border:1px solid #ddd;border-radius:8px;padding:.8rem 1.2rem}}
.card b{{display:block;font-size:1.6rem}}
table{{border-collapse:collapse;width:100%;font-size:.9rem}}
th,td{{border-bottom:1px solid #eee;padding:.45rem;text-align:left;vertical-align:top}}
th{{background:#f5f5f5}}
.sev{{color:#fff;border-radius:4px;padding:.1rem .45rem;font-size:.8rem}}
code{{word-break:break-all}}
</style></head><body>
<h1>LogSentinel report</h1>
<div class="cards">
<div class="card"><b>{summary['total_requests']}</b>requests</div>
<div class="card"><b>{summary['total_findings']}</b>findings</div>
<div class="card"><b>{sev['high']}</b>high</div>
<div class="card"><b>{sev['medium']}</b>medium</div>
</div>
<h2>Top suspicious IPs</h2><ul>{top_ips}</ul>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Time</th><th>IP</th><th>Detection</th><th>MITRE ATT&amp;CK</th>
<th>OWASP</th><th>Line</th><th>Evidence</th></tr>
{rows}
</table></body></html>
"""
