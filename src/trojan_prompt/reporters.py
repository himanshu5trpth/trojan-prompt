"""Output formatters: terminal text, JSON, Markdown, SARIF 2.1.0, badge, and offline HTML dossier."""

from __future__ import annotations

import html
import json
from typing import Any

from . import __version__
from .models import PILLAR_LABELS, ScanReport
from .voice import pick_quip


def _ansi(code: str, text: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def format_text(report: ScanReport, *, verbose: bool = False, use_color: bool = True) -> str:
    counts = report.counts_by_severity()
    lines: list[str] = []

    score_color = "32" if report.trust_score >= 90 else ("33" if report.trust_score >= 50 else "31")
    lines.append(_ansi("1;36", f"=== TROJAN PROMPT (vax v{__version__}) ===", use_color))
    if verbose:
        lines.append(_ansi("2", f"  {pick_quip(report.target)}", use_color))
    lines.append(f"Target       : {report.target} ({report.target_type})")
    lines.append(f"Files        : {report.scanned_files} scanned, {report.skipped_files} skipped")
    lines.append(
        f"Trust Score  : "
        + _ansi(f"1;{score_color}", f"{report.trust_score}/100 — {report.verdict}", use_color)
    )
    lines.append(f"Inspector    : {report.verdict_tagline}")
    lines.append(
        f"Findings     : {len(report.findings)} total "
        f"(critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']})"
    )
    if report.suppressed_count:
        lines.append(f"Allowlisted  : {report.suppressed_count} suppressed by hash-pinned allowlist")

    if report.tamper_alerts:
        lines.append("")
        lines.append(_ansi("1;31", "TAMPER ALERTS:", use_color))
        for alert in report.tamper_alerts:
            lines.append(f"  ! {alert}")

    lines.append("")
    lines.append("Pillar Scores:")
    for key, label in PILLAR_LABELS.items():
        val = report.pillar_scores.get(key, 100)
        bar_len = val // 5
        bar = "#" * bar_len + "-" * (20 - bar_len)
        lines.append(f"  {label:<34} [{bar}] {val:>3}/100")

    if report.findings:
        lines.append("")
        lines.append("Findings:")
        for idx, f in enumerate(report.findings, 1):
            sev_color = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}.get(f.severity, "0")
            sev_tag = _ansi(sev_color, f.severity.upper(), use_color)
            lines.append(f"  [{idx}] {sev_tag} {f.rule_id} — {f.title}")
            lines.append(f"      Location : {f.file_path}:{f.line}")
            lines.append(f"      Evidence : {f.snippet}")
            if f.decoded_payload:
                lines.append(f"      Decoded  : {f.decoded_payload}")
            if verbose:
                lines.append(f"      Why      : {f.message}")
                lines.append(f"      Fix      : {f.remediation}")
                lines.append(f"      FP       : {f.fingerprint}")
    else:
        lines.append("")
        lines.append(_ansi("32", "No malicious instructions or supply-chain red flags detected.", use_color))

    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: ScanReport) -> str:
    counts = report.counts_by_severity()
    out = [
        f"# Trojan Prompt Security Report",
        "",
        f"- **Target**: `{report.target}` ({report.target_type})",
        f"- **Trust Score**: **{report.trust_score}/100** ({report.verdict})",
        f"- **Files**: {report.scanned_files} scanned, {report.skipped_files} skipped",
        f"- **Findings**: {len(report.findings)} (Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']})",
        "",
        "## Pillar Breakdown",
        "",
        "| Pillar | Score |",
        "| --- | ---: |",
    ]
    for key, label in PILLAR_LABELS.items():
        out.append(f"| {label} | {report.pillar_scores.get(key, 100)}/100 |")

    if report.tamper_alerts:
        out.extend(["", "## Tamper Alerts", ""])
        for alert in report.tamper_alerts:
            out.append(f"- {alert}")

    if report.findings:
        out.extend(["", "## Findings", "", "| Severity | Rule | Location | Title |", "| --- | --- | --- | --- |"])
        for f in report.findings:
            out.append(f"| `{f.severity.upper()}` | `{f.rule_id}` | `{f.file_path}:{f.line}` | {f.title} |")
    else:
        out.extend(["", "No threats detected."])

    return "\n".join(out)


def format_sarif(report: ScanReport) -> str:
    """Export findings as SARIF 2.1.0 for GitHub Code Scanning / CI."""
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.message},
                "help": {"text": f.remediation},
                "properties": {"security-severity": "9.0" if f.severity == "critical" else ("7.5" if f.severity == "high" else "5.0")},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Evidence: {f.snippet}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trojan Prompt (vax)",
                        "version": __version__,
                        "informationUri": "https://github.com/himanshu5trpth/trojan-prompt",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_badge(report: ScanReport) -> str:
    color = "287c65" if report.trust_score >= 90 else ("d97706" if report.trust_score >= 50 else "dc2626")
    label = f"vax%20trust%20score-{report.trust_score}%2F100-{color}"
    return (
        f"[![Trojan Prompt Trust Score](https://img.shields.io/badge/{label})]"
        f"(https://github.com/himanshu5trpth/trojan-prompt)\n"
        f"<!-- Verdict: {report.verdict} | Findings: {len(report.findings)} -->"
    )


def format_html_dossier(report: ScanReport) -> str:
    """Render a self-contained, offline dark-mode HTML Security Dossier."""
    counts = report.counts_by_severity()
    score_hex = "#22c55e" if report.trust_score >= 90 else ("#f59e0b" if report.trust_score >= 50 else "#ef4444")

    pillar_cards = []
    for key, label in PILLAR_LABELS.items():
        val = report.pillar_scores.get(key, 100)
        p_hex = "#22c55e" if val >= 85 else ("#f59e0b" if val >= 50 else "#ef4444")
        pillar_cards.append(
            f'<div class="pillar-card">'
            f'<div class="pillar-title">{html.escape(label)}</div>'
            f'<div class="pillar-score" style="color:{p_hex}">{val}/100</div>'
            f'<div class="bar-bg"><div class="bar-fill" style="width:{val}%;background:{p_hex}"></div></div>'
            f"</div>"
        )

    finding_rows = []
    for f in report.findings:
        decoded_html = (
            f'<div class="decoded"><strong>Decoded payload:</strong> <code>{html.escape(f.decoded_payload)}</code></div>'
            if f.decoded_payload
            else ""
        )
        finding_rows.append(
            f'<tr data-sev="{html.escape(f.severity)}">'
            f'<td><span class="sev sev-{html.escape(f.severity)}">{html.escape(f.severity.upper())}</span></td>'
            f'<td><code>{html.escape(f.rule_id)}</code></td>'
            f'<td><code>{html.escape(f.file_path)}:{f.line}</code></td>'
            f'<td><div class="f-title">{html.escape(f.title)}</div>'
            f'<div class="f-snip"><code>{html.escape(f.snippet)}</code></div>'
            f"{decoded_html}"
            f'<div class="f-fix">Fix: {html.escape(f.remediation)}</div></td>'
            f"</tr>"
        )

    rows_html = (
        "\n".join(finding_rows)
        if finding_rows
        else '<tr><td colspan="4" class="clean-row">No malicious instructions or supply-chain threats detected.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Trojan Prompt Security Dossier — {html.escape(report.target)}</title>
<style>
  :root {{ --bg:#0b1020; --panel:#131b31; --border:#253256; --text:#e5ecf6; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:28px; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  .hero {{ display:flex; justify-content:space-between; align-items:center; gap:20px; background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:24px; }}
  .score-box {{ text-align:center; min-width:170px; padding:16px; border-radius:12px; background:#0f172a; border:2px solid {score_hex}; }}
  .score-num {{ font-size:42px; font-weight:800; color:{score_hex}; line-height:1; }}
  .score-verdict {{ margin-top:6px; font-weight:700; font-size:14px; color:{score_hex}; }}
  h1 {{ margin:0 0 6px 0; font-size:24px; }}
  .meta {{ color:var(--muted); font-size:14px; }}
  .tagline {{ margin-top:10px; font-style:italic; color:#cbd5e1; }}
  .pillars {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; margin:20px 0; }}
  .pillar-card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .pillar-title {{ font-size:13px; color:var(--muted); margin-bottom:6px; }}
  .pillar-score {{ font-size:24px; font-weight:700; margin-bottom:8px; }}
  .bar-bg {{ height:8px; background:#1e293b; border-radius:999px; overflow:hidden; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  .filters {{ display:flex; gap:8px; margin:16px 0; flex-wrap:wrap; }}
  .filters button {{ background:var(--panel); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:6px 12px; cursor:pointer; font-weight:600; }}
  .filters button.active {{ border-color:#38bdf8; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:12px; overflow:hidden; }}
  th, td {{ text-align:left; padding:12px 14px; border-bottom:1px solid var(--border); vertical-align:top; font-size:14px; }}
  th {{ background:#0f172a; color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
  .sev {{ display:inline-block; padding:3px 8px; border-radius:6px; font-size:11px; font-weight:800; }}
  .sev-critical {{ background:#7f1d1d; color:#fecaca; }}
  .sev-high {{ background:#7c2d12; color:#fed7aa; }}
  .sev-medium {{ background:#713f12; color:#fef08a; }}
  .sev-low {{ background:#164e63; color:#cffafe; }}
  .f-title {{ font-weight:700; margin-bottom:4px; }}
  .f-snip {{ background:#0b1020; padding:6px 8px; border-radius:6px; margin:4px 0; overflow-x:auto; }}
  .decoded {{ background:#1e1b4b; border-left:3px solid #a855f7; padding:6px 8px; border-radius:4px; margin:4px 0; font-size:13px; }}
  .f-fix {{ color:#94a3b8; font-size:13px; margin-top:4px; }}
  .clean-row {{ text-align:center; color:#22c55e; font-weight:600; padding:28px; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12.5px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>Trojan Prompt — Security Dossier</h1>
      <div class="meta">Target: <code>{html.escape(report.target)}</code> &bull; {report.scanned_files} files scanned &bull; v{__version__}</div>
      <div class="tagline">{html.escape(report.verdict_tagline)}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{report.trust_score}</div>
      <div class="score-verdict">{html.escape(report.verdict)}</div>
    </div>
  </div>

  <div class="pillars">
    {"".join(pillar_cards)}
  </div>

  <div class="filters">
    <button class="active" onclick="filterSev('all', this)">All ({len(report.findings)})</button>
    <button onclick="filterSev('critical', this)">Critical ({counts['critical']})</button>
    <button onclick="filterSev('high', this)">High ({counts['high']})</button>
    <button onclick="filterSev('medium', this)">Medium ({counts['medium']})</button>
    <button onclick="filterSev('low', this)">Low ({counts['low']})</button>
  </div>

  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details &amp; Remediation</th></tr></thead>
    <tbody id="rows">{rows_html}</tbody>
  </table>
</div>
<script>
function filterSev(sev, btn) {{
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#rows tr[data-sev]').forEach(tr => {{
    tr.style.display = (sev === 'all' || tr.dataset.sev === sev) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
