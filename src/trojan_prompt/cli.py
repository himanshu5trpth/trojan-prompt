"""Command-line interface for Trojan Prompt (alias: vax)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __app_name__, __version__
from .actions import build_allowlist, quarantine_skill, run_offline_demo, sanitize_target
from .models import ScanReport
from .reporters import (
    format_badge,
    format_html_dossier,
    format_json,
    format_markdown,
    format_sarif,
    format_text,
)
from .rules import list_rules
from .scanner import discover_installed_skill_roots, scan_target


def _load_config(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Config file not found: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def _render_report(report: ScanReport, fmt: str, verbose: bool, use_color: bool) -> str:
    fmt_low = fmt.lower()
    if fmt_low == "json":
        return format_json(report)
    if fmt_low == "markdown":
        return format_markdown(report)
    if fmt_low == "sarif":
        return format_sarif(report)
    if fmt_low == "html":
        return format_html_dossier(report)
    return format_text(report, verbose=verbose, use_color=use_color)


def _emit(content: str, output_path: str | None, *, quiet: bool = False, dry_run: bool = False) -> None:
    if output_path:
        if dry_run:
            if not quiet:
                print(f"[dry-run] Would write {len(content)} bytes to {output_path}")
        else:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(content, encoding="utf-8")
            if not quiet:
                print(f"Wrote output to {out}")
    elif not quiet:
        print(content)


def _add_common_flags(p: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    d_none = argparse.SUPPRESS if suppress_defaults else None
    d_fmt = argparse.SUPPRESS if suppress_defaults else "text"
    d_false = argparse.SUPPRESS if suppress_defaults else False

    p.add_argument("--config", metavar="PATH", default=d_none, help="Path to JSON configuration file.")
    p.add_argument("--output", "-o", metavar="PATH", default=d_none, help="Write command output to a file.")
    p.add_argument(
        "--format",
        "-f",
        choices=["text", "json", "markdown", "sarif", "html"],
        default=d_fmt,
        help="Output format (default: text).",
    )
    p.add_argument(
        "--severity",
        choices=["low", "medium", "high", "critical"],
        default=d_none,
        help="Minimum severity level to report.",
    )
    p.add_argument(
        "--fail-under",
        type=int,
        metavar="SCORE",
        default=d_none,
        help="Exit with code 1 if Trust Score is below SCORE (0-100).",
    )
    p.add_argument("--allowlist", metavar="PATH", default=d_none, help="Path to hash-pinned allowlist JSON.")
    p.add_argument("--verbose", "-v", action="store_true", default=d_false, help="Show detailed explanations, fixes, and fingerprints.")
    p.add_argument("--quiet", "-q", action="store_true", default=d_false, help="Suppress stdout output (exit code still reflects status).")
    p.add_argument("--dry-run", action="store_true", default=d_false, help="Preview file writes, quarantine, or sanitization without changing disk.")
    p.add_argument("--no-color", action="store_true", default=d_false, help="Disable ANSI color codes in terminal output.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vax",
        description=f"{__app_name__} (vax) — Skill Antivirus for downloaded AI skills, plugins, and archives.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__} ({__app_name__})")
    _add_common_flags(parser, suppress_defaults=False)

    shared = argparse.ArgumentParser(add_help=False)
    _add_common_flags(shared, suppress_defaults=True)

    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", parents=[shared], help="Scan a skill directory, single file, or .zip archive.")
    p_scan.add_argument("target", help="Path to skill folder, SKILL.md, or .zip archive.")

    p_inst = sub.add_parser("scan-installed", parents=[shared], help="Discover and scan locally installed skills across Antigravity, Claude, Codex, and Cursor.")
    p_inst.add_argument("--home", help="Override user home directory for skill discovery.")

    p_quar = sub.add_parser("quarantine", parents=[shared], help="Isolate a suspicious skill into a quarantine vault and disarm triggers.")
    p_quar.add_argument("target", help="Path to suspicious skill directory or file.")
    p_quar.add_argument("--dest", default=".vax-quarantine", help="Quarantine vault directory (default: .vax-quarantine).")
    p_quar.add_argument("--move", action="store_true", help="Move instead of copy into quarantine.")

    p_san = sub.add_parser("sanitize", parents=[shared], help="Strip invisible Unicode, BiDi controls, and hidden comment payloads into a clean copy.")
    p_san.add_argument("target", help="Path to skill directory or file.")
    p_san.add_argument("--dest", required=True, help="Destination path for sanitized copy.")

    p_rep = sub.add_parser("report", parents=[shared], help="Export an offline dark-mode HTML Security Dossier.")
    p_rep.add_argument("target", help="Path to skill folder, file, or .zip archive.")
    p_rep.add_argument("--dest", required=True, help="Output HTML file path.")

    p_allow = sub.add_parser("allowlist", parents=[shared], help="Generate a SHA-256 hash-pinned allowlist from current findings.")
    p_allow.add_argument("target", help="Path to skill folder, file, or .zip archive.")
    p_allow.add_argument("--dest", required=True, help="Output allowlist JSON file path.")

    p_badge = sub.add_parser("badge", parents=[shared], help="Print a Markdown Trust Score badge for a scanned skill.")
    p_badge.add_argument("target", help="Path to skill folder, file, or .zip archive.")

    sub.add_parser("demo", parents=[shared], help="Run an offline demo comparing a clean skill against a synthetic Trojan skill.")
    sub.add_parser("rules", parents=[shared], help="List all detector rules, severities, and pillars.")
    sub.add_parser("doctor", parents=[shared], help="Check runtime health, rule registry, and local agent skill directories.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    use_color = (not args.no_color) and sys.stdout.isatty() and args.output is None

    try:
        config = _load_config(args.config)
        min_sev = args.severity or config.get("severity")
        fail_under = args.fail_under if args.fail_under is not None else config.get("fail_under")

        if args.command == "scan":
            report = scan_target(
                args.target,
                min_severity=min_sev,
                allowlist_path=args.allowlist,
                config=config,
            )
            rendered = _render_report(report, args.format, args.verbose, use_color)
            _emit(rendered, args.output, quiet=args.quiet, dry_run=args.dry_run)
            if fail_under is not None and report.trust_score < fail_under:
                return 1
            return 0

        if args.command == "scan-installed":
            home_path = Path(args.home) if args.home else None
            roots = discover_installed_skill_roots(home_path)
            if not roots:
                _emit("No local skill directories found.", args.output, quiet=args.quiet, dry_run=args.dry_run)
                return 0
            summaries = []
            lowest_score = 100
            for label, root_dir in roots:
                for child in sorted(root_dir.iterdir()):
                    if child.name.startswith("."):
                        continue
                    rep = scan_target(child, min_severity=min_sev, allowlist_path=args.allowlist, config=config)
                    lowest_score = min(lowest_score, rep.trust_score)
                    summaries.append(
                        {
                            "host": label,
                            "skill": child.name,
                            "path": str(child),
                            "trust_score": rep.trust_score,
                            "verdict": rep.verdict,
                            "findings": len(rep.findings),
                        }
                    )
            if args.format == "json":
                out = json.dumps({"installed_scans": summaries}, indent=2)
            else:
                lines = [f"=== Installed Skill Sweep ({len(summaries)} items) ==="]
                for s in summaries:
                    lines.append(
                        f"  [{s['trust_score']:>3}/100] {s['verdict']:<24} | {s['host']:<22} | {s['skill']} ({s['findings']} findings)"
                    )
                out = "\n".join(lines)
            _emit(out, args.output, quiet=args.quiet, dry_run=args.dry_run)
            if fail_under is not None and lowest_score < fail_under:
                return 1
            return 0

        if args.command == "quarantine":
            res = quarantine_skill(args.target, args.dest, move=args.move, dry_run=args.dry_run)
            out = json.dumps(res, indent=2) if args.format == "json" else (
                f"Quarantine ({'DRY RUN' if args.dry_run else res['mode'].upper()}): {res['source']}\n"
                f"Vault        : {res['vault_dir']}\n"
                f"Trust Score  : {res['trust_score']}/100 ({res['verdict']})\n"
                f"Disarmed     : {', '.join(res['disarmed_files']) or 'none'}"
            )
            _emit(out, args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "sanitize":
            res = sanitize_target(args.target, args.dest, dry_run=args.dry_run)
            out = json.dumps(res, indent=2) if args.format == "json" else (
                f"Sanitize ({'DRY RUN' if args.dry_run else 'COMPLETE'}): {args.target} -> {res['destination']}\n"
                f"Files        : {res['files_processed']} processed, {res['files_modified']} modified\n"
                f"Stripped     : unicode_tags={res['unicode_tags_removed']}, zero_width={res['zero_width_removed']}, "
                f"bidi={res['bidi_removed']}, comments={res['suspicious_comments_removed']}"
            )
            _emit(out, args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "report":
            report = scan_target(args.target, min_severity=min_sev, allowlist_path=args.allowlist, config=config)
            html_doc = format_html_dossier(report)
            _emit(html_doc, args.dest, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "allowlist":
            report = scan_target(args.target, min_severity=min_sev, config=config)
            payload = build_allowlist(report, args.dest, dry_run=args.dry_run)
            msg = (
                f"[dry-run] Would pin {len(payload['entries'])} findings across {len(payload['file_hashes'])} files to {args.dest}"
                if args.dry_run
                else f"Pinned {len(payload['entries'])} findings across {len(payload['file_hashes'])} files to {args.dest}"
            )
            _emit(msg, args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "badge":
            report = scan_target(args.target, min_severity=min_sev, allowlist_path=args.allowlist, config=config)
            _emit(format_badge(report), args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "demo":
            clean_rep, evil_rep = run_offline_demo()
            if args.format == "json":
                out = json.dumps({"clean": clean_rep.to_dict(), "malicious": evil_rep.to_dict()}, indent=2)
            else:
                out = (
                    format_text(clean_rep, verbose=args.verbose, use_color=use_color)
                    + "\n\n"
                    + format_text(evil_rep, verbose=args.verbose, use_color=use_color)
                )
            _emit(out, args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "rules":
            rules = list_rules()
            if args.format == "json":
                out = json.dumps(
                    [
                        {
                            "rule_id": r.rule_id,
                            "family": r.family,
                            "pillar": r.pillar,
                            "severity": r.severity,
                            "penalty": r.penalty,
                            "title": r.title,
                            "description": r.description,
                        }
                        for r in rules
                    ],
                    indent=2,
                )
            else:
                lines = [f"Trojan Prompt Detector Rules ({len(rules)} active):"]
                for r in rules:
                    lines.append(f"  {r.rule_id:<13} [{r.severity.upper():<8}] (-{r.penalty:>2}) {r.title}")
                out = "\n".join(lines)
            _emit(out, args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

        if args.command == "doctor":
            roots = discover_installed_skill_roots()
            info = {
                "tool": __app_name__,
                "version": __version__,
                "python": sys.version.split()[0],
                "rules_loaded": len(list_rules()),
                "discovered_skill_roots": [{"host": label, "path": str(p)} for label, p in roots],
                "status": "healthy",
            }
            if args.format == "json":
                out = json.dumps(info, indent=2)
            else:
                lines = [
                    f"Trojan Prompt Doctor (vax v{__version__})",
                    f"  Python version : {info['python']} (OK)",
                    f"  Rules loaded   : {info['rules_loaded']} rules across 8 detector families (OK)",
                    f"  Skill roots    : {len(roots)} local agent directories found",
                ]
                for label, p in roots:
                    lines.append(f"    - {label}: {p}")
                out = "\n".join(lines)
            _emit(out, args.output, quiet=args.quiet, dry_run=args.dry_run)
            return 0

    except Exception as exc:
        print(f"vax error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
