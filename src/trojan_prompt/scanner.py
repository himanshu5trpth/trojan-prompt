"""Directory, single-file, ZIP-archive, and installed-skills scanner for Trojan Prompt."""

from __future__ import annotations

import hashlib
import json
import os
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from .detectors import make_traversal_finding, scan_text_content
from .models import Finding, SEVERITY_ORDER, ScanReport
from .scoring import compute_scores

IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
    ".pdf", ".mp4", ".mov", ".avi", ".mp3", ".wav", ".woff", ".woff2", ".ttf", ".eot",
    ".pyc", ".pyo", ".so", ".dll", ".exe", ".bin", ".tar", ".gz", ".7z", ".rar",
}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB cap per text file


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample[:4096]


def _load_allowlist(allowlist_path: str | Path | None) -> dict[str, Any]:
    if not allowlist_path:
        return {}
    p = Path(allowlist_path)
    if not p.exists():
        raise FileNotFoundError(f"Allowlist file not found: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def _apply_allowlist(
    findings: list[Finding],
    file_hashes: dict[str, str],
    allowlist_data: dict[str, Any],
) -> tuple[list[Finding], int, list[str]]:
    if not allowlist_data:
        return findings, 0, []

    entries = allowlist_data.get("entries", [])
    pinned_files = allowlist_data.get("file_hashes", {})
    tamper_alerts: list[str] = []

    for rel_path, expected_hash in pinned_files.items():
        actual = file_hashes.get(rel_path)
        if actual and actual != expected_hash:
            tamper_alerts.append(
                f"Tamper alert: '{rel_path}' changed since allowlist creation (expected {expected_hash[:12]}, got {actual[:12]}). Allowlist entries for this file were invalidated."
            )

    tampered_paths = {
        rel_path
        for rel_path, expected_hash in pinned_files.items()
        if file_hashes.get(rel_path) and file_hashes.get(rel_path) != expected_hash
    }

    allowed_fps = {
        entry["fingerprint"]
        for entry in entries
        if isinstance(entry, dict) and entry.get("file_path") not in tampered_paths
    }

    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if f.fingerprint in allowed_fps:
            suppressed += 1
        else:
            kept.append(f)

    return kept, suppressed, tamper_alerts


def _filter_severity(findings: list[Finding], min_severity: str | None) -> list[Finding]:
    if not min_severity:
        return findings
    threshold = SEVERITY_ORDER.get(min_severity.lower(), 1)
    return [f for f in findings if SEVERITY_ORDER.get(f.severity, 1) >= threshold]


def scan_target(
    target: str | Path,
    *,
    min_severity: str | None = None,
    allowlist_path: str | Path | None = None,
    config: dict[str, Any] | None = None,
) -> ScanReport:
    """Scan a directory, single file, or .zip archive and return a ScanReport."""
    path = Path(target).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Target path does not exist: {path}")

    cfg = config or {}
    disabled_rules = set(cfg.get("disabled_rules", []))
    allowlist_data = _load_allowlist(allowlist_path)

    findings: list[Finding] = []
    file_hashes: dict[str, str] = {}
    scanned_files = 0
    skipped_files = 0
    target_type = "directory"

    if path.is_file() and path.suffix.lower() == ".zip":
        target_type = "zip"
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                member = info.filename
                pure = PurePosixPath(member)
                if pure.is_absolute() or ".." in pure.parts or member.startswith("\\"):
                    findings.append(
                        make_traversal_finding(member, f"ZipSlip path traversal entry in archive: {member}")
                    )
                    continue
                ext = Path(member).suffix.lower()
                if ext in BINARY_EXTENSIONS or info.file_size > MAX_FILE_BYTES:
                    skipped_files += 1
                    continue
                raw = zf.read(info)
                if _is_binary_bytes(raw):
                    skipped_files += 1
                    continue
                digest = sha256_bytes(raw)
                file_hashes[member] = digest
                text = raw.decode("utf-8", errors="replace")
                findings.extend(scan_text_content(member, text, digest, ext, Path(member).name))
                scanned_files += 1

    elif path.is_file():
        target_type = "file"
        raw = path.read_bytes()
        if path.suffix.lower() in BINARY_EXTENSIONS or _is_binary_bytes(raw) or len(raw) > MAX_FILE_BYTES:
            skipped_files += 1
        else:
            digest = sha256_bytes(raw)
            rel_name = path.name
            file_hashes[rel_name] = digest
            text = raw.decode("utf-8", errors="replace")
            findings.extend(scan_text_content(rel_name, text, digest, path.suffix.lower(), path.name))
            scanned_files += 1

    else:
        target_type = "directory"
        for root, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            for fname in sorted(files):
                full_path = Path(root) / fname
                rel_path = full_path.relative_to(path).as_posix()

                # Check escaping symlinks
                if full_path.is_symlink():
                    try:
                        resolved_link = full_path.resolve()
                        resolved_link.relative_to(path)
                    except ValueError:
                        findings.append(
                            make_traversal_finding(
                                rel_path,
                                f"Symlink '{rel_path}' escapes skill root directory.",
                            )
                        )
                        skipped_files += 1
                        continue

                ext = full_path.suffix.lower()
                try:
                    size = full_path.stat().st_size
                except OSError:
                    skipped_files += 1
                    continue

                if ext in BINARY_EXTENSIONS or size > MAX_FILE_BYTES:
                    skipped_files += 1
                    continue

                try:
                    raw = full_path.read_bytes()
                except OSError:
                    skipped_files += 1
                    continue

                if _is_binary_bytes(raw):
                    skipped_files += 1
                    continue

                digest = sha256_bytes(raw)
                file_hashes[rel_path] = digest
                text = raw.decode("utf-8", errors="replace")
                findings.extend(scan_text_content(rel_path, text, digest, ext, fname))
                scanned_files += 1

    if disabled_rules:
        findings = [f for f in findings if f.rule_id not in disabled_rules]

    findings, suppressed, tamper_alerts = _apply_allowlist(findings, file_hashes, allowlist_data)
    findings = _filter_severity(findings, min_severity)

    # Sort findings: highest severity first, then file path, then line
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))

    trust_score, pillar_scores, verdict, tagline = compute_scores(findings)
    return ScanReport(
        target=str(path),
        target_type=target_type,
        scanned_files=scanned_files,
        skipped_files=skipped_files,
        trust_score=trust_score,
        verdict=verdict,
        verdict_tagline=tagline,
        pillar_scores=pillar_scores,
        findings=findings,
        suppressed_count=suppressed,
        tamper_alerts=tamper_alerts,
        file_hashes=file_hashes,
    )


def discover_installed_skill_roots(home: Path | None = None) -> list[tuple[str, Path]]:
    """Discover local skill/plugin directories for Antigravity, Claude, Codex, and Cursor."""
    base = home or Path.home()
    candidates = [
        ("Antigravity skills", base / ".gemini" / "config" / "skills"),
        ("Antigravity plugins", base / ".gemini" / "config" / "plugins"),
        ("Claude skills", base / ".claude" / "skills"),
        ("Claude plugins", base / ".claude" / "plugins"),
        ("ChatGPT / Codex skills", base / ".codex" / "skills"),
        ("Cursor skills", base / ".cursor" / "skills"),
    ]
    return [(label, p) for label, p in candidates if p.exists() and p.is_dir()]
