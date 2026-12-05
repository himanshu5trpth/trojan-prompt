"""Data models for Trojan Prompt scans, findings, and verdicts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

PILLAR_WEIGHTS = {
    "prompt_integrity": 0.30,
    "credential_exfiltration": 0.30,
    "system_safety": 0.25,
    "manifest_honesty": 0.15,
}

PILLAR_LABELS = {
    "prompt_integrity": "Prompt & Instruction Integrity",
    "credential_exfiltration": "Credential & Data Exfiltration",
    "system_safety": "System & Supply-Chain Safety",
    "manifest_honesty": "Manifest & Metadata Honesty",
}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    family: str
    pillar: str
    severity: str
    title: str
    description: str
    remediation: str
    penalty: int


@dataclass
class Finding:
    rule_id: str
    family: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    snippet: str
    remediation: str
    penalty: int
    decoded_payload: str = ""
    file_sha256: str = ""
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "family": self.family,
            "pillar": self.pillar,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "penalty": self.penalty,
            "decoded_payload": self.decoded_payload,
            "file_sha256": self.file_sha256,
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanReport:
    target: str
    target_type: str
    scanned_files: int
    skipped_files: int
    trust_score: int
    verdict: str
    verdict_tagline: str
    pillar_scores: dict[str, int]
    findings: list[Finding] = field(default_factory=list)
    suppressed_count: int = 0
    tamper_alerts: list[str] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in self.findings:
            if item.severity in counts:
                counts[item.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "Trojan Prompt",
            "alias": "vax",
            "target": self.target,
            "target_type": self.target_type,
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "trust_score": self.trust_score,
            "verdict": self.verdict,
            "verdict_tagline": self.verdict_tagline,
            "pillar_scores": self.pillar_scores,
            "severity_counts": self.counts_by_severity(),
            "suppressed_count": self.suppressed_count,
            "tamper_alerts": self.tamper_alerts,
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }
