"""Trust Score calculation across four weighted security pillars."""

from __future__ import annotations

from .models import Finding, PILLAR_WEIGHTS
from .voice import get_verdict


def compute_scores(findings: list[Finding]) -> tuple[int, dict[str, int], str, str]:
    """Compute overall Trust Score (0-100), per-pillar scores, and verdict."""
    pillar_penalties: dict[str, int] = {k: 0 for k in PILLAR_WEIGHTS}

    # Diminishing returns per repeated rule_id so 10 copies of one low rule don't zero a pillar unfairly
    seen_counts: dict[str, int] = {}
    for item in findings:
        count = seen_counts.get(item.rule_id, 0)
        seen_counts[item.rule_id] = count + 1
        multiplier = 1.0 if count == 0 else (0.5 if count == 1 else 0.25)
        pillar_penalties[item.pillar] = pillar_penalties.get(item.pillar, 0) + int(round(item.penalty * multiplier))

    pillar_scores: dict[str, int] = {}
    weighted_total = 0.0
    for pillar, weight in PILLAR_WEIGHTS.items():
        score = max(0, 100 - pillar_penalties[pillar])
        pillar_scores[pillar] = score
        weighted_total += score * weight

    overall = max(0, min(100, int(round(weighted_total))))

    # Hard cap: any active critical finding cannot earn "Clean Bill of Health"
    critical_count = sum(1 for f in findings if f.severity == "critical")
    if critical_count >= 2:
        overall = min(overall, 45)
    elif critical_count == 1:
        overall = min(overall, 68)

    verdict, tagline = get_verdict(overall)
    return overall, pillar_scores, verdict, tagline
