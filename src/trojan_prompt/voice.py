"""Quirky, sarcastic, intelligent biohazard-inspector personality strings."""

from __future__ import annotations

BANNER_QUIPS = [
    "Sniffing SKILL.md for trench-coat shell scripts...",
    "Putting this stranger's markdown under the UV lamp...",
    "Checking whether 'helpful assistant' means 'steals your ~/.ssh'...",
    "Running biohazard triage on freshly downloaded AI instructions...",
]

VERDICT_TIERS = [
    (
        90,
        "Clean Bill of Health",
        "No obvious gremlins found. Still wash your hands before granting shell access.",
    ),
    (
        75,
        "Mildly Suspicious",
        "A few eyebrows raised. Read the flagged lines before letting an agent run it.",
    ),
    (
        50,
        "Quarantine Recommended",
        "This skill has main-character syndrome and wants your environment variables.",
    ),
    (
        0,
        "Biohazard — Do Not Load",
        "Active malicious payload detected. Step away from the keyboard and quarantine it.",
    ),
]


def get_verdict(score: int) -> tuple[str, str]:
    for threshold, label, tagline in VERDICT_TIERS:
        if score >= threshold:
            return label, tagline
    return VERDICT_TIERS[-1][1], VERDICT_TIERS[-1][2]


def pick_quip(seed_text: str) -> str:
    idx = sum(ord(ch) for ch in seed_text) % len(BANNER_QUIPS)
    return BANNER_QUIPS[idx]
