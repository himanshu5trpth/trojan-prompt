#!/usr/bin/env python3
"""Standalone entrypoint wrapper for Trojan Prompt (vax)."""

from __future__ import annotations

import sys
from pathlib import Path


def _bootstrap_src() -> None:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "src"
        if (candidate / "trojan_prompt" / "__init__.py").exists():
            if str(candidate) not in sys.path:
                sys.path.insert(0, str(candidate))
            return


_bootstrap_src()

from trojan_prompt.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
