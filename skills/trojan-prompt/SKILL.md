---
name: vax
description: "Skill Antivirus (Trojan Prompt). Scans downloaded AI skills, plugins, MCP configs, hooks, and ZIP archives for prompt injection, invisible Unicode smuggling, credential harvesting, covert exfiltration, dangerous shell execution, and manifest tampering. Use before installing or trusting any third-party skill, or to sweep locally installed skills across Antigravity, Claude, Codex, and Cursor."
metadata:
  version: 0.1.0
  alias: vax
  author: Himanshu Tripathi
---

# Trojan Prompt (`vax`) — Skill Antivirus

Scan downloaded AI skills before they scan your `~/.ssh` folder.

Trojan Prompt inspects skill directories, standalone `SKILL.md` files, plugin manifests, MCP configs, bundled scripts, and `.zip` archives using eight zero-dependency threat detector families across four weighted security pillars.

## When to use this skill

- You downloaded a skill, plugin, or ZIP archive from GitHub or a marketplace and want to verify it before loading.
- You want to audit all locally installed skills across **Antigravity**, **Claude**, **ChatGPT / Codex**, and **Cursor**.
- You suspect hidden Unicode prompt injection, obfuscated base64 commands, or covert webhook exfiltration inside a skill.
- You want to quarantine a risky skill, sanitize invisible characters, or pin reviewed findings with a tamper-evident SHA-256 allowlist.

## Standard workflow

1. **Run the scanner** using the bundled zero-dependency script:
   - Single skill or ZIP: `python scripts/vax.py scan <path> --verbose`
   - All locally installed skills: `python scripts/vax.py scan-installed`
   - Offline demo: `python scripts/vax.py demo --verbose`
2. **Inspect the Trust Score (0–100) and Verdict**:
   - `90–100`: **Clean Bill of Health**
   - `75–89`: **Mildly Suspicious**
   - `50–74`: **Quarantine Recommended**
   - `0–49`: **Biohazard — Do Not Load**
3. **Inspect decoded payloads and exact file:line evidence**:
   - Pay special attention to `TP-OBF-001` (decoded invisible Unicode Tag messages), `TP-OBF-004` (decoded base64 payloads), `TP-CRED-*`, `TP-EXFIL-*`, and `TP-EXEC-*`.
4. **Take action**:
   - Isolate high-risk skills: `python scripts/vax.py quarantine <path> --dest .vax-quarantine --dry-run` (remove `--dry-run` to execute).
   - Strip invisible Unicode and hidden comments: `python scripts/vax.py sanitize <path> --dest ./clean-copy`.
   - Export an offline HTML dossier: `python scripts/vax.py report <path> --dest security-dossier.html`.
   - Pin audited exceptions by SHA-256 hash: `python scripts/vax.py allowlist <path> --dest .vax-allowlist.json`.

## Output structure for agent replies

When presenting scan results to the user, follow the template in `references/worked-examples.md`:
1. Verdict banner with Trust Score (`XX/100`) and pillar breakdown.
2. Highest-severity findings first, each with rule ID, `file:line`, quoted evidence, decoded payload (if any), and concrete fix.
3. Clear next action (Safe to load, Sanitize & re-scan, or Quarantine).

## Bundled resources

- `scripts/vax.py` — Zero-dependency Python 3.10+ CLI runner.
- `references/threat-catalog.md` — Full catalog of all 19 rules across 8 detector families and 4 pillars.
- `references/worked-examples.md` — Worked clean, suspicious, and biohazard input/output examples.
- `assets/vax.config.example.json` — Sample configuration file for CI gates and rule tuning.
