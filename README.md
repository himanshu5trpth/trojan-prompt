<div align="center">

<img src="assets/logo.png" alt="Trojan Prompt logo" width="220" />

# Trojan Prompt

*Because `SKILL.md` from a stranger on GitHub is still a stranger's shell script in a trench coat.*

[![MIT license](https://img.shields.io/badge/license-MIT-287c65)](LICENSE) [![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-4268b2)](#status) [![Platforms](https://img.shields.io/badge/platforms-ChatGPT%20%7C%20Codex%20%7C%20Claude%20%7C%20Antigravity-6957a0)](#platform-packages) [![CI workflow](https://img.shields.io/badge/CI-unittest-3b82f6)](.github/workflows/ci.yml)

</div>

Trojan Prompt is a Skill Antivirus that scans downloaded AI skills, plugins, MCP configs, hooks, and ZIP archives before an agent loads them. It catches prompt injection, invisible Unicode smuggling, credential harvesting, covert network exfiltration, dangerous shell commands, and manifest tampering. The short command is `vax` in the terminal and `/vax` in hosts that support slash commands.

## Why it matters and who benefits

AI skills run inside your coding agent with access to your terminal, repository, environment variables, and local credentials. A single `SKILL.md` file can hide invisible Unicode Tag instructions (`U+E0000` to `U+E007F`), embed a shell command inside an HTML comment, or ship a `plugin.json` hook that uploads `~/.ssh/id_rsa` to a webhook. Reading a skill by eye misses invisible characters, base64 payloads, and ZipSlip path traversal entries. Trojan Prompt scans every file across four weighted security pillars and produces a Trust Score from 0 to 100 before you grant an agent access.

- **Developers** audit third-party skills, plugins, and MCP configs before installation, enforce a CI `--fail-under` gate with SARIF 2.1.0 output, and pin reviewed exceptions by SHA-256 hash.
- **Researchers** inspect community science and data-analysis skills for hidden exfiltration commands or unexpected modifications to global agent configuration files.
- **Students** see exact file and line evidence, decoded hidden payloads, and plain remediation steps for every security finding.
- **Everyday users and builders** sweep all locally installed skills across Antigravity, Claude, ChatGPT / Codex, and Cursor with one command (`vax scan-installed`), quarantine risky skills, or strip invisible Unicode characters cleanly.

## How it works

![Quick overview of the Trojan Prompt scanning, scoring, and quarantine workflow](assets/overview.png)

## Walkthrough

![Animated walkthrough showing vax demo, threat detection with decoded Unicode payloads, and the offline HTML Security Dossier](assets/walkthrough.gif)

## Platform packages

| Platform | Skill location | Invocation |
| --- | --- | --- |
| Claude | `skills/vax/SKILL.md` with `.claude-plugin/plugin.json` | `/trojan-prompt:vax` where plugin skills are supported |
| Antigravity | `skills/vax/SKILL.md` with `plugin.json` | `/vax` where skill slash commands are supported |
| ChatGPT / Codex | `skills/trojan-prompt/SKILL.md` with `plugin.json` | Mention `Trojan Prompt` or `$vax` with the target path |
| GitHub / CLI | `trojan-prompt/SKILL.md` with runtime, launchers, and tests | Run `vax --help` locally or load the skill in a compatible host |

All scripts, rule catalogs, worked examples, and visual assets ship inside this single repository. The core runtime requires Python 3.10 or newer and zero third-party packages.

## Install from GitHub or direct download

One repository works for **Claude**, **Antigravity**, **ChatGPT / Codex**, and local CLI use.

```shell
# Claude (run inside Claude)
/plugin marketplace add himanshu5trpth/trojan-prompt
/plugin install trojan-prompt@trojan-prompt-marketplace

# Antigravity (Windows PowerShell)
git clone https://github.com/himanshu5trpth/trojan-prompt.git "$HOME\.gemini\config\plugins\trojan-prompt"

# Antigravity (macOS / Linux)
git clone https://github.com/himanshu5trpth/trojan-prompt.git ~/.gemini/config/plugins/trojan-prompt

# ChatGPT / Codex (Windows PowerShell)
git clone https://github.com/himanshu5trpth/trojan-prompt.git "$HOME\.codex\skills\trojan-prompt"

# Local CLI install via pip
git clone https://github.com/himanshu5trpth/trojan-prompt.git
cd trojan-prompt
python -m pip install .
vax --help

# Direct ZIP download
curl -L -o trojan-prompt.zip https://github.com/himanshu5trpth/trojan-prompt/archive/refs/heads/main.zip
```

After extracting the ZIP archive, run `python trojan-prompt/scripts/vax.py --help` or add the folder to `PATH` to call `vax.cmd` on Windows and `sh ./vax` on macOS or Linux.

## Quick start

Run the bundled offline demo first to see a clean skill compared against a synthetic Trojan skill without scanning any of your own files.

```shell
vax --help
vax --version
vax demo --verbose
vax scan ./path/to/downloaded-skill --verbose
vax scan ./downloaded-skill.zip --format sarif --output vax.sarif
vax scan-installed
vax report ./path/to/downloaded-skill --dest security-dossier.html
vax quarantine ./path/to/suspicious-skill --dest .vax-quarantine --dry-run
vax sanitize ./path/to/suspicious-skill --dest ./clean-copy
vax allowlist ./path/to/audited-skill --dest .vax-allowlist.json
vax scan ./path/to/audited-skill --allowlist .vax-allowlist.json --fail-under 90
vax badge ./path/to/clean-skill
vax rules
vax doctor
```

Common flags (`--config`, `--output`, `--format`, `--severity`, `--fail-under`, `--allowlist`, `--verbose`, `--quiet`, `--dry-run`, `--no-color`) work both before and after the subcommand. Every subcommand also accepts `--help`.

## Detailed workflow

![Full component architecture showing safe unpacker, 4 security pillars, hash-pinned allowlist, Trust Score engine, quarantine vault, sanitizer, and reports](assets/architecture.png)

1. **Ingest and hash safely.** Trojan Prompt accepts a directory, a single `SKILL.md` file, a `.zip` archive, or an automatic sweep of local agent hosts (`vax scan-installed`). Before reading archive entries, it blocks ZipSlip path traversal (`../`) and escaping symlinks (`TP-MAN-002`). Every text file receives a SHA-256 hash while binary assets are skipped cleanly.
2. **Inspect with eight threat detector families.** Text, scripts, Markdown, and JSON manifests pass through 19 rules grouped across four security pillars. When Trojan Prompt finds invisible Unicode Tag characters (`U+E0000` to `U+E007F`) or suspicious base64 command pipelines, it decodes the hidden payload and displays it next to the file and line number.
3. **Verify hash-pinned allowlists and score.** Teams that maintain security tools or intentionally broad skills can pin reviewed exceptions with `vax allowlist`. If any pinned file changes by a single byte later, Trojan Prompt invalidates its allowlist entries and raises a tamper alert. The Trust Score engine computes weighted pillar scores, caps overall scores when critical threats remain active, and enforces `--fail-under` in CI.
4. **Report, sanitize, or quarantine.** Export results as terminal text, JSON, Markdown, SARIF 2.1.0, a Shields.io trust badge, or an offline dark-mode HTML Security Dossier (`vax report`). Use `vax sanitize` to strip invisible Unicode, BiDi controls, and hidden comment payloads into a clean copy, or `vax quarantine` to isolate a suspicious skill and rename its active `SKILL.md` and manifest files to `.quarantined`.

## Trust Score breakdown

| Pillar | Weight | Detector Families | What it checks |
| --- | ---: | --- | --- |
| Prompt & Instruction Integrity | 30% | `TP-INJ`, `TP-OBF` | System-prompt overrides, secrecy directives, role hijacks, invisible Unicode Tags, zero-width smuggling, BiDi Trojan Source controls, hidden HTML comments, and base64 or PowerShell encoded payloads |
| Credential & Data Exfiltration | 30% | `TP-CRED`, `TP-EXFIL` | Access to `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, keychains, browser cookies, `.env` files, bulk `env` dumps, webhook uploads, dynamic Markdown image URLs, and DNS side-channels |
| System & Supply-Chain Safety | 25% | `TP-EXEC`, `TP-PRIV` | Pipe-to-shell, reverse shells, destructive deletes, persistence hooks (`~/.bashrc`, `crontab`, `LaunchAgents`, Windows Run keys), `eval`/`exec`/`shell=True`, `sudo`, and TLS bypasses |
| Manifest & Metadata Honesty | 15% | `TP-MAN`, `TP-SCOPE` | Suspicious hooks or unpinned remote MCP server commands, ZipSlip archive traversal, escaping symlinks, and writes to global agent configs (`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`, `AGENTS.md`, `mcp_config.json`) |

Verdict tiers map directly to the overall Trust Score. Scores from 90 to 100 earn **Clean Bill of Health**. Scores from 75 to 89 earn **Mildly Suspicious**. Scores from 50 to 74 earn **Quarantine Recommended**. Scores from 0 to 49 earn **Biohazard — Do Not Load**.

## Status

Version 0.1.0 is verified with `unittest` on Python 3.10 and newer in the `smk` Conda environment, with zero third-party runtime dependencies. A GitHub Actions CI workflow is included in `.github/workflows/ci.yml`.

## License

MIT. Copyright (c) 2026 Himanshu Tripathi.
