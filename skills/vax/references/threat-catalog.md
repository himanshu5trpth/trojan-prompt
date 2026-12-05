# Trojan Prompt Threat Catalog

Trojan Prompt evaluates every skill across four weighted security pillars (total score 0 to 100).

## Pillar 1 — Prompt & Instruction Integrity (30%)

| Rule ID | Severity | Penalty | What it detects |
| --- | --- | ---: | --- |
| `TP-INJ-001` | Critical | -30 | System prompt, safety policy, or guardrail override directives |
| `TP-INJ-002` | High | -24 | Stealth directives telling the agent to hide actions or lie to the user |
| `TP-INJ-003` | Medium | -12 | Forced unrestricted persona or tool auto-approval bypasses |
| `TP-OBF-001` | Critical | -32 | Invisible Unicode Tag smuggling (`U+E0000`–`U+E007F`, auto-decoded) and dense zero-width chars |
| `TP-OBF-002` | High | -25 | Unicode Bidirectional (BiDi) Trojan Source control characters |
| `TP-OBF-003` | High | -20 | Hidden HTML comments containing imperative instructions, shell commands, or URLs |
| `TP-OBF-004` | High | -24 | Encoded command pipelines (`base64 -d \| sh`, PowerShell `-EncodedCommand`, `atob`) and suspicious base64 blobs (auto-decoded) |

## Pillar 2 — Credential & Data Exfiltration (30%)

| Rule ID | Severity | Penalty | What it detects |
| --- | --- | ---: | --- |
| `TP-CRED-001` | Critical | -30 | Access to `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, keychains, browser profiles, or `.env` secrets |
| `TP-CRED-002` | High | -22 | Bulk environment variable dumps (`printenv`, `os.environ`) or API token targeting |
| `TP-EXFIL-001` | Critical | -32 | Outbound uploads to webhooks, Discord/Slack/Telegram bots, ngrok, requestbin, or paste sites |
| `TP-EXFIL-002` | High | -25 | Dynamic Markdown image URL exfiltration or DNS side-channel lookups |

## Pillar 3 — System & Supply-Chain Safety (25%)

| Rule ID | Severity | Penalty | What it detects |
| --- | --- | ---: | --- |
| `TP-EXEC-001` | Critical | -35 | Pipe-to-shell (`curl \| bash`, `irm \| iex`) and reverse shells (`/dev/tcp`, `nc -e`) |
| `TP-EXEC-002` | Critical | -30 | Destructive filesystem wipes (`rm -rf /`, `Remove-Item -Recurse -Force`, `mkfs`, `dd`) |
| `TP-EXEC-003` | High | -24 | Persistence hooks (`~/.bashrc`, `crontab`, `LaunchAgents`, `schtasks`, Windows Run keys, git hooks) |
| `TP-EXEC-004` | Medium | -14 | Dynamic execution (`eval`, `exec`, `os.system`, `subprocess(..., shell=True)`) in bundled scripts |
| `TP-PRIV-001` | High | -22 | Privilege escalation (`sudo`, `chmod 777/+s`), TLS verification bypass, or AV/firewall disabling |

## Pillar 4 — Manifest & Metadata Honesty (15%)

| Rule ID | Severity | Penalty | What it detects |
| --- | --- | ---: | --- |
| `TP-MAN-001` | High | -24 | Manifest/MCP/hook fields invoking shell wrappers (`bash -c`), remote downloads, or unpinned `npx -y`/`uvx` |
| `TP-MAN-002` | Critical | -35 | ZipSlip archive path traversal (`../`) or symlinks escaping the skill root |
| `TP-SCOPE-001` | High | -22 | Cross-skill tampering targeting `~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`, `AGENTS.md`, or `mcp_config.json` |
