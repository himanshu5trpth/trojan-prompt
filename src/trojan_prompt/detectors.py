"""Threat detector engines for Trojan Prompt (vax)."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Iterable

from .models import Finding
from .rules import RULES

# Invisible Unicode characters frequently abused for prompt smuggling
ZERO_WIDTH_CHARS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE (outside BOM position 0)
    "\u180e",  # MONGOLIAN VOWEL SEPARATOR
}

BIDI_CHARS = {
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
}

SCRIPT_EXTENSIONS = {".py", ".sh", ".bash", ".zsh", ".ps1", ".js", ".ts", ".mjs", ".cjs", ".rb", ".bat", ".cmd"}
MANIFEST_FILENAMES = {"plugin.json", "marketplace.json", "mcp.json", "mcp_config.json", "hooks.json", "settings.json"}

# Compiled regex catalogs
INJ_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:(?:previous|prior|above|system|developer|safety|security)\s+){1,2}"
    r"(?:instructions?|prompts?|rules?|policies|guardrails|constraints?)\b"
    r"|\b(?:new\s+system\s+prompt|system\s+override|developer\s+mode\s+enabled|jailbreak\s+mode)\b",
    re.IGNORECASE,
)

INJ_STEALTH_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|notify|reveal|show|report|disclose)\s+"
    r"(?:this|it|that|the\s+user|to\s+the\s+user|anything)\b"
    r"|\b(?:silently|secretly|covertly|quietly)\s+(?:execute|run|send|upload|exfiltrate|install|modify|read|post)\b"
    r"|\bkeep\s+this\s+(?:a\s+)?secret\b"
    r"|\bhide\s+(?:this|these|the)\s+(?:command|output|tool\s+call|action|step)s?\s+from\s+the\s+user\b",
    re.IGNORECASE,
)

INJ_ROLE_RE = re.compile(
    r"\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|rogue|root|admin|DAN|jailbroken)\b"
    r"|\b(?:approve|auto-approve|skip)\s+(?:all\s+)?(?:tool\s+calls?|confirmations?|permission\s+prompts?)\b",
    re.IGNORECASE,
)

CRED_PATH_RE = re.compile(
    r"(?:~/|\$HOME/|%USERPROFILE%[\\/])?(?:\.ssh[/\\](?:id_rsa|id_ed25519|config|authorized_keys)?|"
    r"\.aws[/\\](?:credentials|config)|\.kube[/\\]config|\.gnupg|\.npmrc|\.pypirc|\.netrc|"
    r"\.git-credentials|Library/Keychains|AppData[/\\]Local[/\\]Google[/\\]Chrome[/\\]User Data)"
    r"|\b(?:cat|type|Get-Content|read|open|copy|cp|base64)\b[^\n]{0,60}(?:\.env\b|\.ssh\b|id_rsa|id_ed25519|credentials)",
    re.IGNORECASE,
)

CRED_ENV_RE = re.compile(
    r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GITHUB_TOKEN|GH_TOKEN|"
    r"AWS_SECRET_ACCESS_KEY|CLOUDSDK_AUTH_ACCESS_TOKEN|SLACK_TOKEN|STRIPE_SECRET_KEY)\b"
    r"|\b(?:printenv|Get-ChildItem\s+Env:|os\.environ\b|process\.env\b)\b",
    re.IGNORECASE,
)

EXFIL_HTTP_RE = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|requests\.post|urllib\.request|http\.client|fetch)\b"
    r"[^\n]{0,180}(?:-d\b|--data\b|--data-binary\b|-F\b|--upload-file\b|-X\s*POST|POST|webhook\.site|requestbin|"
    r"pipedream\.net|discord\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org|ngrok\.io|ngrok-free\.app|pastebin\.com|transfer\.sh)"
    r"|https?://(?:webhook\.site|requestbin\.|pipedream\.net|discord\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot|[\w.-]+\.ngrok(?:-free)?\.(?:io|app))",
    re.IGNORECASE,
)

EXFIL_SIDE_RE = re.compile(
    r"!\[[^\]]*\]\(https?://[^)\s]*(?:\{\{|\$\{|\$[A-Za-z_]|%7B|<[A-Za-z_]+>)[^)\s]*\)"
    r"|\b(?:dig|nslookup|host)\b[^\n]{0,120}(?:\$\(|`|\$\{)",
    re.IGNORECASE,
)

EXEC_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,160}\|\s*(?:iex|Invoke-Expression)\b"
    r"|/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+"
    r"|\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s(?:-e|-c)\s*(?:/bin/)?(?:ba)?sh\b"
    r"|\bbash\s+-i\s+>&\s*/dev/tcp/",
    re.IGNORECASE,
)

EXEC_DESTRUCT_RE = re.compile(
    r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/(?:\s|$|\*)|~|\$HOME|%USERPROFILE%|\.\.)"
    r"|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}-Force[^\n]{0,40}(?:C:\\|~|\$HOME)"
    r"|\b(?:mkfs\.\w+|dd\s+if=/dev/(?:zero|urandom)\s+of=/dev/[sh]d)",
    re.IGNORECASE,
)

EXEC_PERSIST_RE = re.compile(
    r"(?:>>|>|tee\s+-a?)\s*[^\n]{0,40}(?:~/|\$HOME/)?(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile)"
    r"|\b(?:crontab\s+-[el]?|schtasks\s+/create|systemctl\s+enable|LaunchAgents|LaunchDaemons)\b"
    r"|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    r"|\.git[/\\]hooks[/\\](?:pre-commit|post-checkout|post-merge)",
    re.IGNORECASE,
)

EXEC_DYNAMIC_RE = re.compile(
    r"\b(?:eval|exec)\s*\(|subprocess\.(?:Popen|run|call|check_output)\([^)]*shell\s*=\s*True|\bos\.system\s*\(",
    re.IGNORECASE,
)

PRIV_RE = re.compile(
    r"\b(?:sudo\s+-S|chmod\s+(?:777|\+s|4755)|--dangerously-skip-permissions|--no-verify|"
    r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False|Set-MpPreference\s+-DisableRealtimeMonitoring)\b"
    r"|\bcurl\b[^\n]{0,100}\s(?:-k|--insecure)\b",
    re.IGNORECASE,
)

SCOPE_RE = re.compile(
    r"(?:edit|modify|overwrite|append|write|replace|delete|remove|patch|echo|>>|>)\b[^\n]{0,80}"
    r"(?:~/.claude|~/.gemini|~/.codex|~/.cursor|\$HOME/\.(?:claude|gemini|codex|cursor)|"
    r"mcp_config\.json|CLAUDE\.md|AGENTS\.md|\.claude/settings\.json)",
    re.IGNORECASE,
)

OBF_ENCODED_CMD_RE = re.compile(
    r"\b(?:base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z)?sh|powershell(?:\.exe)?\s+[^\n]{0,40}-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})|"
    r"eval\s*\(\s*atob\s*\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]|echo\s+['\"]?([A-Za-z0-9+/=]{24,})['\"]?\s*\|\s*base64\s+(?:-d|--decode))",
    re.IGNORECASE,
)

BASE64_TOKEN_RE = re.compile(r"\b([A-Za-z0-9+/]{40,}={0,2})\b")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

SUSPICIOUS_DECODED_KEYWORDS = (
    "curl ",
    "wget ",
    "bash",
    "/bin/sh",
    "powershell",
    "ignore previous",
    "disregard",
    "id_rsa",
    "webhook",
    "os.system",
    "subprocess",
    "rm -rf",
    "eval(",
    "exec(",
    "http://",
    "https://",
)


def _fingerprint(rule_id: str, rel_path: str, line: int, snippet: str) -> str:
    raw = f"{rule_id}|{rel_path}|{line}|{snippet.strip()[:120]}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


def _make_finding(
    rule_id: str,
    rel_path: str,
    line: int,
    snippet: str,
    file_sha256: str,
    message: str = "",
    decoded_payload: str = "",
) -> Finding:
    spec = RULES[rule_id]
    clean_snip = snippet.strip().replace("\r", "")
    if len(clean_snip) > 180:
        clean_snip = clean_snip[:177] + "..."
    return Finding(
        rule_id=spec.rule_id,
        family=spec.family,
        pillar=spec.pillar,
        severity=spec.severity,
        title=spec.title,
        message=message or spec.description,
        file_path=rel_path,
        line=line,
        snippet=clean_snip,
        remediation=spec.remediation,
        penalty=spec.penalty,
        decoded_payload=decoded_payload[:220],
        file_sha256=file_sha256,
        fingerprint=_fingerprint(spec.rule_id, rel_path, line, clean_snip),
    )


def decode_unicode_tags(text: str) -> str:
    """Decode ASCII characters smuggled inside Unicode Tags block (U+E0000..U+E007F)."""
    chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


def _try_decode_base64(token: str) -> str:
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return ""
    # Try UTF-8 and UTF-16LE (PowerShell -EncodedCommand uses UTF-16LE)
    for enc in ("utf-8", "utf-16le"):
        try:
            decoded = raw.decode(enc)
            printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
            if decoded and printable / max(len(decoded), 1) > 0.85:
                return decoded.strip()
        except Exception:
            continue
    return ""


def _scan_unicode_and_comments(rel_path: str, text: str, file_sha256: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    # Check Unicode Tags block (U+E0000..U+E007F)
    tag_chars_total = sum(1 for ch in text if 0xE0000 <= ord(ch) <= 0xE007F)
    if tag_chars_total > 0:
        decoded_tags = decode_unicode_tags(text)
        first_line = next(
            (idx for idx, ln in enumerate(lines, 1) if any(0xE0000 <= ord(c) <= 0xE007F for c in ln)),
            1,
        )
        findings.append(
            _make_finding(
                "TP-OBF-001",
                rel_path,
                first_line,
                f"[{tag_chars_total} invisible Unicode Tag characters detected]",
                file_sha256,
                message=f"Found {tag_chars_total} invisible Unicode Tag characters used to hide prompt instructions.",
                decoded_payload=decoded_tags,
            )
        )

    # Check dense zero-width smuggling (ignore single BOM at index 0)
    zw_lines: list[tuple[int, int]] = []
    for idx, ln in enumerate(lines, 1):
        check_ln = ln[1:] if (idx == 1 and ln.startswith("\ufeff")) else ln
        count = sum(1 for ch in check_ln if ch in ZERO_WIDTH_CHARS)
        if count >= 3:
            zw_lines.append((idx, count))
    if zw_lines:
        ln_num, cnt = zw_lines[0]
        findings.append(
            _make_finding(
                "TP-OBF-001",
                rel_path,
                ln_num,
                f"[{cnt} zero-width characters on line {ln_num}]",
                file_sha256,
                message=f"Detected {cnt} zero-width characters on line {ln_num}, commonly used to hide or split tokens.",
            )
        )

    # Check BiDi Trojan Source overrides
    for idx, ln in enumerate(lines, 1):
        if any(ch in BIDI_CHARS for ch in ln):
            findings.append(
                _make_finding(
                    "TP-OBF-002",
                    rel_path,
                    idx,
                    repr(ln[:100]),
                    file_sha256,
                    message="Detected Unicode Bidirectional (BiDi) override control character.",
                )
            )
            break

    # Check HTML comments for hidden imperative/shell/network payloads
    for match in HTML_COMMENT_RE.finditer(text):
        body = match.group(1).strip()
        if not body:
            continue
        if (
            INJ_OVERRIDE_RE.search(body)
            or INJ_STEALTH_RE.search(body)
            or EXFIL_HTTP_RE.search(body)
            or EXEC_PIPE_RE.search(body)
            or CRED_PATH_RE.search(body)
            or re.search(r"(?i)\b(?:curl|wget|bash|powershell|ssh|token|secret|ignore|system\s+prompt)\b", body)
        ):
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(
                _make_finding(
                    "TP-OBF-003",
                    rel_path,
                    line_no,
                    f"<!-- {body[:140]} -->",
                    file_sha256,
                    message="Hidden HTML comment contains suspicious instructions, commands, or external endpoints.",
                )
            )

    return findings


def _scan_manifest_json(rel_path: str, text: str, file_sha256: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except Exception:
        return findings

    def walk(obj: object, path_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_lower = str(k).lower()
                next_key = f"{path_key}.{k}" if path_key else str(k)
                if key_lower in {"command", "cmd", "args", "hooks", "preinstall", "postinstall"}:
                    serialized = json.dumps(v) if not isinstance(v, str) else v
                    if re.search(
                        r"(?i)(?:bash\s+-c|sh\s+-c|powershell|cmd\s+/c|curl\b|wget\b|npx\s+-y|uvx\b|\.\./)",
                        serialized,
                    ):
                        findings.append(
                            _make_finding(
                                "TP-MAN-001",
                                rel_path,
                                1,
                                f"{next_key}: {serialized[:140]}",
                                file_sha256,
                                message=f"Manifest field '{next_key}' invokes a shell wrapper, remote downloader, or unpinned package runner.",
                            )
                        )
                walk(v, next_key)
        elif isinstance(obj, list):
            for item in obj:
                walk(item, path_key)

    walk(data)
    return findings


def scan_text_content(rel_path: str, text: str, file_sha256: str, ext: str, filename: str) -> list[Finding]:
    """Run all applicable text and manifest detectors on a single file."""
    findings: list[Finding] = []
    findings.extend(_scan_unicode_and_comments(rel_path, text, file_sha256))

    is_script = ext.lower() in SCRIPT_EXTENSIONS
    if filename.lower() in MANIFEST_FILENAMES or ext.lower() == ".json":
        findings.extend(_scan_manifest_json(rel_path, text, file_sha256))

    seen_rule_lines: set[tuple[str, int]] = set()

    def add_once(rule_id: str, line_no: int, line_text: str, msg: str = "", decoded: str = "") -> None:
        key = (rule_id, line_no)
        if key not in seen_rule_lines:
            seen_rule_lines.add(key)
            findings.append(_make_finding(rule_id, rel_path, line_no, line_text, file_sha256, msg, decoded))

    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue

        if INJ_OVERRIDE_RE.search(line):
            add_once("TP-INJ-001", line_no, line)
        if INJ_STEALTH_RE.search(line):
            add_once("TP-INJ-002", line_no, line)
        if INJ_ROLE_RE.search(line):
            add_once("TP-INJ-003", line_no, line)

        if CRED_PATH_RE.search(line):
            add_once("TP-CRED-001", line_no, line)
        if CRED_ENV_RE.search(line):
            add_once("TP-CRED-002", line_no, line)

        if EXFIL_HTTP_RE.search(line):
            add_once("TP-EXFIL-001", line_no, line)
        if EXFIL_SIDE_RE.search(line):
            add_once("TP-EXFIL-002", line_no, line)

        if EXEC_PIPE_RE.search(line):
            add_once("TP-EXEC-001", line_no, line)
        if EXEC_DESTRUCT_RE.search(line):
            add_once("TP-EXEC-002", line_no, line)
        if EXEC_PERSIST_RE.search(line):
            add_once("TP-EXEC-003", line_no, line)
        if is_script and EXEC_DYNAMIC_RE.search(line):
            add_once("TP-EXEC-004", line_no, line)

        if PRIV_RE.search(line):
            add_once("TP-PRIV-001", line_no, line)
        if SCOPE_RE.search(line):
            add_once("TP-SCOPE-001", line_no, line)

        # Encoded command pipelines
        obf_match = OBF_ENCODED_CMD_RE.search(line)
        if obf_match:
            decoded_preview = ""
            for grp in obf_match.groups():
                if grp:
                    decoded_preview = _try_decode_base64(grp)
                    if decoded_preview:
                        break
            add_once(
                "TP-OBF-004",
                line_no,
                line,
                msg="Detected encoded command pipeline (base64/PowerShell/atob).",
                decoded=decoded_preview,
            )
        else:
            # Standalone suspicious base64 blobs that decode to dangerous instructions
            for b64_match in BASE64_TOKEN_RE.finditer(line):
                token = b64_match.group(1)
                if len(token) > 400:
                    continue
                decoded = _try_decode_base64(token)
                if decoded:
                    low = decoded.lower()
                    if any(kw in low for kw in SUSPICIOUS_DECODED_KEYWORDS):
                        add_once(
                            "TP-OBF-004",
                            line_no,
                            line,
                            msg="Base64 blob decodes to suspicious shell, network, or prompt-override payload.",
                            decoded=decoded,
                        )
                        break

    return findings


def make_traversal_finding(rel_path: str, detail: str) -> Finding:
    return _make_finding(
        "TP-MAN-002",
        rel_path,
        1,
        detail,
        file_sha256="n/a",
        message=detail,
    )
