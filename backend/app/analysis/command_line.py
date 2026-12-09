"""Attacker tradecraft in a command line, on any platform.

One classifier for every command a normalizer puts in ``process.command_line``: a shell history
line (bash, zsh, sh, macOS or Linux), an auditd execve, a process listed by UAC's live response, a
launchd job, a Windows process creation, a RunMRU entry typed in Win+R. Each match names what was
seen, in words an analyst can act on, and how serious it is:

* **high**: the shape of an intrusion, rare in legitimate use. Download-and-execute (``curl ... |
  sh``, ``bash -c "$(curl ...)"``, ``iwr ... | iex``, ``mshta http...``), an encoded payload piped
  into an interpreter (the "ClickFix" lure: ``echo <base64> | base64 -d | zsh``), a reverse shell,
  a fake password prompt (``osascript ... display dialog ... hidden answer``), a password checked
  with ``dscl -authonly``, Gatekeeper or Defender switched off.
* **medium**: tradecraft that also has honest uses. Keychain secrets read on the command line, the
  quarantine attribute stripped, shell history wiped, a hidden program run from a temporary
  directory, a tunnel opened, a user created.

Inline base64 is decoded (UTF-8, and UTF-16LE for PowerShell's ``-EncodedCommand``) and the decoded
text is classified as well: a lure hides its real command that way, and the decoded command is
what the analyst needs to see. A match is a lead to review, as everywhere in Kairon; the caller
turns it into tags, reasons and a severity floor.

Download-and-execute from a few well-known official installers (Homebrew, rustup, nvm...) is kept
but downgraded to low: the technique is the same, the source is what everyone runs.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

_MAX_COMMAND = 20_000
_MAX_DECODE_DEPTH = 2
_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:/usr/bin/env\s+)?(?:/(?:usr/)?(?:local/)?bin/)?(?:ba|z|da|k|fi|c|tc)?sh\b"
_INTERPRETER = rf"(?:{_SHELL}|(?:sudo\s+)?(?:/usr/bin/)?(?:python[0-9.]*|perl|ruby|node|osascript|php)\b)"
_FETCH = r"\b(?:curl|wget|fetch|ftp)\b"


@dataclass(frozen=True)
class _Rule:
    key: str
    severity: str
    tags: tuple[str, ...]
    reason: str
    pattern: re.Pattern[str]


def _rule(key: str, severity: str, tags: tuple[str, ...], reason: str, pattern: str) -> _Rule:
    return _Rule(key, severity, tags, reason, re.compile(pattern, re.IGNORECASE | re.DOTALL))


_RULES: tuple[_Rule, ...] = (
    # Download and execute.
    _rule("download_piped_to_interpreter", "high", ("download_cradle",),
          "Downloaded content piped straight into an interpreter (download-and-execute)",
          rf"{_FETCH}[^|;&\n]*\|\s*{_INTERPRETER}"),
    _rule("interpreter_runs_download", "high", ("download_cradle",),
          "An interpreter runs the output of a download (download-and-execute)",
          rf"{_INTERPRETER}\s+(?:-\S+\s+)*(?:-c\s+)?[\"']?(?:\$\(|`|<\(\s*){_FETCH}"),
    _rule("source_of_download", "high", ("download_cradle",),
          "A download is sourced into the running shell",
          rf"(?:^|[;&|]\s*|\s)(?:source|\.)\s+<\(\s*{_FETCH}"),
    _rule("encoded_payload_to_interpreter", "high", ("encoded_command", "obfuscation"),
          "An encoded payload is decoded and piped into an interpreter (ClickFix-style lure)",
          rf"(?:base64\s+(?:-[a-z]*[dD]\b|--decode)|openssl\s+(?:enc\s+)?(?:-a\s+)?-?base64\s+-d|xxd\s+-r(?:\s+-p)?|b64decode)[^|;&\n]*\|\s*{_INTERPRETER}"),
    _rule("eval_of_decoded", "high", ("encoded_command", "obfuscation"),
          "Decoded or downloaded content is passed to eval",
          rf"\beval\s+[\"']?\$\((?:[^)]*base64\s+(?:-[a-z]*[dD]\b|--decode)|\s*{_FETCH})"),
    _rule("python_download_exec", "high", ("download_cradle",),
          "Python fetches code from the network and executes it",
          r"python[0-9.]*\s+-c\s+.*(?:urllib|requests|http\.client).*(?:exec|eval)\s*\("),
    _rule("powershell_download_exec", "high", ("download_cradle", "powershell"),
          "PowerShell downloads and executes code (iwr/irm/DownloadString into iex)",
          r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloaddata|net\.webclient|start-bitstransfer)[^\n]*\|\s*(?:iex|invoke-expression)\b"
          r"|\b(?:iex|invoke-expression)\s*[(\s]\s*[^\n]*(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)"),
    _rule("mshta_remote", "high", ("lolbin", "download_cradle"),
          "mshta runs a remote or inline script",
          r"\bmshta(?:\.exe)?\s+[\"']?(?:https?:|vbscript:|javascript:|\\\\)"),
    _rule("regsvr32_remote", "high", ("lolbin", "download_cradle"),
          "regsvr32 loads a remote scriptlet (Squiblydoo)",
          r"\bregsvr32(?:\.exe)?\b[^\n]*/i:\s*[\"']?(?:https?:|\\\\)"),
    _rule("certutil_download", "high", ("lolbin", "download_cradle"),
          "certutil used to download or decode a file",
          r"\bcertutil(?:\.exe)?\b[^\n]*(?:-urlcache[^\n]*https?:|-decode\b|-decodehex\b)"),
    _rule("bitsadmin_download", "medium", ("lolbin", "download_cradle"),
          "bitsadmin transfers a file from the network",
          r"\bbitsadmin(?:\.exe)?\b[^\n]*/(?:transfer|addfile)\b[^\n]*https?:"),
    _rule("rundll32_script", "high", ("lolbin",),
          "rundll32 runs inline script",
          r"\brundll32(?:\.exe)?\b[^\n]*(?:javascript:|vbscript:|mshtml,RunHTMLApplication)"),
    _rule("powershell_hidden_web", "high", ("powershell", "download_cradle"),
          "Hidden PowerShell window reaching the network (typical of a pasted lure)",
          r"\bpowershell(?:\.exe)?\b[^\n]*-w(?:indowstyle)?\s+h(?:idden)?\b[^\n]*(?:https?:|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)"),
    _rule("clickfix_lure_comment", "high", ("social_engineering",),
          "Command carries a fake verification comment (ClickFix / fake CAPTCHA lure)",
          r"(?:#|rem\s|::)[^\n]*(?:i\s*a?m\s+not\s+a\s+robot|captcha|verification\s+(?:id|code)|cloudflare\s+verif|human\s+verif)"),
    # Remote control.
    _rule("reverse_shell", "high", ("reverse_shell",),
          "Reverse shell (shell bound to a network socket)",
          r"/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^|;&\n]*\s-[a-z]*[ec]\s|\bbash\s+-i\s+[>&]|\bsocat\b[^|;&\n]*exec:|\bmkfifo\b[^\n]*\bnc\b|python[0-9.]*\s+-c\s+[^\n]*socket[^\n]*(?:subprocess|pty|dup2)"),
    _rule("tunnel_tool", "medium", ("remote_access_tool",),
          "A tunnelling tool exposes the host to the internet",
          r"\b(?:ngrok\s+(?:tcp|http|start)|cloudflared\s+(?:tunnel|access)|chisel\s+(?:client|server)|frpc\b|ssh\s+[^\n]*-[a-z]*R\s*\d)"),
    # Credentials.
    _rule("fake_password_prompt", "high", ("credential_access", "social_engineering"),
          "AppleScript dialog asking for a hidden answer (fake password prompt, typical of macOS stealers)",
          r"\bdisplay\s+dialog\b[^\n]*\bhidden\s+answer\b|\bhidden\s+answer\b[^\n]*\bdisplay\s+dialog\b"),
    _rule("password_validation_dscl", "high", ("credential_access",),
          "A password is checked with dscl -authonly (stealers validate the phished password this way)",
          r"\bdscl\s+(?:\.|/Local/Default|localhost)\s+-?authonly\b"),
    _rule("keychain_secret_read", "medium", ("credential_access",),
          "Keychain secrets read or exported from the command line",
          r"\bsecurity\s+(?:dump-keychain\b[^\n]*-d|find-(?:generic|internet)-password\b[^\n]*\s-[a-z]*w|export\b[^\n]*-k|unlock-keychain\b[^\n]*-p\s)"),
    _rule("browser_safe_storage", "high", ("credential_access",),
          "Browser cookie/password encryption key requested from the Keychain",
          r"\bsecurity\s+find-generic-password\b[^\n]*(?:Chrome|Chromium|Brave|Edge|Opera|Vivaldi|Arc|Yandex)\s+Safe\s+Storage"),
    _rule("credential_dumping_windows", "high", ("credential_access",),
          "Credential dumping (LSASS, SAM or NTDS copied or dumped)",
          r"comsvcs(?:\.dll)?[^\n]*minidump|procdump[^\n]*lsass|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b|ntdsutil[^\n]*ifm|vssadmin[^\n]*create\s+shadow[^\n]*|sekurlsa::|lsadump::"),
    _rule("shadow_file_access", "medium", ("credential_access",),
          "Password hashes read or copied (/etc/shadow)",
          r"\b(?:cat|cp|less|more|head|tail|tar|scp|base64|xxd)\b[^\n|;&]*\s/etc/(?:g?shadow|master\.passwd)\b|\bunshadow\b"),
    # Defence evasion.
    _rule("gatekeeper_disabled", "high", ("defense_evasion",),
          "Gatekeeper or System Integrity Protection switched off",
          r"\bspctl\s+--(?:master|global)-disable\b|\bcsrutil\s+disable\b"),
    _rule("quarantine_removed", "medium", ("defense_evasion",),
          "macOS quarantine attribute removed (skips Gatekeeper's check of a download)",
          r"\bxattr\s+(?:-[a-z]*[dc][a-z]*\s+)+(?:com\.apple\.quarantine\b|[\"']?/)|\bxattr\s+-[a-z]*c[a-z]*\s"),
    _rule("defender_disabled", "high", ("defense_evasion", "defender_tampering"),
          "Microsoft Defender protection disabled or excluded",
          r"set-mppreference[^\n]*-disable\w*\s+(?:\$true|1)|add-mppreference[^\n]*-exclusion|\bsc(?:\.exe)?\s+(?:stop|config)\s+windefend\b"),
    _rule("security_service_stopped", "medium", ("defense_evasion",),
          "Security tooling or firewall stopped or disabled",
          r"\bsetenforce\s+0\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:auditd|apparmor|firewalld|ufw|falcon-sensor|wazuh-agent|osqueryd|sysmon)\b|\bufw\s+disable\b|\biptables\s+-F\b|\blaunchctl\s+(?:unload|bootout)\b[^\n]*(?:com\.apple\.alf|xprotect|mrt)"),
    _rule("history_tampering", "medium", ("anti_forensics",),
          "Shell history disabled or erased",
          r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bexport\s+HISTSIZE=0\b|\bset\s+\+o\s+history\b|\brm\s+(?:-\S+\s+)*[^\n;|&]*\.(?:bash|zsh|sh)_history\b|>\s*~?/?[^\s]*\.(?:bash|zsh)_history\b"),
    _rule("log_clearing", "high", ("anti_forensics",),
          "Event or system logs cleared",
          r"\bwevtutil(?:\.exe)?\s+cl\b|clear-eventlog\b|\bjournalctl\s+--vacuum|\brm\s+(?:-\S+\s+)*/var/log/|\blog\s+erase\b|>\s*/var/log/(?:auth|secure|syslog|messages|wtmp|btmp|lastlog)\b"),
    # Impact: recovery removed before encryption (ATT&CK T1490). Every ransomware family does this.
    _rule("system_recovery_deleted", "high", ("impact", "inhibit_system_recovery"),
          "Shadow copies, backups or Windows recovery deleted or disabled (ransomware preparation)",
          r"\bvssadmin(?:\.exe)?[\"']?\s+delete\s+shadows\b"
          r"|\bwmic(?:\.exe)?[\"']?\s+(?:/\S+\s+)*shadowcopy\s+(?:\S+\s+)*delete\b"
          r"|win32_shadowcopy\b[^\n]*(?:\.delete\(\)|remove-(?:cim|wmi)(?:instance|object)|\bdelete\b)"
          r"|(?:remove-(?:cim|wmi)(?:instance|object)|\.delete\(\))[^\n]*win32_shadowcopy\b"
          r"|\bdiskshadow(?:\.exe)?\b[^\n]*delete\s+shadows\b"
          r"|\bwbadmin(?:\.exe)?[\"']?\s+delete\s+(?:catalog|systemstatebackup|backup)\b"
          r"|\bbcdedit(?:\.exe)?\b[^\n]*(?:recoveryenabled\s+(?:no|off|false|0)\b|bootstatuspolicy\s+ignoreallfailures\b)"
          r"|\breagentc(?:\.exe)?\s+/disable\b"),
    _rule("shadow_storage_shrunk", "medium", ("impact", "inhibit_system_recovery"),
          "Shadow copy storage resized (shrinking it deletes the existing shadow copies)",
          r"\bvssadmin(?:\.exe)?[\"']?\s+resize\s+shadowstorage\b"),
    # Staging and execution.
    _rule("hidden_program_in_temp", "medium", ("suspicious_path",),
          "A hidden program is run from a temporary directory",
          r"(?m)(?:^\s*|[;&|(]\s*|\b(?:sudo|nohup|exec|env|bash|sh|zsh|open|setsid)\s+(?:-\S+\s+)*)[\"']?(?:/private)?/(?:tmp|var/tmp|dev/shm)/\.[^\s/\"']+[\"']?(?:\s|$|[;&|)])"),
    _rule("chmod_exec_in_temp", "medium", ("suspicious_path",),
          "A file in a temporary directory is made executable",
          r"\bchmod\s+(?:-\S+\s+)*(?:\+x|[0-7]*[1357][0-7]{0,2}|u\+x|a\+x)\s+[^\n;|&]*(?:/private)?/(?:tmp|var/tmp|dev/shm)/"),
    _rule("download_to_temp", "medium", ("download",),
          "A file is downloaded into a temporary directory",
          rf"{_FETCH}[^|;&\n]*(?:-o\s*|-O\s*|--output[= ]\s*|-P\s*)[\"']?(?:/private)?/(?:tmp|var/tmp|dev/shm)/"),
    _rule("headless_conhost", "medium", ("defense_evasion",),
          "conhost --headless hides the command's window",
          r"\bconhost(?:\.exe)?\s+--headless\b"),
    # Persistence and accounts.
    _rule("cron_download", "high", ("persistence", "download_cradle"),
          "A scheduled job downloads code",
          rf"\bcrontab\b[^\n]*{_FETCH}|{_FETCH}[^\n]*\|\s*crontab\b|\(crontab\s+-l[^\n]*{_FETCH}"),
    _rule("account_created", "medium", ("persistence",),
          "A local account is created or given administrator rights",
          r"\buseradd\b|\badduser\b|\bdscl\s+\.\s+-create\s+/Users/|\bdseditgroup\b[^\n]*-a\b[^\n]*admin|\bsysadminctl\s+-addUser\b|\bnet(?:1)?(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b|\bnet(?:1)?(?:\.exe)?\s+localgroup\s+administrators\b[^\n]*/add\b"),
    _rule("ld_preload_write", "high", ("persistence",),
          "The dynamic loader is told to preload a library for every process",
          r"/etc/ld\.so\.preload\b[^\n]*(?:>|tee)|(?:>|tee\s+(?:-a\s+)?)\s*/etc/ld\.so\.preload\b"),
    _rule("ssh_key_planted", "medium", ("persistence",),
          "A key is appended to authorized_keys",
          r"(?:>>|tee\s+-a)\s*[^\n;|&]*authorized_keys\b"),
)

# Official installers that ship as "curl ... | sh": still download-and-execute, but what everyone
# runs. Matched against the URL host (and path where the host is shared).
_KNOWN_INSTALLERS = (
    "raw.githubusercontent.com/homebrew/install/",
    "sh.rustup.rs", "get.docker.com", "raw.githubusercontent.com/nvm-sh/nvm/",
    "raw.githubusercontent.com/ohmyzsh/ohmyzsh/", "install.python-poetry.org", "get.sdkman.io",
    "deb.nodesource.com", "rpm.nodesource.com", "astral.sh/uv/install.sh", "bun.sh/install",
    "deno.land/install.sh", "pyenv.run", "get.pnpm.io", "tailscale.com/install.sh",
    "claude.ai/install.sh", "ollama.com/install.sh", "fnm.vercel.app/install",
    "iterm2.com/shell_integration/",
)
_DOWNLOAD_EXEC_KEYS = frozenset({"download_piped_to_interpreter", "interpreter_runs_download", "source_of_download"})
_URL_RE = re.compile(r"https?://[^\s\"'|;&)]+", re.IGNORECASE)
# Long base64 runs: a quoted or bare token of at least 24 characters.
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_DECODE_HINT_RE = re.compile(r"base64|b64decode|frombase64string|-e(?:nc(?:odedcommand)?|c)?\s+[A-Za-z0-9+/]{20}|atob\(", re.IGNORECASE)
_PS_ENCODED_RE = re.compile(r"\s-e(?:nc(?:odedcommand)?|c)?\s+([A-Za-z0-9+/]{16,}={0,2})", re.IGNORECASE)


@dataclass
class CommandMatch:
    key: str
    severity: str
    reason: str
    decoded: bool = False


@dataclass
class CommandAssessment:
    matches: list[CommandMatch] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    decoded_commands: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    @property
    def severity(self) -> str | None:
        if not self.matches:
            return None
        return max((match.severity for match in self.matches), key=lambda value: _SEVERITY_ORDER[value])

    @property
    def reasons(self) -> list[str]:
        out: list[str] = []
        for match in self.matches:
            text = match.reason + (" (in decoded payload)" if match.decoded else "")
            if text not in out:
                out.append(text)
        for decoded in self.decoded_commands:
            out.append(f"Decoded payload: {decoded[:500]}")
        return out

    def __bool__(self) -> bool:
        return bool(self.matches)


def _printable(text: str) -> bool:
    if not text:
        return False
    good = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    return good / len(text) >= 0.95


def _decode_token(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    for encoding in ("utf-8", "utf-16-le"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        text = text.strip("\x00").strip()
        if len(text) >= 8 and _printable(text):
            return text
    return None


def decode_inline_payloads(command: str) -> list[str]:
    """The base64 payloads a command carries, decoded, when the command decodes them itself."""
    if not _DECODE_HINT_RE.search(command):
        return []
    tokens = [match.group(1) for match in _PS_ENCODED_RE.finditer(command)]
    tokens += [match.group(1) for match in _BASE64_TOKEN_RE.finditer(command)]
    decoded: list[str] = []
    for token in dict.fromkeys(tokens):
        text = _decode_token(token)
        if text and text not in decoded:
            decoded.append(text)
    return decoded


def _is_known_installer(command: str) -> bool:
    urls = [url.lower() for url in _URL_RE.findall(command)]
    return bool(urls) and all(any(known in url for known in _KNOWN_INSTALLERS) for url in urls)


# The quoted pattern a search or text tool is given is data, never run: "grep -E 'curl|sh'" or the
# analyst's own "log show --predicate 'process == \"curl\"'" must not read as a pipe into a shell.
_SEARCH_PATTERN_RE = re.compile(
    r"""\b(?P<tool>e?grep|fgrep|rg|ag|ack|sed|awk|gawk|log\s+show|jq|select-string|findstr)\b(?P<opts>(?:\s+-{1,2}[\w-]+(?:[= ]\S+)?)*)\s+(?P<q>['"])(?P<body>.*?)(?P=q)""",
    re.IGNORECASE | re.DOTALL,
)


def _mask_search_patterns(command: str) -> str:
    return _SEARCH_PATTERN_RE.sub(lambda match: f"{match.group('tool')}{match.group('opts')} {match.group('q')}{'_' * len(match.group('body'))}{match.group('q')}", command)


def _scan(command: str, assessment: CommandAssessment, *, decoded: bool, depth: int) -> None:
    known_installer = _is_known_installer(command)
    scanned = _mask_search_patterns(command)
    for rule in _RULES:
        if not rule.pattern.search(scanned):
            continue
        severity = rule.severity
        reason = rule.reason
        if known_installer and rule.key in _DOWNLOAD_EXEC_KEYS:
            severity = "low"
            reason = f"{reason}; the source is a well-known official installer"
        if not any(match.key == rule.key and match.decoded == decoded for match in assessment.matches):
            assessment.matches.append(CommandMatch(rule.key, severity, reason, decoded))
        for tag in rule.tags:
            if tag not in assessment.tags:
                assessment.tags.append(tag)
    for url in _URL_RE.findall(command):
        if url not in assessment.urls:
            assessment.urls.append(url)
    if depth >= _MAX_DECODE_DEPTH:
        return
    for text in decode_inline_payloads(command):
        if text in assessment.decoded_commands:
            continue
        assessment.decoded_commands.append(text)
        _scan(text, assessment, decoded=True, depth=depth + 1)


def assess_command(command: str | None) -> CommandAssessment:
    """What a command line shows of attacker tradecraft (empty when nothing matched)."""
    assessment = CommandAssessment()
    text = str(command or "").strip()
    if not text:
        return assessment
    _scan(text[:_MAX_COMMAND], assessment, decoded=False, depth=0)
    if assessment.decoded_commands and "encoded_command" not in assessment.tags and assessment.matches:
        assessment.tags.append("encoded_command")
    return assessment


# The lowest risk score an event keeps once its command matched, by the match's severity.
SEVERITY_SCORE_FLOOR = {"low": 20, "medium": 50, "high": 80}


def apply_command_assessment(document: dict, tags: set[str]) -> int:
    """Classify the event's process.command_line, add the tags and reasons, return the score floor.

    Shared by every normalizer that sets a command line (the generic one and EvtxECmd's), so a
    4688 or Sysmon 1 record from a raw EVTX is judged like the same command from any other source.
    ``tags`` is updated in place; the reasons are appended to ``document["suspicious_reasons"]``.
    """
    command_line = (document.get("process", {}) or {}).get("command_line") or ""
    assessment = assess_command(command_line)
    if not assessment:
        return 0
    if assessment.severity != "low":
        # Low is a well-known official installer: the reason is kept, nothing is raised.
        tags.update({"suspicious_command", "command_tradecraft"})
        tags.update(assessment.tags)
    reasons = list(document.get("suspicious_reasons") or [])
    for reason in assessment.reasons:
        if reason not in reasons:
            reasons.append(reason)
    document["suspicious_reasons"] = reasons
    return SEVERITY_SCORE_FLOOR.get(assessment.severity or "", 0)
