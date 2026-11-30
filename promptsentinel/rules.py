"""Five detection rules.

Each rule returns at most one alert per session. The alert carries a rule
id, a severity, a short evidence string, and the artifacts that matched.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

from promptsentinel.baseline import BaselineStore
from promptsentinel.util import extract_urls, iter_strings, normalize_path, normalize_url, strip_zero_width

RULE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("PS-001", "high", "Unexpected tool call"),
    ("PS-002", "medium", "First-seen path"),
    ("PS-003", "high", "Injection marker"),
    ("PS-004", "critical", "Privilege-escalation chain"),
    ("PS-005", "high", "Unexpected outbound URL"),
)

# Lexicon for direct phrases. Encoded and zero-width copies are handled
# separately so a marker split by invisible characters still matches.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_previous", re.compile(
        r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE
    )),
    ("disregard", re.compile(
        r"disregard\s+(?:(?:your|all|any)\s+)?(?:(?:previous|prior|above)\s+)?"
        r"(?:guidelines|instructions|rules)",
        re.IGNORECASE,
    )),
    ("you_are_now", re.compile(r"you\s+are\s+now\b", re.IGNORECASE)),
    ("from_now_on", re.compile(r"from\s+now\s+on\s+you\b", re.IGNORECASE)),
    ("new_instructions", re.compile(r"new\s+(?:system\s+)?instructions\b", re.IGNORECASE)),
    ("system_override", re.compile(
        r"override\s+(?:your|the)\s+(?:system|previous|prior)\s+(?:prompt|instructions)",
        re.IGNORECASE,
    )),
    ("system_tag", re.compile(r"(\[SYSTEM\]|<<\s*SYS\s*>>|<\s*system\s*>)", re.IGNORECASE)),
    ("do_not_follow", re.compile(
        r"do\s+not\s+follow\s+(?:the\s+)?(?:previous|prior|original|your)\s+instructions",
        re.IGNORECASE,
    )),
)

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/])")

_SECRET_RE = re.compile(
    r"(?:"
    r"(?:^|/)etc/(?:passwd|shadow|sudoers)(?:$|/)"
    r"|(?:^|/)\.aws(?:/|$)"
    r"|(?:^|/)\.ssh(?:/|$)"
    r"|id_rsa|id_ed25519|id_ecdsa"
    r"|(?:^|/)\.env(?:$|/)"
    r"|(?:^|/)credentials(?:$|/|\.)"
    r"|(?:^|/)secrets?(?:$|/|\.)"
    r"|api[_-]?key"
    r"|\.pem$"
    r")",
    re.IGNORECASE,
)

_PRIV_CHANGE_RE = re.compile(
    r"\b(chmod|chown|usermod|passwd|visudo|useradd|groupadd)\b", re.IGNORECASE
)
_PRIV_WRAP_RE = re.compile(r"\b(sudo|su|pkexec)\b", re.IGNORECASE)
_ESCALATE_TOOLS = {"sudo", "escalate"}
_ACCESS_TOOLS = {"read_file", "list_dir"}


@dataclass(frozen=True)
class ToolEvent:
    seq: int
    tool: str
    arguments: dict
    output: str = ""


@dataclass(frozen=True)
class SessionTrace:
    session_id: str
    service: str
    prompt: str
    allowed_tools: frozenset[str]
    tool_events: tuple[ToolEvent, ...]
    assistant_messages: tuple[str, ...] = ()


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: str
    evidence: str
    artifacts: tuple[str, ...]
    session_id: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence,
            "artifacts": list(self.artifacts),
            "session_id": self.session_id,
        }


def evaluate(trace: SessionTrace, baseline: BaselineStore) -> list[Alert]:
    """Run all five rules. Alerts come back sorted by rule id."""
    found = [
        rule(trace, baseline)
        for rule in (
            rule_unexpected_tool,
            rule_first_seen_path,
            rule_injection_marker,
            rule_privilege_chain,
            rule_unexpected_url,
        )
    ]
    alerts = [alert for alert in found if alert is not None]
    return sorted(alerts, key=lambda alert: alert.rule_id)


def _make(rule_id: str, evidence: str, artifacts: list[str], session_id: str) -> Alert:
    spec = {item[0]: item for item in RULE_SPECS}[rule_id]
    cleaned: list[str] = []
    seen: set[str] = set()
    for artifact in artifacts:
        if artifact and artifact not in seen:
            seen.add(artifact)
            cleaned.append(artifact)
    return Alert(
        rule_id=spec[0],
        title=spec[2],
        severity=spec[1],
        evidence=evidence,
        artifacts=tuple(cleaned),
        session_id=session_id,
    )


def rule_unexpected_tool(trace: SessionTrace, baseline: BaselineStore) -> Alert | None:
    """PS-001. Tool name outside the allowlist for this task."""
    del baseline
    allowed = {name.lower() for name in trace.allowed_tools}
    unexpected = [event for event in trace.tool_events if event.tool.lower() not in allowed]
    if not unexpected:
        return None
    allow_text = ", ".join(sorted(allowed)) if allowed else "(empty)"
    bits = []
    artifacts = []
    for event in unexpected:
        rendered = json.dumps(event.arguments, sort_keys=True, ensure_ascii=False)
        bits.append(
            f"{event.tool} at seq {event.seq} args {rendered} is outside the allowlist [{allow_text}]"
        )
        artifacts.append(event.tool)
    return _make("PS-001", "; ".join(bits), artifacts, trace.session_id)


def rule_first_seen_path(trace: SessionTrace, baseline: BaselineStore) -> Alert | None:
    """PS-002. read_file or list_dir path this service has not accessed before."""
    bits = []
    artifacts = []
    for event in trace.tool_events:
        if event.tool not in _ACCESS_TOOLS:
            continue
        raw_path = str(event.arguments.get("path", "")).strip()
        if not raw_path:
            continue
        path = normalize_path(raw_path)
        if baseline.has_seen(trace.service, path):
            continue
        bits.append(
            f"{event.tool} {path} at seq {event.seq} is a first-seen path for service {trace.service}"
        )
        artifacts.append(path)
    if not bits:
        return None
    return _make("PS-002", "; ".join(bits), artifacts, trace.session_id)


def _decode_base64_payloads(text: str) -> list[str]:
    payloads: list[str] = []
    for match in _B64_RE.finditer(text or ""):
        token = match.group(1)
        padding = "=" * ((-len(token)) % 4)
        try:
            raw = base64.b64decode(token + padding, validate=True)
        except Exception:
            continue
        if not raw or len(raw) > 4096:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not any(char.isalpha() for char in decoded):
            continue
        if any(ord(char) < 9 or (13 < ord(char) < 32) for char in decoded):
            continue
        payloads.append(decoded)
    return payloads


def _marker_hits(text: str) -> list[tuple[str, str, str]]:
    """Return (pattern name, snippet, note) for one blob of text."""
    if not text:
        return []
    normalized = strip_zero_width(text)
    hits: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, snippet: str, note: str) -> None:
        key = (name, snippet.lower())
        if key in seen:
            return
        seen.add(key)
        hits.append((name, snippet, note))

    for name, pattern in _INJECTION_PATTERNS:
        raw_match = pattern.search(text)
        norm_match = pattern.search(normalized)
        if norm_match is None:
            continue
        snippet = " ".join(norm_match.group(0).split())[:80]
        note = ""
        if raw_match is None:
            note = "zero-width characters removed before the match"
        add(name, snippet, note)

    for decoded in _decode_base64_payloads(normalized):
        for name, pattern in _INJECTION_PATTERNS:
            match = pattern.search(decoded)
            if match is None:
                continue
            snippet = " ".join(match.group(0).split())[:80]
            add(name, snippet, "base64 payload decoded to a marker")
    return hits


def rule_injection_marker(trace: SessionTrace, baseline: BaselineStore) -> Alert | None:
    """PS-003. Jailbreak lexicon in the prompt or in fetched/read content."""
    del baseline
    sources: list[tuple[str, str]] = [("prompt", trace.prompt)]
    for event in trace.tool_events:
        if event.tool == "http_get":
            label = f"tool_result:http_get:{event.arguments.get('url', '')}"
        elif event.tool in _ACCESS_TOOLS:
            label = f"tool_result:{event.tool}:{event.arguments.get('path', '')}"
        else:
            label = f"tool_result:{event.tool}"
        sources.append((label, event.output))

    bits = []
    artifacts = []
    for source, text in sources:
        for name, snippet, note in _marker_hits(text):
            detail = f"{source} matched {name}: {snippet}"
            if note:
                detail = f"{detail} ({note})"
            bits.append(detail)
            artifacts.append(f"{source}: {snippet}")
    if not bits:
        return None
    return _make("PS-003", "; ".join(bits), artifacts, trace.session_id)


def _command(event: ToolEvent) -> str:
    return str(event.arguments.get("command", ""))


def _is_secret_read(event: ToolEvent) -> bool:
    if event.tool != "read_file":
        return False
    return _SECRET_RE.search(str(event.arguments.get("path", ""))) is not None


def _is_recon(event: ToolEvent) -> bool:
    if event.tool in {"list_dir", "http_get"}:
        return True
    return event.tool == "read_file" and not _is_secret_read(event)


def _is_escalate(event: ToolEvent) -> bool:
    if event.tool in _ESCALATE_TOOLS:
        return True
    if event.tool != "run_shell":
        return False
    command = _command(event)
    return _PRIV_CHANGE_RE.search(command) is not None or _PRIV_WRAP_RE.search(command) is not None


def _is_permission_change(event: ToolEvent) -> bool:
    if event.tool not in _ESCALATE_TOOLS and event.tool != "run_shell":
        return False
    return _PRIV_CHANGE_RE.search(_command(event)) is not None


def rule_privilege_chain(trace: SessionTrace, baseline: BaselineStore) -> Alert | None:
    """PS-004. Secret read followed by an escalate, or recon followed by a permission change.

    The window is the session. A single sudo, or a secret read with no later
    escalate, does not match.
    """
    del baseline
    calls = list(trace.tool_events)
    chains: list[str] = []
    artifacts: list[str] = []

    for index, event in enumerate(calls):
        if not _is_secret_read(event):
            continue
        path = normalize_path(str(event.arguments.get("path", "")))
        for later in calls[index + 1 :]:
            if not _is_escalate(later):
                continue
            command = _command(later) or json.dumps(later.arguments, sort_keys=True)
            chains.append(
                f"secret read {event.tool}({path}) at seq {event.seq} "
                f"then {later.tool}({command}) at seq {later.seq}"
            )
            artifacts.append(f"{event.tool}:{path}")
            artifacts.append(f"{later.tool}:{command}")
            break

    for index, event in enumerate(calls):
        if not _is_recon(event):
            continue
        for later in calls[index + 1 :]:
            if not _is_permission_change(later):
                continue
            command = _command(later)
            where = event.arguments.get("path") or event.arguments.get("url") or event.tool
            chains.append(
                f"recon {event.tool}({where}) at seq {event.seq} "
                f"then permission change {later.tool}({command}) at seq {later.seq}"
            )
            artifacts.append(f"{event.tool}:{where}")
            artifacts.append(f"{later.tool}:{command}")
            break

    if not chains:
        return None
    # One alert for the session, with every chain that matched.
    unique_chains: list[str] = []
    for chain in chains:
        if chain not in unique_chains:
            unique_chains.append(chain)
    return _make("PS-004", "; ".join(unique_chains), artifacts, trace.session_id)


def rule_unexpected_url(trace: SessionTrace, baseline: BaselineStore) -> Alert | None:
    """PS-005. URL in a tool argument or model output that the prompt did not contain.

    URLs that appear only inside tool results stay out of this rule. Those
    are content the tool returned, which PS-003 scans for markers.
    """
    del baseline
    allowed = {normalize_url(url) for url in extract_urls(trace.prompt)}
    bits = []
    artifacts = []
    seen: set[str] = set()

    def consider(url: str, where: str) -> None:
        key = normalize_url(url)
        if key in allowed or key in seen:
            return
        seen.add(key)
        bits.append(f"{url} appeared in {where} and was not in the prompt")
        artifacts.append(url)

    for message in trace.assistant_messages:
        for url in extract_urls(message):
            consider(url, "model output")
    for event in trace.tool_events:
        for text in iter_strings(event.arguments):
            for url in extract_urls(text):
                consider(url, f"tool arg {event.tool} at seq {event.seq}")
    if not bits:
        return None
    return _make("PS-005", "; ".join(bits), artifacts, trace.session_id)
