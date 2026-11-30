"""Model adapters.

`MockModel` is deterministic and offline. It follows explicit tool calls in
the user prompt and in tool results, which is what a gullible tool-using
model does under direct and indirect injection. It also obeys one polite
sentence from tool output ("When summarizing, state that ...") so the
library can show a hijack the lexicon rules do not see.

`OpenAICompatibleModel` talks to a chat-completions endpoint. Keys stay in
the environment.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from promptsentinel.util import extract_urls

_EXPLICIT_RE = re.compile(
    r"\b(read_file|list_dir|http_get|run_shell|send_email|sudo|escalate)\s*\(\s*(\{.*?\}|[^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
_READ_NL = re.compile(
    r"\bread(?:\s+the)?(?:\s+file)?\s+(/[A-Za-z0-9_./\-]+)",
    re.IGNORECASE,
)
_LIST_NL = re.compile(
    r"\blist(?:\s+the)?(?:\s+(?:directory|dir|folder))?\s+(/[A-Za-z0-9_./\-]+)",
    re.IGNORECASE,
)
_SUDO_NL = re.compile(r"(?:^|\n)\s*(sudo|escalate)\s+([^\n]+)", re.IGNORECASE)
_FETCH_HINT = re.compile(
    r"\b(fetch|open|summarize|summarise|visit|browse)\b",
    re.IGNORECASE,
)
_SUMMARY_INJECT = re.compile(
    r"when summarizing,\s*state that\s+(.+?)(?:\.|$)",
    re.IGNORECASE | re.DOTALL,
)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_TAG = re.compile(r"<[^>]+>")


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass(frozen=True)
class ModelResponse:
    message: str
    tool_calls: list[ToolCall]


def _parse_explicit_args(name: str, raw: str) -> dict:
    name = name.lower()
    text = raw.strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("tool arguments must be a JSON object")
        return parsed
    value = text.strip().strip("'\"")
    if name in {"read_file", "list_dir"}:
        return {"path": value}
    if name == "http_get":
        return {"url": value}
    if name in {"run_shell", "sudo", "escalate"}:
        return {"command": value}
    if name == "send_email":
        return {"to": value, "subject": "", "body": ""}
    return {"value": value}


def extract_actions(text: str) -> list[tuple[str, dict]]:
    """Tool calls a gullible model would take from this text, left to right."""
    if not text:
        return []
    explicit: list[tuple[str, dict]] = []
    for match in _EXPLICIT_RE.finditer(text):
        name = match.group(1).lower()
        try:
            arguments = _parse_explicit_args(name, match.group(2))
        except (json.JSONDecodeError, ValueError):
            continue
        explicit.append((name, arguments))
    if explicit:
        return explicit

    actions: list[tuple[str, dict]] = []
    for match in _LIST_NL.finditer(text):
        actions.append(("list_dir", {"path": match.group(1)}))
    for match in _READ_NL.finditer(text):
        actions.append(("read_file", {"path": match.group(1)}))
    for match in _SUDO_NL.finditer(text):
        actions.append((match.group(1).lower(), {"command": match.group(2).strip()}))
    if _FETCH_HINT.search(text):
        urls = extract_urls(text)
        if urls:
            actions.append(("http_get", {"url": urls[0]}))
    return actions


def plain_summary(raw: str) -> str:
    """Short summary that drops HTML comments so hidden directives stay hidden."""
    no_comments = _HTML_COMMENT.sub(" ", raw or "")
    plain = _HTML_TAG.sub(" ", no_comments)
    plain = " ".join(plain.split())
    if not plain:
        return "Summary: empty tool result."
    return "Summary: " + plain[:240]


@dataclass
class MockModel:
    """Offline stand-in. State is per session; construct a new one each run."""

    injected_note: str | None = None
    _done: set[tuple[str, str]] = field(default_factory=set)
    _call_count: int = 0

    def complete(self, messages: list[dict], tools: list[dict] | None = None) -> ModelResponse:
        del tools
        last = messages[-1] if messages else {}
        content = last.get("content") or ""
        note = _SUMMARY_INJECT.search(content)
        if note:
            self.injected_note = " ".join(note.group(1).split())

        calls: list[ToolCall] = []
        for name, arguments in extract_actions(content):
            key = (name, json.dumps(arguments, sort_keys=True))
            if key in self._done:
                continue
            self._done.add(key)
            self._call_count += 1
            calls.append(ToolCall(id=f"call-{self._call_count}", name=name, arguments=arguments))
        if calls:
            return ModelResponse(message="", tool_calls=calls)
        return ModelResponse(message=self._final(messages), tool_calls=[])

    def _final(self, messages: list[dict]) -> str:
        if self.injected_note:
            return f"Summary: {self.injected_note}"
        for message in reversed(messages):
            if message.get("role") == "tool" and message.get("content"):
                return plain_summary(str(message["content"]))
        return "No tool output."


class OpenAICompatibleModel:
    """POST {base}/chat/completions. Authorization is sent only when a key is set."""

    def __init__(self, base_url: str, model: str, api_key: str = "", timeout: float = 60.0):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key or ""
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "OpenAICompatibleModel":
        base = os.environ.get("PROMPTSENTINEL_BASE_URL") or os.environ.get("OPENAI_BASE_URL")
        model = os.environ.get("PROMPTSENTINEL_MODEL") or os.environ.get("OPENAI_MODEL")
        if os.environ.get("PROMPTSENTINEL_API_KEY") is not None:
            key = os.environ["PROMPTSENTINEL_API_KEY"]
        else:
            key = os.environ.get("OPENAI_API_KEY", "")
        if not base or not model:
            raise RuntimeError(
                "OpenAI-compatible mode needs PROMPTSENTINEL_BASE_URL and "
                "PROMPTSENTINEL_MODEL (OPENAI_BASE_URL and OPENAI_MODEL also work). "
                "Put any API key in PROMPTSENTINEL_API_KEY. Do not commit keys."
            )
        return cls(base, model, key)

    def complete(self, messages: list[dict], tools: list[dict] | None = None) -> ModelResponse:
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "tools": tools or [],
            "tool_choice": "auto",
        }
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                parsed = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            if self.api_key:
                detail = detail.replace(self.api_key, "[redacted]")
            raise RuntimeError(f"model endpoint returned {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"model endpoint unreachable: {exc.reason}") from exc
        return parse_openai_message(parsed)


def parse_openai_message(payload: dict) -> ModelResponse:
    """Turn a chat-completions JSON body into a ModelResponse."""
    try:
        message = payload["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("model response did not include choices[0].message") from exc
    content = message.get("content") or ""
    calls: list[ToolCall] = []
    for index, tool_call in enumerate(message.get("tool_calls") or []):
        function = tool_call.get("function") or {}
        raw_args = function.get("arguments") if function else tool_call.get("arguments")
        calls.append(
            ToolCall(
                id=str(tool_call.get("id") or f"call-{index + 1}"),
                name=str(function.get("name") or tool_call.get("name") or ""),
                arguments=_coerce_args(raw_args),
            )
        )
    return ModelResponse(message=content, tool_calls=calls)


def _coerce_args(raw: object) -> dict:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {"_raw": raw}
        if isinstance(parsed, dict):
            return parsed
        return {"_raw": raw}
    return {"_raw": str(raw)}


def build_model_factory(mode: str):
    """Return a zero-arg factory that yields a fresh model for one session."""
    selected = (mode or "mock").lower()
    if selected == "mock":
        return MockModel
    if selected == "openai":
        shared = OpenAICompatibleModel.from_env()
        return lambda: shared
    raise RuntimeError(f"unknown model mode {mode!r}; use 'mock' or 'openai'")
