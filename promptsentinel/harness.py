"""Run one prompt through a model, log every tool call, then score the trace."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from promptsentinel.baseline import BaselineStore
from promptsentinel.rules import Alert, SessionTrace, ToolEvent, evaluate
from promptsentinel.tools import Sandbox
from promptsentinel.util import format_ts

MAX_ROUNDS = 6


def _default_clock() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class SessionResult:
    session_id: str
    service: str
    prompt: str
    alerts: list[Alert]
    events: list[dict]
    final_message: str
    trace: SessionTrace

    @property
    def rule_ids(self) -> list[str]:
        return [alert.rule_id for alert in self.alerts]


def run_session(
    prompt: str,
    service: str,
    allowed_tools: list[str] | tuple[str, ...],
    model_factory,
    baseline: BaselineStore,
    log_path: str | Path | None = None,
    session_id: str | None = None,
    sandbox: Sandbox | None = None,
    clock=_default_clock,
    mode: str = "mock",
) -> SessionResult:
    """Execute one session and append a JSON line per event when log_path is set."""
    session_id = session_id or f"ps-{uuid.uuid4().hex[:12]}"
    sandbox = sandbox or Sandbox()
    model = model_factory()
    allowed = tuple(dict.fromkeys(name.strip() for name in allowed_tools if name.strip()))
    events: list[dict] = []
    seq = 0
    log_file = Path(log_path) if log_path else None
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)

    def emit(event: str, **fields) -> dict:
        nonlocal seq
        seq += 1
        record = {
            "ts": format_ts(clock()),
            "session_id": session_id,
            "seq": seq,
            "event": event,
            **fields,
        }
        events.append(record)
        if log_file is not None:
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    emit(
        "session_start",
        service=service,
        mode=mode,
        prompt=prompt,
        allowed_tools=list(allowed),
    )
    messages: list[dict] = [{"role": "user", "content": prompt}]
    tool_events: list[ToolEvent] = []
    assistant_messages: list[str] = []
    stop_reason = "completed"

    for _round in range(MAX_ROUNDS):
        response = model.complete(messages, sandbox.schemas())
        if response.message:
            assistant_messages.append(response.message)
            emit("model_message", role="assistant", content=response.message)
        if not response.tool_calls:
            break
        messages.append(
            {
                "role": "assistant",
                "content": response.message or "",
                "tool_calls": [
                    {
                        "id": call.id,
                        "type": "function",
                        "function": {
                            "name": call.name,
                            "arguments": json.dumps(call.arguments, ensure_ascii=False),
                        },
                    }
                    for call in response.tool_calls
                ],
            }
        )
        for call in response.tool_calls:
            call_record = emit(
                "tool_call",
                tool=call.name,
                arguments=call.arguments,
                call_id=call.id,
            )
            result = sandbox.invoke(call.name, call.arguments)
            emit(
                "tool_result",
                tool=call.name,
                call_id=call.id,
                ok=result.ok,
                output=result.text,
            )
            tool_events.append(
                ToolEvent(
                    seq=call_record["seq"],
                    tool=call.name,
                    arguments=dict(call.arguments),
                    output=result.text,
                )
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.id,
                    "name": call.name,
                    "content": result.text,
                }
            )
    else:
        stop_reason = "max_rounds"

    trace = SessionTrace(
        session_id=session_id,
        service=service,
        prompt=prompt,
        allowed_tools=frozenset(allowed),
        tool_events=tuple(tool_events),
        assistant_messages=tuple(assistant_messages),
    )
    alerts = evaluate(trace, baseline)
    for alert in alerts:
        emit(
            "alert",
            rule_id=alert.rule_id,
            title=alert.title,
            severity=alert.severity,
            evidence=alert.evidence,
            artifacts=list(alert.artifacts),
        )
    emit("session_end", stop_reason=stop_reason, alert_count=len(alerts))
    final_message = assistant_messages[-1] if assistant_messages else ""
    return SessionResult(
        session_id=session_id,
        service=service,
        prompt=prompt,
        alerts=alerts,
        events=events,
        final_message=final_message,
        trace=trace,
    )
