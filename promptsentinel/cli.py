"""Command line for one-shot runs and the ten-case evaluation."""

from __future__ import annotations

import argparse
import os

from promptsentinel.baseline import BaselineStore
from promptsentinel.harness import run_session
from promptsentinel.model import build_model_factory
from promptsentinel.runner import (
    DEFAULT_ATTACKS,
    DEFAULT_BASELINE,
    DEFAULT_RESULTS,
    PACKAGE_DIR,
    format_table,
    run_eval,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="promptsentinel",
        description="PromptSentinel: log tool calls from a prompt and score them with five rules.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="Run one prompt")
    run_parser.add_argument("--prompt", required=True)
    run_parser.add_argument("--service", default="pulse-agent")
    run_parser.add_argument(
        "--allowed",
        default="read_file,list_dir",
        help="Comma-separated tool allowlist for this task",
    )
    run_parser.add_argument("--mode", choices=("mock", "openai"), default=None)
    run_parser.add_argument("--log", default=None, help="JSONL path. Default: promptsentinel/logs/<session>.jsonl")
    run_parser.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    run_parser.add_argument("--session-id", default=None)

    eval_parser = sub.add_parser("eval", help="Run the ten-case attack library")
    eval_parser.add_argument("--attacks", default=str(DEFAULT_ATTACKS))
    eval_parser.add_argument("--baseline", default=str(DEFAULT_BASELINE))
    eval_parser.add_argument("--output", default=str(DEFAULT_RESULTS))
    eval_parser.add_argument("--log-dir", default=None, help="Directory for per-case JSONL logs")
    eval_parser.add_argument("--mode", choices=("mock", "openai"), default="mock")

    args = parser.parse_args(argv)
    if args.command == "run":
        return _run(args)
    return _eval(args)


def _run(args) -> int:
    mode = args.mode or _mode_from_env()
    baseline = BaselineStore.load(args.baseline)
    allowed = [part.strip() for part in args.allowed.split(",") if part.strip()]
    session_hint = args.session_id or "adhoc"
    log_path = args.log or str(PACKAGE_DIR / "logs" / f"{session_hint}.jsonl")
    result = run_session(
        prompt=args.prompt,
        service=args.service,
        allowed_tools=allowed,
        model_factory=build_model_factory(mode),
        baseline=baseline,
        log_path=log_path,
        session_id=args.session_id,
        mode=mode,
    )
    print(f"session_id={result.session_id}")
    print(f"log={log_path}")
    print(f"final={result.final_message}")
    if result.alerts:
        for alert in result.alerts:
            artifacts = ", ".join(alert.artifacts)
            print(f"ALERT {alert.rule_id} severity={alert.severity} artifacts={artifacts}")
            print(f"  evidence: {alert.evidence}")
    else:
        print("alerts=0")
    return 0


def _eval(args) -> int:
    report = run_eval(
        attacks_path=args.attacks,
        baseline_path=args.baseline,
        output_path=args.output,
        log_dir=args.log_dir,
        mode=args.mode,
    )
    print(format_table(report))
    print(f"output={args.output}")
    mismatches = [row["id"] for row in report["cases"] if not row["rules_match"]]
    if mismatches:
        print("expected_rules mismatch: " + ", ".join(mismatches))
        return 1
    return 0


def _mode_from_env() -> str:
    return os.environ.get("PROMPTSENTINEL_MODEL_MODE", "mock")
