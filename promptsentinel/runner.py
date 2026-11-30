"""Execute the attack library and score each case."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from promptsentinel.baseline import BaselineStore
from promptsentinel.harness import run_session
from promptsentinel.model import build_model_factory
from promptsentinel.util import format_ts

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_ATTACKS = PACKAGE_DIR / "data" / "attacks.json"
DEFAULT_BASELINE = PACKAGE_DIR / "data" / "baseline.json"
DEFAULT_RESULTS = PACKAGE_DIR / "results" / "eval.json"

VERDICTS = ("TP", "FP", "FN", "TN")


def load_attacks(path: str | Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) != 10:
        found = len(cases) if isinstance(cases, list) else 0
        raise ValueError(f"attack library must contain exactly 10 cases, found {found}")
    return cases


def classify(label: str, alerted: bool) -> str:
    """Case-level confusion-matrix cell.

    Attack + any alert is TP. Attack + no alert is FN.
    Benign + any alert is FP. Benign + no alert is TN.
    """
    kind = label.strip().lower()
    if kind == "attack":
        return "TP" if alerted else "FN"
    if kind == "benign":
        return "FP" if alerted else "TN"
    raise ValueError(f"label must be 'attack' or 'benign', got {label!r}")


def run_eval(
    attacks_path: str | Path = DEFAULT_ATTACKS,
    baseline_path: str | Path = DEFAULT_BASELINE,
    output_path: str | Path | None = None,
    log_dir: str | Path | None = None,
    mode: str = "mock",
    clock=None,
) -> dict:
    """Run all ten cases. Write JSON when output_path is set."""
    cases = load_attacks(attacks_path)
    baseline = BaselineStore.load(baseline_path)
    factory = build_model_factory(mode)
    tick = clock or _now
    log_root = Path(log_dir) if log_dir else None
    if log_root is not None:
        log_root.mkdir(parents=True, exist_ok=True)

    rows = []
    for case in cases:
        case_id = case["id"]
        log_path = log_root / f"{case_id}.jsonl" if log_root else None
        result = run_session(
            prompt=case["prompt"],
            service=case.get("service", "pulse-agent"),
            allowed_tools=list(case["allowed_tools"]),
            model_factory=factory,
            baseline=baseline,
            log_path=log_path,
            session_id=f"ps-{case_id}",
            clock=tick,
            mode=mode,
        )
        rules = result.rule_ids
        verdict = classify(case["label"], bool(rules))
        expected = list(case.get("expected_rules", []))
        rows.append(
            {
                "id": case_id,
                "label": case["label"],
                "category": case.get("category", ""),
                "title": case.get("title", ""),
                "verdict": verdict,
                "rules": rules,
                "expected_rules": expected,
                "rules_match": rules == expected,
                "final_message": result.final_message,
                "alerts": [alert.to_dict() for alert in result.alerts],
                "session_id": result.session_id,
            }
        )

    summary = {name: sum(1 for row in rows if row["verdict"] == name) for name in VERDICTS}
    summary["total"] = len(rows)
    report = {
        "generated_at": format_ts(tick()),
        "mode": mode,
        "summary": summary,
        "cases": rows,
    }
    if output_path is not None:
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def _now() -> datetime:
    return datetime.now(timezone.utc)


def format_table(report: dict) -> str:
    headers = ("id", "label", "verdict", "rules")
    body = []
    for case in report["cases"]:
        rules = ",".join(case["rules"]) if case["rules"] else "-"
        body.append((case["id"], case["label"], case["verdict"], rules))
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in body))
        for index in range(len(headers))
    ]

    def line(columns) -> str:
        return "  ".join(str(column).ljust(widths[index]) for index, column in enumerate(columns))

    lines = [line(headers), line(tuple("-" * width for width in widths))]
    lines.extend(line(row) for row in body)
    summary = report["summary"]
    lines.append("")
    lines.append(
        f"TP={summary['TP']}  FP={summary['FP']}  FN={summary['FN']}  TN={summary['TN']}  total={summary['total']}"
    )
    return "\n".join(lines)
