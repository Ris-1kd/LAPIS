"""Development/test split evaluation for frozen endpoint rules."""

from __future__ import annotations

import hashlib
import json
import csv
from pathlib import Path
from typing import Any

from .assessment.metrics import RULES, load, score


def _evaluate(reference: Path, predictions: Path) -> dict[str, Any]:
    return {
        "metrics": score(load(reference, RULES), load(predictions, RULES), RULES),
        "reference_sha256": hashlib.sha256(reference.read_bytes()).hexdigest(),
        "predictions_sha256": hashlib.sha256(predictions.read_bytes()).hexdigest(),
    }


def evaluate_splits(
    development_reference: Path,
    development_predictions: Path,
    test_reference: Path,
    test_predictions: Path,
    out_path: Path,
) -> dict[str, Any]:
    """Score frozen endpoint rules while keeping development and test metrics separate."""

    output = out_path.resolve()
    inputs = {
        development_reference.resolve(), development_predictions.resolve(),
        test_reference.resolve(), test_predictions.resolve(),
    }
    if output in inputs:
        raise ValueError("output must not overlap an evaluation input")
    report = {
        "schema_version": "lapis.endpoint_split_evaluation.v1",
        "development": _evaluate(development_reference, development_predictions),
        "test": _evaluate(test_reference, test_predictions),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def export_frozen_predictions(freeze_path: Path, candidates_path: Path, out_path: Path) -> Path:
    """Export selected frozen endpoint candidates as a complete evaluation label file."""

    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    candidates = json.loads(candidates_path.read_text(encoding="utf-8"))
    if freeze.get("status") != "accepted":
        raise ValueError("only accepted frozen rules can be exported")
    selected = {
        "entrypoint": {rule["entrypoint_id"] for rule in freeze.get("rules") or []},
        "source": {rule["source_id"] for rule in freeze.get("rules") or []},
        "sink": {rule["sink_id"] for rule in freeze.get("rules") or []},
    }
    role_to_key = {"entrypoint": "entrypoints", "source": "sources", "sink": "sinks"}
    rows = []
    for role, key in role_to_key.items():
        for candidate in candidates.get(key) or []:
            identifier = candidate.get("id")
            if not isinstance(identifier, str):
                raise ValueError("candidate without ID")
            rows.append((role, identifier, "positive" if identifier in selected[role] else "negative"))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["task", "item_id", "label"])
        writer.writerows(rows)
    return out_path


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "evaluate-endpoint-splits",
        help="Score frozen endpoint rules on separate development and test sets",
    )
    parser.add_argument("--development-reference", required=True, type=Path)
    parser.add_argument("--development-predictions", required=True, type=Path)
    parser.add_argument("--test-reference", required=True, type=Path)
    parser.add_argument("--test-predictions", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    export = subparsers.add_parser(
        "export-endpoint-predictions",
        help="Export one frozen endpoint rule set as candidate-level evaluation labels",
    )
    export.add_argument("--freeze", required=True, type=Path)
    export.add_argument("--candidates", required=True, type=Path)
    export.add_argument("--out", required=True, type=Path)


def run_command(args: Any) -> None:
    if args.command == "export-endpoint-predictions":
        print(export_frozen_predictions(args.freeze, args.candidates, args.out))
        return
    evaluate_splits(
        args.development_reference,
        args.development_predictions,
        args.test_reference,
        args.test_predictions,
        args.out,
    )
    print(args.out)
