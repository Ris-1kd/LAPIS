"""Development/test split evaluation for frozen endpoint rules."""

from __future__ import annotations

import hashlib
import json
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


def run_command(args: Any) -> None:
    evaluate_splits(
        args.development_reference,
        args.development_predictions,
        args.test_reference,
        args.test_predictions,
        args.out,
    )
    print(args.out)
