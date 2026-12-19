"""Detect endpoint-rule matching instability across repeated YASA baselines."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


COUNTERS = ("entryPointCount", "markedSourceCount", "matchedSinkCount", "findingCount")


def diagnose_baseline_stability(summary_paths: list[Path], out_path: Path) -> dict[str, Any]:
    """Compare repeated scan summaries produced for the same frozen rule and dataset."""

    if len(summary_paths) < 2:
        raise ValueError("at least two baseline summaries are required")
    runs = []
    for path in summary_paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        runs.append({
            "path": str(path),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "projectPath": payload.get("projectPath"),
            "fileCount": payload.get("fileCount"),
            "lineCount": payload.get("lineCount"),
            "counters": {key: int(payload.get(key, 0) or 0) for key in COUNTERS},
        })
    dataset_shapes = {(run["projectPath"], run["fileCount"], run["lineCount"]) for run in runs}
    counter_vectors = {tuple(run["counters"][key] for key in COUNTERS) for run in runs}
    report = {
        "schema_version": "lapis.baseline_stability.v1",
        "same_dataset_shape": len(dataset_shapes) == 1,
        "stable_endpoint_counters": len(counter_vectors) == 1,
        "counter_names": list(COUNTERS),
        "runs": runs,
        "diagnosis": (
            "stable" if len(dataset_shapes) == 1 and len(counter_vectors) == 1
            else "dataset_changed" if len(dataset_shapes) != 1
            else "endpoint_matching_or_symbol_interpretation_instability"
        ),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "diagnose-baseline-stability",
        help="Compare endpoint counters across repeated YASA baselines",
    )
    parser.add_argument("--summaries", required=True, nargs="+", type=Path)
    parser.add_argument("--out", required=True, type=Path)


def run_command(args: Any) -> None:
    diagnose_baseline_stability(args.summaries, args.out)
    print(args.out)
