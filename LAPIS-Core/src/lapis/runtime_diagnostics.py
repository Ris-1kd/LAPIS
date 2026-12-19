"""Classify YASA runtime endpoint misses after static rule probing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def diagnose_runtime_endpoints(
    probe: dict[str, Any], stability: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Choose a repair target without replacing a statically valid endpoint rule."""

    states = probe.get("role_states") or {}
    counts = probe.get("baseline_counts") or {}
    invalid = [role for role, state in states.items() if state == "rule_anchor_invalid"]
    if invalid:
        return {
            "status": "rule_anchor_invalid",
            "next_step": "regenerate_endpoint_rules",
            "roles": invalid,
            "reason": "one or more rule anchors do not exist in the dataset AST",
        }
    if stability and stability.get("diagnosis") == "endpoint_matching_or_symbol_interpretation_instability":
        return {
            "status": "baseline_instability",
            "next_step": "isolate_yasa_symbol_interpretation",
            "roles": [role for role, state in states.items() if state != "runtime_matched"],
            "reason": "repeated baselines on the same dataset shape produced different endpoint counters",
        }
    missing = [role for role, count in counts.items() if int(count or 0) == 0]
    if "entrypoints" in missing:
        return {
            "status": "entrypoint_runtime_missing",
            "next_step": "repair_entrypoint_registration_or_yasa_scope",
            "roles": missing,
            "reason": "static entrypoint anchor exists but YASA did not register or execute it",
        }
    if "sources" in missing:
        return {
            "status": "source_runtime_missing",
            "next_step": "repair_source_representation_or_binding",
            "roles": missing,
            "reason": "static Source anchor exists but YASA did not mark it during entrypoint execution",
        }
    if "sinks" in missing:
        return {
            "status": "sink_runtime_missing",
            "next_step": "diagnose_source_to_sink_corridor",
            "roles": missing,
            "reason": "static Sink anchor exists but YASA did not execute or match its callsite",
        }
    return {
        "status": "runtime_endpoint_ready",
        "next_step": "diagnose_gap",
        "roles": [],
        "reason": "entrypoint, Source, and Sink all matched during baseline",
    }


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser("diagnose-runtime-endpoints", help="Classify static-valid YASA endpoint misses")
    parser.add_argument("--probe", required=True, type=Path)
    parser.add_argument("--stability", type=Path)
    parser.add_argument("--out", required=True, type=Path)


def run_command(args: Any) -> None:
    probe = json.loads(args.probe.read_text(encoding="utf-8"))
    stability = json.loads(args.stability.read_text(encoding="utf-8")) if args.stability else None
    report = diagnose_runtime_endpoints(probe, stability)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(args.out)
