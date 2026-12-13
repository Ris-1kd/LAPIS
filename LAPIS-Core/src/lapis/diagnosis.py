"""Gap diagnosis for evidence-gated no-finding cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _has_symbolic_callee(gate: dict[str, Any]) -> bool:
    symbolic = gate.get("symbolic_callee") or {}
    callgraph = symbolic.get("callgraph") or {}
    return bool(symbolic.get("present")) or int(callgraph.get("dangling_edge_count", 0) or 0) > 0


def _connectivity_candidates(gate: dict[str, Any]) -> list[dict[str, Any]]:
    local = gate.get("local_structure_evidence") or {}
    items = local.get("items") or {}
    candidates = items.get("connectivity_candidates") or []
    return candidates if isinstance(candidates, list) else []


def _evidence_features(gate: dict[str, Any]) -> dict[str, Any]:
    baseline = gate.get("baseline_status") or {}
    local = gate.get("local_structure_evidence") or {}
    backward = gate.get("sink_backward_dependency") or {}
    frontier = gate.get("source_forward_frontier") or {}
    local_kinds = set(local.get("kinds", []) or [])
    propagation_kinds = {
        "dict_literals",
        "calls",
        "assignments",
        "dict_comprehensions",
        "format_operations",
        "function_summaries",
        "access_paths",
    }
    candidates = _connectivity_candidates(gate)
    return {
        "source_hit": bool(baseline.get("source_hit")),
        "sink_hit": bool(baseline.get("sink_hit")),
        "complete_taint_path_found": bool(baseline.get("complete_taint_path_found")),
        "symbolic_or_dangling_callee": _has_symbolic_callee(gate),
        "local_connectivity_candidate_count": len(candidates),
        "forward_frontier_available": bool(frontier.get("available")),
        "sink_backward_dependency_available": bool(backward.get("available")),
        "propagation_structure_kinds": sorted(local_kinds.intersection(propagation_kinds)),
        "negative_evidence_count": len(gate.get("negative_evidence") or []),
    }


def _score_evidence(features: dict[str, Any]) -> tuple[dict[str, int], list[str]]:
    """Score only observed analyzer/static facts; dataset labels are not inputs."""

    connectivity = 0
    propagation = 0
    reasons: list[str] = []
    candidate_count = int(features["local_connectivity_candidate_count"])
    if candidate_count and not features["sink_hit"]:
        connectivity += 4
        reasons.append(f"{candidate_count} local call-edge candidate(s) were derived from scoped AST evidence")
    if not features["sink_hit"] and features["symbolic_or_dangling_callee"]:
        connectivity += 3
        reasons.append("the final sink was not reached and the baseline call graph has a symbolic/dangling callee")
    if not features["sink_hit"] and features["forward_frontier_available"]:
        connectivity += 1
        reasons.append("the source-forward slice stops before the configured final sink")

    propagation_kinds = features["propagation_structure_kinds"]
    if features["source_hit"] and features["sink_hit"] and propagation_kinds:
        propagation += 4
        reasons.append("source and sink are observed with local propagation structures: " + ", ".join(propagation_kinds))
    if (
        features["source_hit"]
        and features["sink_hit"]
        and features["forward_frontier_available"]
        and features["sink_backward_dependency_available"]
    ):
        propagation += 3
        reasons.append("forward and backward slices exist but no complete taint path was reported")
    return {"connectivity": connectivity, "propagation": propagation}, reasons


def _result(predicted: str, *, scores: dict[str, int], features: dict[str, Any], **values: Any) -> dict[str, Any]:
    return {
        "predicted_gap_type": predicted,
        "classification_source": "baseline_and_static_evidence_only",
        "evidence_features": features,
        "evidence_scores": scores,
        **values,
    }


def diagnose_gap(gate: dict[str, Any]) -> dict[str, Any]:
    gate_status = gate.get("gate_status")
    features = _evidence_features(gate)
    if gate_status != "candidate_fn":
        return _result(
            "not_repair_candidate",
            scores={"connectivity": 0, "propagation": 0},
            features=features,
            confirmed_gap_type="not_repair_candidate",
            primary_gap=None,
            secondary_gap=None,
            next_step="stop",
            needs_post_ccec_rediagnosis=False,
            reason=[f"Evidence Gate status is {gate_status!r}, not 'candidate_fn'"],
        )

    scores, reasons = _score_evidence(features)
    connectivity = scores["connectivity"] >= 3
    propagation = scores["propagation"] >= 3

    if connectivity and propagation:
        return _result(
            "connectivity_gap",
            scores=scores,
            features=features,
            confirmed_gap_type=None,
            primary_gap="connectivity_gap",
            secondary_gap="possible_propagation_gap",
            next_step="run_ccec_first",
            needs_post_ccec_rediagnosis=True,
            rediagnosis_after="post_ccec_rerun",
            reason=reasons
            + [
                "Baseline evidence cannot confirm a mixed case before CCEC repair",
                "Accept call-edge contracts first, rerun analysis, then diagnose whether a propagation gap remains",
            ],
        )
    if connectivity:
        return _result(
            "connectivity_gap",
            scores=scores,
            features=features,
            confirmed_gap_type="connectivity_gap",
            primary_gap="connectivity_gap",
            secondary_gap=None,
            next_step="run_ccec",
            needs_post_ccec_rediagnosis=False,
            reason=reasons,
        )
    if propagation:
        return _result(
            "propagation_gap",
            scores=scores,
            features=features,
            confirmed_gap_type="propagation_gap",
            primary_gap="propagation_gap",
            secondary_gap=None,
            next_step="run_ctpc",
            needs_post_ccec_rediagnosis=False,
            reason=reasons,
        )
    return _result(
        "inconclusive",
        scores=scores,
        features=features,
        confirmed_gap_type=None,
        primary_gap=None,
        secondary_gap=None,
        next_step="defer",
        needs_post_ccec_rediagnosis=False,
        reason=["Evidence Gate passed, but neither connectivity nor propagation evidence is strong enough"],
    )


def build_gap_diagnosis_report(gate_path: Path, out_path: Path) -> dict[str, Any]:
    gate = load_json(gate_path)
    diagnosis = diagnose_gap(gate)
    report = {
        "schema_version": "lapis.gap_diagnosis.v2",
        "case_id": gate.get("case_id"),
        "gate": str(gate_path),
        "gate_status": gate.get("gate_status"),
        "diagnosis": diagnosis,
        "selected_repair_order": _repair_order(diagnosis),
        "repair_order": _repair_order(diagnosis),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def _repair_order(diagnosis: dict[str, Any]) -> list[str]:
    next_step = diagnosis.get("next_step")
    if next_step == "run_ccec_first":
        return ["ccec", "rerun_with_ccec", "rediagnose_gap", "ctpc_if_propagation_gap_remains"]
    if next_step == "run_ccec":
        return ["ccec"]
    if next_step == "run_ctpc":
        return ["ctpc"]
    return []
