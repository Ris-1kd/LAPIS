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


def _strong_connectivity_candidates(gate: dict[str, Any]) -> list[dict[str, Any]]:
    """Keep only candidates with an observed callsite/target relation.

    A global same-name callee match is not enough to reroute a mixed case. The
    candidate must expose a concrete boundary callsite or a suggested target
    edge derived from that callsite.
    """
    candidates = _connectivity_candidates(gate)
    return [
        item for item in candidates
        if isinstance(item, dict)
        and (
            item.get("boundary_callsite")
            or item.get("frontier_callsite")
            or item.get("suggested_materialized_edges")
            or item.get("sink_reaching_definitions")
        )
    ]


def _path_relevant_symbolic_callee(gate: dict[str, Any]) -> bool:
    """Detect a dangling receiver call on the observed source-to-sink path.

    A global dangling-edge count is intentionally not enough to force CCEC: it
    may contain unrelated project calls.  In contrast, a source-frontier call
    such as ``w.deserialize(value)`` whose terminal method has a concrete
    definition in the scoped sink slice is directly on the taint path, while
    the callgraph target is still symbolic (``Wrapper().deserialize``).  That
    is an incomplete call graph and must be repaired before CTPC is considered.
    """
    symbolic = gate.get("symbolic_callee") or {}
    if not symbolic.get("present"):
        return False
    local = gate.get("local_structure_evidence") or {}
    items = local.get("items") or {}
    frontier = gate.get("source_forward_frontier") or {}
    observations = frontier.get("observations") or []
    scoped = items.get("scoped_function_evidence") or {}
    functions = {str(item.get("name") or "") for item in (scoped.get("functions") or []) if isinstance(item, dict)}
    for item in observations:
        if not isinstance(item, dict):
            continue
        callee = str(item.get("callee") or "")
        if "." not in callee or not item.get("args"):
            continue
        method = callee.rsplit(".", 1)[-1]
        if method in functions:
            return True
    return False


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
    candidates = _strong_connectivity_candidates(gate)
    path_relevant_symbolic = _path_relevant_symbolic_callee(gate)
    corridor = gate.get("callgraph_corridor") or {}
    corridor_anchored = bool(corridor.get("available") and corridor.get("anchors_resolved"))
    corridor_path = corridor.get("path_exists") if corridor_anchored else None
    corridor_break = bool(
        corridor_anchored
        and corridor_path is False
        and int(corridor.get("source_frontier_dangling_count", 0) or 0) > 0
    )
    source_rooted_connectivity = any(
        isinstance(item, dict)
        and (
            item.get("kind") == "callgraph_symbolic_to_concrete_definition"
            or (item.get("baseline_reachability") or {}).get("caller_reachable") is True
        )
        for item in candidates
    )
    call_context_reachable = bool(corridor_path) if corridor_anchored else bool(
        baseline.get("call_context_reachable", baseline.get("call_context_related"))
    )
    callgraph_complete = bool(
        baseline.get("source_hit")
        and baseline.get("sink_hit")
        and call_context_reachable
        and not candidates
        and not path_relevant_symbolic
        and not source_rooted_connectivity
    )
    return {
        "source_hit": bool(baseline.get("source_hit")),
        "sink_hit": bool(baseline.get("sink_hit")),
        "complete_taint_path_found": bool(baseline.get("complete_taint_path_found")),
        "symbolic_or_dangling_callee": _has_symbolic_callee(gate),
        "call_context_reachable": bool(
            call_context_reachable
        ),
        "local_connectivity_candidate_count": len(candidates),
        "source_rooted_connectivity_candidate": source_rooted_connectivity,
        "path_relevant_symbolic_callee": path_relevant_symbolic,
        "corridor_anchored": corridor_anchored,
        "corridor_path_exists": corridor_path,
        "source_frontier_dangling": corridor_break,
        "callgraph_complete_for_taint_path": callgraph_complete,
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
    if (
        candidate_count
        and features["source_hit"]
        and features["sink_hit"]
        and not features["complete_taint_path_found"]
        and (
            (features["symbolic_or_dangling_callee"] and not features["call_context_reachable"])
            or not features["call_context_reachable"]
        )
    ):
        connectivity += 3
        reasons.append(f"{candidate_count} local call-edge candidate(s) remain on an unresolved call context")
    if features.get("source_rooted_connectivity_candidate"):
        connectivity += 3
        reasons.append("a source-rooted symbolic callgraph edge has a concrete sink-reaching target definition")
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
    if gate_status == "already_reported":
        return _result(
            "no_gap_control",
            scores={"connectivity": 0, "propagation": 0},
            features=features,
            confirmed_gap_type="no_gap_control",
            primary_gap=None,
            secondary_gap=None,
            next_step="stop",
            needs_post_ccec_rediagnosis=False,
            reason=["baseline already produced a taint finding"],
        )
    if gate_status == "insufficient_baseline_evidence":
        return _result(
            "insufficient_baseline_evidence",
            scores={"connectivity": 0, "propagation": 0},
            features=features,
            confirmed_gap_type="insufficient_baseline_evidence",
            primary_gap=None,
            secondary_gap=None,
            next_step="repair_analysis_configuration",
            needs_post_ccec_rediagnosis=False,
            reason=list(gate.get("decision_reason") or [
                "configured analysis anchors were not matched by the baseline",
            ]),
        )
    if gate_status == "endpoint_rule_mismatch":
        return _result(
            "endpoint_rule_mismatch",
            scores={"connectivity": 0, "propagation": 0},
            features=features,
            confirmed_gap_type="endpoint_rule_mismatch",
            primary_gap=None,
            secondary_gap=None,
            next_step="repair_endpoint_rules",
            needs_post_ccec_rediagnosis=False,
            reason=list(gate.get("decision_reason") or ["baseline finding did not match frozen endpoints"]),
        )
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

    hard_connectivity = bool(
        (
            features["symbolic_or_dangling_callee"]
            and not features["call_context_reachable"]
            and features["local_connectivity_candidate_count"] > 0
        )
        or features.get("source_rooted_connectivity_candidate", False)
        or features.get("path_relevant_symbolic_callee", False)
        or features.get("source_frontier_dangling", False)
        or (not features["sink_hit"] and features["local_connectivity_candidate_count"] > 0)
    )
    # Generic forward/backward slices alone do not establish a second
    # propagation gap: every candidate_fn has those slices. Require an
    # observed propagation structure before upgrading a concrete call-edge
    # case to mixed_case.
    # A corridor break is primary.  Sink-local assignments cannot establish a
    # second propagation gap until CCEC has restored a source-to-sink call
    # context and the analyzer has been rerun.
    if hard_connectivity and features.get("source_frontier_dangling"):
        return _result(
            "connectivity_gap",
            scores=scores,
            features=features,
            confirmed_gap_type="connectivity_gap",
            primary_gap="connectivity_gap",
            secondary_gap=None,
            next_step="run_ccec",
            needs_post_ccec_rediagnosis=True,
            rediagnosis_after="post_ccec_rerun",
            reason=reasons + [
                "the source-anchored callgraph corridor stops at a dangling edge; repair call connectivity before judging propagation",
            ],
        )
    if hard_connectivity and propagation and features["propagation_structure_kinds"]:
        return _result(
            "mixed_case",
            scores=scores,
            features=features,
            confirmed_gap_type=None,
            primary_gap="mixed_case",
            secondary_gap="propagation_gap",
            next_step="run_ccec_first",
            needs_post_ccec_rediagnosis=True,
            rediagnosis_after="post_ccec_rerun",
            reason=reasons
            + [
                "Both unresolved call context and incomplete taint propagation are supported by evidence",
                "Run CCEC first, rerun analysis, then consume CTPC if propagation remains open",
            ],
        )
    if hard_connectivity and not features["propagation_structure_kinds"]:
        return _result(
            "connectivity_gap",
            scores=scores,
            features=features,
            confirmed_gap_type="connectivity_gap",
            primary_gap="connectivity_gap",
            secondary_gap=None,
            next_step="run_ccec",
            needs_post_ccec_rediagnosis=False,
            reason=reasons + [
                "A concrete unresolved call-edge candidate is present without an observed propagation structure",
            ],
        )
    if propagation and not hard_connectivity:
        return _result(
            "propagation_gap",
            scores=scores,
            features=features,
            confirmed_gap_type="propagation_gap",
            primary_gap="propagation_gap",
            secondary_gap=None,
            next_step="run_ctpc",
            needs_post_ccec_rediagnosis=False,
            reason=reasons + ["Source and sink are reachable; unresolved evidence is limited to taint propagation"],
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
