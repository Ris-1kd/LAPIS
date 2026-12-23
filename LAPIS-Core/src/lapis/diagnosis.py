"""Gap diagnosis for evidence-gated no-finding cases."""

from __future__ import annotations

import ast
import json
import re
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


def _source_function(case_path: str, source: dict[str, Any]) -> str | None:
    """Return the enclosing function for the configured source anchor."""

    try:
        case = load_json(Path(case_path))
        dataset_dir = Path(str(case.get("dataset_dir") or "."))
        source_file = Path(str(source.get("file") or ""))
        if source_file.is_absolute():
            source_file = source_file.relative_to(dataset_dir)
        source_path = dataset_dir / source_file
        module = ast.parse(source_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, SyntaxError, UnicodeDecodeError, json.JSONDecodeError):
        return None

    line = int(source.get("line") or 0)
    functions = [
        node for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= (getattr(node, "end_lineno", node.lineno) or node.lineno)
    ]
    if not functions:
        return None
    return min(
        functions,
        key=lambda node: (getattr(node, "end_lineno", node.lineno) or node.lineno) - node.lineno,
    ).name


def _candidate_binds_source_to_sink_parameter(
    candidate: dict[str, Any], source_names: set[str]
) -> bool:
    """Require a source-derived actual argument to bind a sink-relevant formal.

    A callsite that passes a tainted value somewhere into a sink-containing
    function is not enough to prove that the call edge belongs to the
    source-to-sink path.  Bind actual arguments to the target definition and
    keep the candidate only when that formal appears in the recorded sink path.
    """

    callsite = candidate.get("boundary_callsite") or candidate.get("frontier_callsite") or {}
    actuals = callsite.get("args") or []
    if not isinstance(actuals, list) or not actuals:
        return False
    for definition in candidate.get("sink_reaching_definitions") or []:
        if not isinstance(definition, dict):
            continue
        formals = [str(value).strip() for value in (definition.get("args") or [])]
        offset = 1 if formals and formals[0] in {"self", "cls"} else 0
        sink_parts = [str(value) for value in (definition.get("sink_path") or [])]
        for sink_call in definition.get("sink_calls") or []:
            if not isinstance(sink_call, dict):
                continue
            sink_parts.append(str(sink_call.get("expr") or ""))
            sink_parts.extend(str(value) for value in (sink_call.get("args") or []))
        sink_names = {
            name
            for name in re.findall(r"\b[A-Za-z_]\w*\b", "\n".join(sink_parts))
        }
        for index, actual in enumerate(actuals):
            formal_index = index + offset
            if formal_index >= len(formals):
                continue
            formal = formals[formal_index]
            actual_names = set(re.findall(r"\b[A-Za-z_]\w*\b", str(actual)))
            if formal in sink_names and source_names.intersection(actual_names):
                return True
    return False


def _candidate_is_source_rooted(gate: dict[str, Any], candidate: dict[str, Any]) -> bool:
    """Find a source-linked sink candidate inside an explicitly open corridor.

    Same-name definitions in a source function are not enough. The corridor
    must report an unresolved anchor/path or source-frontier dangling edges,
    and the callsite must consume a source-derived value (directly or through
    a factory result used by a later source-derived call).
    """

    case_path = str(gate.get("case") or "")
    if not case_path:
        return False
    try:
        case = load_json(Path(case_path))
    except (OSError, json.JSONDecodeError):
        return False
    corridor = gate.get("callgraph_corridor") or {}
    if not corridor.get("available"):
        return False
    corridor_open = bool(
        not corridor.get("anchors_resolved")
        or corridor.get("path_exists") is False
        or int(corridor.get("source_frontier_dangling_count", 0) or 0) > 0
        or int(corridor.get("sink_node_count", 0) or 0) == 0
    )
    if not corridor_open:
        return False
    source = case.get("source") or {}
    source_file = str(source.get("file") or "").lstrip("/")
    callsite = candidate.get("boundary_callsite") or candidate.get("frontier_callsite") or {}
    candidate_file = str(callsite.get("file") or "").lstrip("/")
    if source_file.startswith("source/"):
        source_file = source_file[len("source/") :]
    if candidate_file.startswith("source/"):
        candidate_file = candidate_file[len("source/") :]
    if not source_file:
        return False
    sink_reaching = any(
        isinstance(definition, dict) and bool(definition.get("sink_path"))
        for definition in (candidate.get("sink_reaching_definitions") or [])
    )
    if not sink_reaching:
        return False

    source_names = {str(source.get("symbol") or "")}
    frontier = gate.get("source_forward_frontier") or {}
    source_names.update(str(name) for name in (frontier.get("reached") or []))
    source_names.discard("")

    dataset_dir = Path(str(case.get("dataset_dir") or "."))
    source_path = dataset_dir / source_file
    try:
        source_module = ast.parse(source_path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return False

    source_line = int(source.get("line") or 0)
    enclosing = [
        node for node in ast.walk(source_module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= source_line <= (getattr(node, "end_lineno", node.lineno) or node.lineno)
    ]
    source_function = min(
        enclosing,
        key=lambda node: (getattr(node, "end_lineno", node.lineno) or node.lineno) - node.lineno,
    ) if enclosing else None

    def names(node: ast.AST | None) -> set[str]:
        return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)} if node else set()

    # Propagate the source symbol through local assignments and loop targets
    # inside its enclosing function. This ties helper calls across files to
    # the source value without using benchmark labels or same-name guesses.
    if source_function is not None:
        changed = True
        while changed:
            changed = False
            for node in ast.walk(source_function):
                if isinstance(node, ast.Assign):
                    value_names = names(node.value)
                    if node.lineno == source_line or source_names.intersection(value_names):
                        targets = {name for target in node.targets for name in names(target)}
                        if not targets.issubset(source_names):
                            source_names.update(targets)
                            changed = True
                elif isinstance(node, ast.AnnAssign):
                    if node.value is not None and (node.lineno == source_line or source_names.intersection(names(node.value))):
                        targets = names(node.target)
                        if not targets.issubset(source_names):
                            source_names.update(targets)
                            changed = True
                elif isinstance(node, (ast.For, ast.AsyncFor)) and source_names.intersection(names(node.iter)):
                    targets = names(node.target)
                    if not targets.issubset(source_names):
                        source_names.update(targets)
                        changed = True

    def referenced_names(values: Any) -> set[str]:
        if isinstance(values, str):
            return set(re.findall(r"\b[A-Za-z_]\w*\b", values))
        if isinstance(values, list):
            result: set[str] = set()
            for value in values:
                result.update(referenced_names(value))
            return result
        return set()

    candidate_args = [callsite.get("args") or [], str(callsite.get("expr") or "")]
    if source_names.intersection(referenced_names(candidate_args)):
        if _candidate_binds_source_to_sink_parameter(candidate, source_names):
            return True

    # Dynamic factories often create a callback-bearing object before the
    # source value is supplied. Accept that relation only when the factory's
    # result is later called with a source-derived value in the same function.
    if source_function is None or candidate_file != source_file or callsite.get("function") != source_function.name:
        return False
    function = source_function
    call_line = int(callsite.get("line") or 0)
    calls = [
        node for node in ast.walk(function)
        if isinstance(node, ast.Call) and node.lineno == call_line
    ]
    if not calls:
        return False
    parents: dict[ast.AST, ast.AST] = {
        child: parent for parent in ast.walk(function) for child in ast.iter_child_nodes(parent)
    }
    assigned_names: set[str] = set()
    for call in calls:
        parent = parents.get(call)
        while parent is not None and parent is not function:
            if isinstance(parent, ast.Assign) and parent.value is call:
                assigned_names.update(
                    node.id for target in parent.targets for node in ast.walk(target)
                    if isinstance(node, ast.Name)
                )
                break
            if isinstance(parent, ast.NamedExpr) and parent.value is call:
                assigned_names.add(parent.target.id) if isinstance(parent.target, ast.Name) else None
                break
            parent = parents.get(parent)
    if not assigned_names:
        return False
    for later_call in (node for node in ast.walk(function) if isinstance(node, ast.Call) and node.lineno > call_line):
        func_names = {
            node.id for node in ast.walk(later_call.func) if isinstance(node, ast.Name)
        }
        arg_names = {
            node.id for arg in later_call.args for node in ast.walk(arg) if isinstance(node, ast.Name)
        }
        arg_names.update(
            node.id for keyword in later_call.keywords for node in ast.walk(keyword.value)
            if isinstance(node, ast.Name)
        )
        if assigned_names.intersection(func_names) and source_names.intersection(arg_names):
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
    corridor = gate.get("callgraph_corridor") or {}
    corridor_anchored = bool(
        corridor.get("available") and corridor.get("anchors_resolved")
        and not gate.get("unmapped_local_endpoint")
    )
    corridor_path = corridor.get("path_exists") if corridor_anchored else None
    source_rooted_connectivity = any(
        isinstance(item, dict) and _candidate_is_source_rooted(gate, item)
        for item in candidates
    )
    # A same-name symbolic callee in the broad sink slice is not enough to
    # block CTPC. Only treat it as path-relevant after the exact candidate is
    # source-rooted and its actual argument binds to a sink-relevant formal.
    path_relevant_symbolic = bool(
        source_rooted_connectivity and _path_relevant_symbolic_callee(gate)
    )
    # The corridor builder also reports dangling calls reachable from the
    # source function.  Those can be unrelated calls in the same function or
    # in transitively reachable functions.  A real source-to-sink path is not
    # invalidated by such unrelated dangling edges, and a dangling-edge count
    # without a source-rooted, sink-relevant candidate must not force CCEC.
    corridor_path_proven = bool(
        corridor_anchored
        and corridor_path is True
        and int(corridor.get("source_node_count", 0) or 0) > 0
        and int(corridor.get("sink_node_count", 0) or 0) > 0
        and not source_rooted_connectivity
        and not path_relevant_symbolic
    )
    corridor_break = bool(
        corridor_anchored
        and corridor_path is False
        and int(corridor.get("source_frontier_dangling_count", 0) or 0) > 0
        and source_rooted_connectivity
    )
    # Global counters only establish that the scan saw both endpoint kinds.
    # Preserve the older input format for callers without a corridor report.
    explicit_context = baseline.get("call_context_reachable")
    if explicit_context is None and "callgraph_corridor" not in gate:
        explicit_context = baseline.get("call_context_related")
    call_context_reachable = bool(corridor_path) if corridor_anchored else bool(explicit_context)
    explicit_corridor_open = bool(
        corridor.get("available") and not corridor_path_proven
    )
    baseline_path_supported = bool(
        not corridor.get("available")
        and baseline.get("source_hit")
        and baseline.get("sink_hit")
        and explicit_context
        and not source_rooted_connectivity
        and not path_relevant_symbolic
    )
    callgraph_path_supported = bool(corridor_path_proven or baseline_path_supported)
    callgraph_complete = bool(
        baseline.get("source_hit")
        and baseline.get("sink_hit")
        and callgraph_path_supported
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
        "unmapped_local_endpoint": gate.get("unmapped_local_endpoint"),
        "corridor_path_exists": corridor_path,
        "callgraph_path_proven": callgraph_path_supported,
        "callgraph_path_support_basis": (
            "anchored_corridor" if corridor_path_proven
            else "baseline_context_without_source_rooted_gap" if baseline_path_supported
            else "unproven"
        ),
        "explicit_corridor_open": explicit_corridor_open,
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
    specific_open_corridor = bool(
        not features.get("callgraph_path_proven")
        and (
            features.get("source_rooted_connectivity_candidate")
            or features.get("path_relevant_symbolic_callee")
            or features.get("source_frontier_dangling")
        )
    )
    if specific_open_corridor and features.get("source_rooted_connectivity_candidate") and not features["sink_hit"]:
        connectivity += 4
        reasons.append("a source-rooted call-edge candidate reaches a concrete sink-side definition")
    if (
        specific_open_corridor
        and features.get("source_rooted_connectivity_candidate")
        and features["source_hit"]
        and features["sink_hit"]
        and not features["complete_taint_path_found"]
        # Missing graph coverage is unknown. Only a measured disconnection
        # can add this extra score to an existing connectivity candidate.
        and features.get("corridor_path_exists") is False
    ):
        connectivity += 3
        reasons.append("a source-rooted call-edge candidate remains on an unresolved call context")
    if specific_open_corridor and features.get("source_rooted_connectivity_candidate"):
        connectivity += 3
        reasons.append("a source-rooted callsite has a concrete sink-reaching definition on an open corridor")
    if features.get("source_frontier_dangling"):
        connectivity += 3
        reasons.append("the anchored source frontier ends at a dangling callgraph edge")
    if not features["sink_hit"] and specific_open_corridor and features.get("source_rooted_connectivity_candidate"):
        connectivity += 3
        reasons.append("the final sink was not reached beyond a source-rooted unresolved call")
    if not features["sink_hit"] and specific_open_corridor and features.get("source_rooted_connectivity_candidate") and features["forward_frontier_available"]:
        connectivity += 1
        reasons.append("the source-forward slice stops before the configured sink at a source-rooted candidate")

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


def _deferred_prediction(
    features: dict[str, Any], scores: dict[str, int], reasons: list[str],
) -> dict[str, Any]:
    """Rank weak evidence without authorizing a contract or changing the scores."""
    con, pro = "connectivity_gap", "propagation_gap"
    if not features["sink_hit"]:
        kind, basis = con, "Sink was not observed. Endpoint configuration remains a possible cause."
    elif features["corridor_path_exists"] is False:
        kind, basis = con, "Both endpoints were located but no connecting call path was observed."
    elif features.get("unmapped_local_endpoint") and not features["corridor_anchored"]:
        side = features["unmapped_local_endpoint"]
        kind, basis = con, f"The local {side} function has no matching graph node. Coverage is uncertain."
    elif features["callgraph_path_proven"] or features["call_context_reachable"]:
        kind, basis = pro, "A call context is reachable but no propagation gap was established."
    elif scores["propagation"] > scores["connectivity"]:
        kind, basis = pro, "Local propagation evidence outweighs the available connectivity evidence."
    else:
        kind, basis = con, "No connecting context or stronger propagation evidence is available."
    return _result(
        kind,
        scores=scores,
        features=features,
        confidence="low",
        alternative=pro if kind == con else con,
        classification_reason=basis,
        confirmed_gap_type=None,
        primary_gap=None,
        secondary_gap=None,
        next_step="defer",
        needs_post_ccec_rediagnosis=False,
        reason=reasons + [basis],
    )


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
            and features.get("source_rooted_connectivity_candidate")
        )
        or (
            features.get("source_rooted_connectivity_candidate", False)
            and not features.get("callgraph_path_proven")
        )
        or (
            features.get("path_relevant_symbolic_callee", False)
            and features.get("source_frontier_dangling", False)
            and not features.get("callgraph_path_proven")
        )
        or features.get("source_frontier_dangling", False)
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
        if not features.get("callgraph_path_proven"):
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
                    "local propagation structures do not establish a propagation gap before the source-to-sink callgraph corridor is proven",
                ],
            )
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
        if not features.get("callgraph_complete_for_taint_path"):
            return _deferred_prediction(
                features, scores, reasons + [
                    "CTPC is blocked because a complete source-to-sink callgraph corridor has not been proven",
                ],
            )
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
    if not features["sink_hit"] and not hard_connectivity:
        return _deferred_prediction(
            features, scores, reasons + [
                "the sink was not observed, and there is no source-rooted call-edge candidate to distinguish connectivity from endpoint configuration",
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
    return _deferred_prediction(
        features, scores, reasons + ["Evidence is insufficient to authorize either repair."],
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
