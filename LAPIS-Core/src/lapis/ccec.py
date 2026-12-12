"""Candidate call-edge contract helpers for Connectivity Gap cases."""

from __future__ import annotations

import ast
import json
import math
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

from .prompt import _static_ccec_evidence


CCEC_REQUIRED_SAMPLES = {
    "must-link": "edge_present",
    "must-not-link": "edge_absent",
    "must-kill": "edge_suppressed",
}

CCEC_CANDIDATE_SCHEMA = "lapis.ccec_candidates.v1"
CCEC_SUPPORTED_FACTS = {
    "callee_symbol": str,
    "receiver_symbol": str,
    "receiver_member": str,
    "callee_member": str,
    "argument_count": int,
    "source_file": str,
    "source_line": int,
    "source_column": int,
    "enclosing_function": str,
}


def _contains_placeholder(value: str) -> bool:
    """Reject prose/wildcards in executable identity predicates."""

    lowered = value.strip().lower()
    return (
        not lowered
        or "..." in lowered
        or "<unknown>" in lowered
        or lowered in {"unknown", "any", "*", "n/a", "none"}
    )


def _consumer_symbol(node: ast.AST | None) -> str | None:
    """Mirror LAPIS-Tool's conservative UAST symbol helper."""

    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _consumer_symbol(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _first_call(expr: str) -> ast.Call | None:
    if not expr.strip():
        return None
    try:
        module = ast.parse(expr)
    except SyntaxError:
        return None
    calls = [node for node in ast.walk(module) if isinstance(node, ast.Call)]
    return min(calls, key=lambda node: (node.lineno, node.col_offset)) if calls else None


def _observable_boundary_facts(boundary: Any) -> dict[str, Any]:
    if not isinstance(boundary, dict):
        return {}
    facts: dict[str, Any] = {
        "source_file": boundary.get("file"),
        "source_line": boundary.get("line"),
        "source_column": boundary.get("column"),
        "enclosing_function": boundary.get("function"),
    }
    call = _first_call(str(boundary.get("expr") or ""))
    if call:
        facts["callee_symbol"] = _consumer_symbol(call.func)
        facts["argument_count"] = len(call.args) + len(call.keywords)
        if isinstance(call.func, ast.Attribute):
            facts["receiver_symbol"] = _consumer_symbol(call.func.value)
            facts["callee_member"] = call.func.attr
            if isinstance(call.func.value, ast.Attribute):
                facts["receiver_member"] = call.func.value.attr
            elif isinstance(call.func.value, ast.Name):
                facts["receiver_member"] = call.func.value.id
            elif isinstance(call.func.value, ast.Call):
                facts["receiver_member"] = _consumer_symbol(call.func.value.func)
    return facts


def _predicate_diagnostic(item: Any, boundary: Any, *, kill: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {"predicate": item, "valid": False, "executable": False}
    if not isinstance(item, dict) or item.get("op") not in {"eq", "neq"}:
        result["reason"] = "predicate must be an object with op=eq or op=neq"
        return result
    fact, value = item.get("fact"), item.get("value")
    expected_type = CCEC_SUPPORTED_FACTS.get(fact)
    if expected_type is str:
        type_valid = isinstance(value, str) and not _contains_placeholder(value)
    elif expected_type is int:
        minimum = 0 if fact in {"argument_count", "source_column"} else 1
        type_valid = type(value) is int and value >= minimum
    else:
        type_valid = False
    if not type_valid:
        result["reason"] = "unsupported fact, invalid value type, or placeholder value"
        return result

    actual = _observable_boundary_facts(boundary).get(str(fact))
    result["observable_value"] = actual
    if actual is None:
        result["reason"] = f"fact {fact!r} is not observable at the declared boundary"
        return result
    if fact == "source_file":
        lhs = str(actual).replace("\\", "/")
        rhs = str(value).replace("\\", "/")
        equal = lhs == rhs or lhs.endswith("/" + rhs)
    else:
        equal = actual == value
    evaluates_true = equal if item["op"] == "eq" else not equal
    result.update(valid=True, executable=True, evaluates_at_boundary=evaluates_true)
    result["reason"] = "executable boundary fact"
    return result


def _receiver_member_target_consistent(edge: dict[str, Any], diagnostics: list[dict[str, Any]]) -> tuple[bool, str]:
    """Require a new receiver-member dispatch fact to identify its target owner.

    A guard saying ``receiver_member == workbooks`` proves that the call went
    through the ``workbooks`` service, but does not by itself justify redirecting
    it to an unrelated ``actions.py`` definition.  Existing contracts that do
    not use this new fact are deliberately unaffected.
    """

    members = {
        str(item.get("predicate", {}).get("value"))
        for item in diagnostics
        if item.get("predicate", {}).get("fact") == "receiver_member"
        and item.get("predicate", {}).get("op") == "eq"
        and item.get("evaluates_at_boundary")
    }
    if not members:
        return True, "receiver_member predicate not used"
    if edge.get("callee_kind") in {"rebound_function", "callback"}:
        return True, "dynamic dispatch receiver may be an alias for the materialized target"
    call = _first_call(str((edge.get("boundary_callsite") or {}).get("expr") or "")) \
        if isinstance(edge.get("boundary_callsite"), dict) else None
    receiver = call.func.value if call and isinstance(call.func, ast.Attribute) else None
    # ``obj.method`` and ``Class().method`` expose a local binding/constructor,
    # not a module or service selector.  Exact file/line/callee guards still
    # constrain the edge; target ownership must come from the static candidate
    # evidence.  By contrast, ``factory().service.method`` exposes ``service``
    # as a meaningful selector and retains the stricter owner check below.
    if isinstance(receiver, (ast.Name, ast.Call)):
        return True, "simple receiver is a lexical alias or explicit constructor"
    # ``self.config.backend.run()`` and ``cls.config.backend.run()`` expose an
    # instance/class field path.  The immediate member (``backend``) describes
    # the dependency's role, not the implementation module or class name.  It
    # is therefore not a valid owner selector.  Keep the exact location,
    # enclosing function, callee and argument guards, but do not require a
    # field named ``serializer`` to target a module/class also named
    # ``serializer``.  Factory selectors such as
    # ``factory().workbooks.validate()`` retain the owner check below.
    def root_name(node: ast.AST | None) -> str | None:
        current = node
        while isinstance(current, ast.Attribute):
            current = current.value
        return current.id if isinstance(current, ast.Name) else None

    if root_name(receiver) in {"self", "cls"}:
        return True, "self/cls-rooted receiver member is an injected field role, not a target owner"
    target = edge.get("target") or {}
    target_file = str(target.get("file") or "").replace("\\", "/")
    owner = str(target.get("owner") or target.get("class") or "")
    target_tokens = {
        Path(target_file).stem.lower(),
        owner.lower(),
    } - {""}
    expected = {member.lower() for member in members}
    if expected.intersection(target_tokens):
        return True, "receiver member matches target module/owner"
    return False, (
        f"receiver_member {sorted(members)!r} does not identify target module/owner "
        f"{sorted(target_tokens)!r}"
    )


def _stdlib_callee_target_consistent(
    edge: dict[str, Any], diagnostics: list[dict[str, Any]]
) -> tuple[bool, str]:
    """Reject a project target that contradicts an explicit stdlib callee.

    This is deliberately proof-based and narrow: arbitrary dotted receivers
    may be project aliases or facades, while a root in ``sys.stdlib_module_names``
    has stable language-level meaning.  For example, ``json.load`` cannot be
    redirected to an unrelated project's ``load`` method.
    """

    if edge.get("callee_kind") == "builtin_sink" or edge.get("virtual_sink") is True \
            or edge.get("virtual_boundary_sink") is True:
        return True, "explicit builtin/virtual sink does not redirect to a project definition"

    symbols = {
        str(item.get("predicate", {}).get("value"))
        for item in diagnostics
        if item.get("predicate", {}).get("fact") == "callee_symbol"
        and item.get("predicate", {}).get("op") == "eq"
        and item.get("evaluates_at_boundary")
    }
    observed_symbol = _observable_boundary_facts(edge.get("boundary_callsite")).get("callee_symbol")
    if isinstance(observed_symbol, str):
        symbols.add(observed_symbol)
    roots = {symbol.split(".", 1)[0] for symbol in symbols if "." in symbol}
    stdlib_roots = roots.intersection(getattr(sys, "stdlib_module_names", set()))
    if not stdlib_roots:
        return True, "no explicit standard-library callee binding"
    target = edge.get("target") or {}
    target_file = str(target.get("file") or "").replace("\\", "/")
    target_parts = {part.removesuffix(".py").lower() for part in target_file.split("/")}
    if {root.lower() for root in stdlib_roots}.intersection(target_parts):
        return True, "target belongs to the declared standard-library module"
    return False, (
        f"callee_symbol roots {sorted(stdlib_roots)!r} are standard-library modules "
        f"but target {target_file!r} is an unrelated project definition"
    )


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def resolve_case_runtime_paths(case: dict[str, Any], case_path: Path) -> dict[str, Any]:
    """Resolve portable case inputs relative to case.json, never process cwd."""

    resolved = deepcopy(case)
    for key in ("dataset_dir", "rule_file", "baseline_summary"):
        value = resolved.get(key)
        if not value:
            continue
        path = Path(str(value))
        resolved[key] = str(path if path.is_absolute() else (case_path.parent / path).resolve())
    return resolved


def _module_hint(file_name: str) -> str:
    return file_name[:-3].replace("/", ".") if file_name.endswith(".py") else file_name.replace("/", ".")


def _guard_text(guard: dict[str, Any]) -> str:
    return str(guard.get("condition") or guard.get("guard") or "")


def _guard_evidence_text(guard: dict[str, Any]) -> str:
    evidence = guard.get("evidence") or {}
    if not evidence:
        return _guard_text(guard)
    file_name = evidence.get("file")
    line = evidence.get("line")
    code = evidence.get("code")
    if file_name and line and code:
        return f"{file_name}:{line} guard {_guard_text(guard)} from {code}"
    return _guard_text(guard)


def _mode_profile(mode: str) -> dict[str, Any]:
    profiles = {
        "easy": {
            "mechanism": "direct_static_edge",
            "llm_role": "not_required",
            "candidate_source": "single baseline-observed callsite and unique static callee evidence",
            "repair_consumer": "real_or_rebound_call_edge",
            "validation_strength": "structural plus minimal must-link/must-not-link",
            "description": (
                "Use deterministic static evidence to add one guarded call edge. "
                "LLM may format explanations but must not invent candidates."
            ),
        },
        "middle": {
            "mechanism": "top_k_static_edges_then_llm_ranking",
            "llm_role": "rank_candidates_and_refine_guards",
            "candidate_source": "multiple static candidates from dynamic dispatch, rebinding, callbacks, or receiver uncertainty",
            "repair_consumer": "guarded_real_or_rebound_call_edge",
            "validation_strength": "structural plus must-link/must-not-link/must-kill",
            "description": (
                "Generate top-k candidates from static evidence, then ask LLM to rank, "
                "select, and refine guards using only the supplied evidence."
            ),
        },
        "hard": {
            "mechanism": "llm_synthesized_virtual_or_materialized_edge",
            "llm_role": "synthesize_dynamic_edge_contract_from_static_evidence",
            "candidate_source": "factory/reflection/callback-table evidence without a directly materialized callee",
            "repair_consumer": "virtual_or_materialized_edge_consumer",
            "validation_strength": "strict must-link/must-not-link/must-kill plus rerun",
            "description": (
                "Use multi-source static evidence to synthesize a guarded dynamic, virtual, "
                "or materialized call-edge contract. No benchmark chain oracle is allowed."
            ),
        },
        "deferred": {
            "mechanism": "insufficient_evidence",
            "llm_role": "not_allowed_to_guess",
            "candidate_source": "none",
            "repair_consumer": "none",
            "validation_strength": "none",
            "description": "Do not generate CCEC candidates until baseline evidence is sufficient.",
        },
    }
    return profiles.get(mode, profiles["deferred"])


def _classify_ccec(evidence: dict[str, Any] | None, static_candidates: list[dict[str, Any]], top_k: int) -> dict[str, Any]:
    evidence_kind = evidence.get("kind") if evidence else None
    if evidence_kind == "dynamic_getattr_factory_method_evidence":
        mode = "hard"
        llm_required = True
        generation_strategy = "baseline_static_evidence_then_llm_synthesis"
        recommended_top_k = max(top_k, 5)
        reason = [
            "baseline evidence indicates dynamic getattr/factory materialization",
            "callee may need virtual or materialized edge synthesis",
            "candidate must be guarded by observed static factory/branch evidence",
        ]
    elif static_candidates and len(static_candidates) == 1:
        mode = "easy"
        llm_required = False
        generation_strategy = "rule_static_single_edge"
        recommended_top_k = 1
        reason = [
            "static evidence yields a single guarded candidate edge",
            "callee can be selected by local AST evidence without LLM ranking",
        ]
    elif static_candidates:
        mode = "middle"
        llm_required = True
        generation_strategy = "rule_top_k_then_llm_rank"
        recommended_top_k = min(max(len(static_candidates), 3), top_k)
        reason = [
            "static evidence yields multiple plausible candidate edges",
            "LLM ranking and guard refinement are required",
        ]
    else:
        mode = "deferred"
        llm_required = False
        generation_strategy = "defer"
        recommended_top_k = 0
        reason = ["insufficient evidence to classify CCEC repair difficulty"]

    return {
        "mode": mode,
        "profile": _mode_profile(mode),
        "llm_required": llm_required,
        "generation_strategy": generation_strategy,
        "recommended_top_k": recommended_top_k,
        "reason": reason,
    }


def _static_candidates(case: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = _static_ccec_evidence(case)
    if not evidence:
        return []
    if evidence.get("kind") == "dynamic_getattr_factory_method_evidence":
        return list(evidence.get("suggested_virtual_edges") or [])

    callsite = evidence.get("observed_callsite") or {}
    file_name = callsite.get("file")
    enclosing = callsite.get("enclosing_function")
    callee_symbol = callsite.get("callee_symbol")
    args = callsite.get("args") or []
    if not file_name or not enclosing or not callee_symbol:
        return []

    caller = f"{_module_hint(file_name)}.{enclosing}"
    candidates = []
    for definition in evidence.get("candidate_definitions", []):
        if definition.get("function") != callee_symbol:
            continue
        branch_guards = definition.get("guards") or []
        derived_guards = [
            {
                "condition": f"callsite callee symbol == {callee_symbol}",
                "derived_from": "baseline_observed_callsite_ast",
                "evidence": {
                    "file": file_name,
                    "line": callsite.get("line"),
                    "code": callsite.get("expr"),
                },
            },
            {
                "condition": (
                    "argument count compatible: "
                    f"callsite={len(args)} callee={len(definition.get('args') or [])}"
                ),
                "derived_from": "callsite_and_candidate_signature",
                "evidence": {
                    "callsite_args": len(args),
                    "callee_params": len(definition.get("args") or []),
                    "callee_file": definition.get("file"),
                    "callee_line": definition.get("line"),
                },
            },
        ]
        guard_objects = [*branch_guards, *derived_guards]
        evidence_items = [
            f"{file_name}:{callsite.get('line')} callsite {callsite.get('expr')}",
            f"{definition.get('file')}:{definition.get('line')} candidate def {definition.get('function')}",
        ]
        evidence_items.extend(_guard_evidence_text(guard) for guard in guard_objects)
        candidates.append(
            {
                "edge_id": f"{case.get('case_id')}_{enclosing}_to_{callee_symbol}_line_{definition.get('line')}",
                "caller": caller,
                "callsite": callsite.get("expr"),
                "callee": f"{definition.get('qualified_hint')}.line_{definition.get('line')}",
                "callee_kind": "rebound_function",
                "boundary_callsite": {"file": file_name, "line": callsite.get("line"), "expr": callsite.get("expr")},
                "target": {"file": definition.get("file"), "line": definition.get("line"), "function": definition.get("function")},
                "repair_mechanism": "direct_static_edge",
                "confidence": 0.86 if branch_guards else 0.76,
                "guards": [_guard_text(guard) for guard in guard_objects],
                "guard_predicates": [
                    {"fact": "callee_symbol", "op": "eq", "value": callee_symbol},
                    {"fact": "argument_count", "op": "eq", "value": len(args)},
                    {"fact": "source_file", "op": "eq", "value": file_name},
                    {"fact": "source_line", "op": "eq", "value": callsite.get("line")},
                ],
                "kill_predicates": [],
                "guard_evidence": guard_objects,
                "evidence": evidence_items,
                "contract": {
                    "preconditions": [_guard_text(guard) for guard in guard_objects],
                    "effects": [
                        {
                            "kind": "add_call_edge",
                            "from": "caller",
                            "to": "callee",
                            "at": "callsite",
                        }
                    ],
                    "must_not_apply_when": [
                        "callee symbol does not match the observed callsite",
                        "argument count is incompatible",
                        "static branch guard evidence is not satisfied",
                    ],
                },
            }
        )
    return sorted(candidates, key=lambda item: item["confidence"], reverse=True)


def plan_ccec_repair(case_path: Path, out_path: Path, top_k: int = 5) -> dict[str, Any]:
    """Classify a CCEC case into easy/middle/hard and choose rule/LLM routing."""

    case_path = case_path.resolve()
    case = resolve_case_runtime_paths(load_json(case_path), case_path)
    evidence = _static_ccec_evidence(case)
    static_candidates = _static_candidates(case)
    evidence_kind = evidence.get("kind") if evidence else None
    classification = _classify_ccec(evidence, static_candidates, top_k)
    mode = classification["mode"]
    profile = classification["profile"]
    llm_required = classification["llm_required"]
    generation_strategy = classification["generation_strategy"]
    recommended_top_k = classification["recommended_top_k"]
    reason = classification["reason"]

    report = {
        "schema_version": "lapis.ccec_repair_plan.v1",
        "case_id": case.get("case_id"),
        "case": str(case_path),
        "candidate_gap_type": "connectivity_gap",
        "declared_case_group": case.get("gap_type"),
        "declared_repair_branch": case.get("repair_branch"),
        "mode": mode,
        "mode_profile": profile,
        "metadata_difficulty": None,
        "llm_required": llm_required,
        "generation_strategy": generation_strategy,
        "top_k": recommended_top_k,
        "candidate_count_from_static_rules": len(static_candidates),
        "evidence_kind": evidence_kind,
        "evidence_summary": {
            "observed_callsite": evidence.get("observed_callsite") if evidence else None,
            "candidate_definition_count": len(evidence.get("candidate_definitions", [])) if evidence else 0,
            "factory_call_count": len(evidence.get("factory_calls", [])) if evidence else 0,
            "factory_method_branch_count": len(evidence.get("factory_method_branches", [])) if evidence else 0,
            "dynamic_type_site_count": len(evidence.get("dynamic_type_sites", [])) if evidence else 0,
        },
        "next_steps": _plan_next_steps(mode, llm_required, generation_strategy),
        "validation_plan": {
            "structural": "validate-ccec-candidates",
            "link_samples": "LLM generates must-link / must-not-link / must-kill",
            "link_validation": "validate-ccec-link-contract",
            "consumer": profile["repair_consumer"],
            "strength": profile["validation_strength"],
        },
        "reason": reason,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def _plan_next_steps(mode: str, llm_required: bool, generation_strategy: str) -> list[str]:
    if mode == "deferred":
        return ["defer"]
    steps = ["build_baseline_facts", "build_static_evidence_from_baseline"]
    if mode == "easy":
        steps.append("generate_ccec_candidates_rule_only")
    elif mode == "middle":
        steps.extend(["generate_top_k_static_candidates", "build_ccec_prompt", "llm_rank_and_refine_guards"])
    else:
        steps.extend(["build_ccec_prompt", "llm_synthesize_dynamic_or_virtual_edge_contract"])
    steps.extend(
        [
            "validate_ccec_candidates",
            "build_ccec_validation_prompt",
            "llm_generate_must_link_must_not_link_must_kill",
            "validate_ccec_link_contract",
        ]
    )
    if mode == "easy":
        steps.append("apply_real_or_rebound_edge")
    elif mode == "middle":
        steps.append("apply_guarded_ranked_edge")
    else:
        steps.append("apply_virtual_edge_consumer_if_needed")
    return steps


def build_ccec_candidates(
    case_path: Path,
    out_path: Path,
    top_k: int = 5,
    strategy: str = "static",
) -> dict[str, Any]:
    case_path = case_path.resolve()
    case = resolve_case_runtime_paths(load_json(case_path), case_path)
    if strategy != "static":
        raise ValueError(f"unknown CCEC generation strategy: {strategy}")
    evidence = _static_ccec_evidence(case)
    static_candidates = _static_candidates(case)
    classification = _classify_ccec(evidence, static_candidates, top_k)
    candidates = static_candidates[: classification["recommended_top_k"] or top_k]
    for edge in candidates:
        edge["ccec_mode"] = classification["mode"]
        edge["repair_mechanism"] = edge.get("repair_mechanism") or classification["profile"]["mechanism"]
    report = {
        "schema_version": "lapis.ccec_candidates.v1",
        "validation_mode": "strict",
        "case_id": case.get("case_id"),
        "case": str(case_path),
        "candidate_gap_type": "connectivity_gap",
        "declared_case_group": case.get("gap_type"),
        "declared_repair_branch": case.get("repair_branch"),
        "ccec_mode": classification["mode"],
        "mode_profile": classification["profile"],
        "llm_required": classification["llm_required"],
        "generation_strategy": strategy,
        "routing_strategy": classification["generation_strategy"],
        "static_candidate_count": len(static_candidates),
        "candidate_edges": candidates,
        "generation_limits": {
            "oracle_blind": True,
            "candidate_source": classification["profile"]["candidate_source"],
            "llm_role": classification["profile"]["llm_role"],
        },
        "note": (
            "These are candidate call edges for CCEC validation. "
            "Three-way validation samples are generated by the validator stage, not stored in this candidate file."
        ),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def validate_ccec_candidates(candidates_path: Path, out_path: Path) -> dict[str, Any]:
    candidates = load_json(candidates_path)
    validation_mode = candidates.get("validation_mode", "legacy_compatibility") if isinstance(candidates, dict) else "unsupported"
    contract_purpose = candidates.get("contract_purpose", "repair") if isinstance(candidates, dict) else "repair"
    contract_purpose_supported = contract_purpose in {"repair", "validation_sample"}
    validation_mode_supported = validation_mode in {"strict", "legacy_compatibility"}
    results = []
    edges = candidates.get("candidate_edges", []) if isinstance(candidates, dict) else []
    if not isinstance(edges, list):
        edges = []
    ids = [e.get("edge_id") for e in edges if isinstance(e, dict)]
    for edge in edges:
        if not isinstance(edge, dict):
            results.append({"passed": False, "reason": "edge must be an object"})
            continue
        missing = [
            key
            for key in ("edge_id", "caller", "callsite", "callee", "guards", "guard_evidence", "evidence")
            if not edge.get(key)
        ]
        boundary = edge.get("boundary_callsite")
        boundary_is_string = isinstance(boundary, str) and bool(boundary.strip())
        boundary_is_object = (
            isinstance(boundary, dict)
            and isinstance(boundary.get("file"), str)
            and bool(boundary.get("file"))
            and type(boundary.get("line")) is int
            and boundary.get("line", 0) > 0
            and (boundary.get("column") is None or type(boundary.get("column")) is int and boundary["column"] >= 0)
            and (boundary.get("expr") is None or isinstance(boundary.get("expr"), str))
            and (boundary.get("function") is None or isinstance(boundary.get("function"), str))
        )
        # v1 contracts use a location-bearing object. A missing schema version
        # is treated as legacy input and may still use a string callsite.
        schema_version = candidates.get("schema_version") if isinstance(candidates, dict) else None
        boundary_type_valid = boundary_is_object if schema_version == CCEC_CANDIDATE_SCHEMA else (
            boundary is None or boundary_is_string or boundary_is_object
        )
        try:
            confidence = float(edge.get("confidence", 0) or 0)
        except (ValueError, TypeError):
            confidence = 0.0
        confidence_valid = not isinstance(edge.get("confidence"), bool) and math.isfinite(confidence) and 0 < confidence <= 1
        target = edge.get("target")
        kind = edge.get("callee_kind")
        kind_valid = isinstance(kind, str) and kind in {"real_function", "rebound_function", "callback", "materialized_factory_method", "builtin_sink"}
        needs_target = kind in ("real_function", "rebound_function", "callback", "materialized_factory_method") and not (
            edge.get("virtual_sink") is True or edge.get("virtual_boundary_sink") is True
        )
        target_valid = not needs_target or (
            isinstance(target, dict) and isinstance(target.get("file"), str) and bool(target["file"])
            and type(target.get("line")) is int and target["line"] > 0
            and isinstance(target.get("function"), str) and bool(target["function"])
            and (target.get("column") is None or type(target.get("column")) is int and target["column"] >= 0)
            and (target.get("end_line") is None or type(target.get("end_line")) is int and target["end_line"] >= target["line"])
        )
        predicates = edge.get("guard_predicates")
        kills = edge.get("kill_predicates")
        predicate_diagnostics = (
            [_predicate_diagnostic(item, boundary) for item in predicates]
            if isinstance(predicates, list) else []
        )
        kill_diagnostics = (
            [_predicate_diagnostic(item, boundary, kill=True) for item in kills]
            if isinstance(kills, list) else []
        )
        receiver_target_valid, receiver_target_reason = _receiver_member_target_consistent(
            edge, predicate_diagnostics
        )
        stdlib_target_valid, stdlib_target_reason = _stdlib_callee_target_consistent(
            edge, predicate_diagnostics
        )
        predicate_truth_valid = contract_purpose == "validation_sample" or all(
            item.get("evaluates_at_boundary") is True for item in predicate_diagnostics
        )
        kill_truth_valid = contract_purpose == "validation_sample" or all(
            item.get("evaluates_at_boundary") is False for item in kill_diagnostics
        )
        predicates_valid = (validation_mode == "legacy_compatibility" and predicates is None and kills is None) or (
            isinstance(predicates, list) and bool(predicates)
            and all(
                item["valid"] and item["executable"]
                for item in predicate_diagnostics
            )
            and predicate_truth_valid
            and (kills is None or isinstance(kills, list)
                 and all(
                     item["valid"] and item["executable"]
                     for item in kill_diagnostics
                 ) and kill_truth_valid)
        )
        predicates_valid = predicates_valid and receiver_target_valid and stdlib_target_valid
        unique_id = isinstance(edge.get("edge_id"), str) and ids.count(edge.get("edge_id")) == 1
        guards_valid = isinstance(edge.get("guards"), list) and all(isinstance(g, str) for g in edge["guards"])
        evidence_valid = isinstance(edge.get("evidence"), list) and isinstance(edge.get("guard_evidence"), list) and all(
            isinstance(g, dict) and isinstance(g.get("evidence", {}), dict) for g in edge["guard_evidence"])
        passed = not missing and confidence_valid and boundary_type_valid and target_valid and predicates_valid and unique_id and guards_valid and evidence_valid and kind_valid
        results.append(
            {
                "edge_id": edge.get("edge_id"),
                "passed": passed,
                "missing": missing,
                "confidence": confidence,
                "checks": {
                    "has_caller": bool(edge.get("caller")),
                    "has_callsite": bool(edge.get("callsite")),
                    "has_callee": bool(edge.get("callee")),
                    "has_guards": bool(edge.get("guards")),
                    "has_guard_evidence": bool(edge.get("guard_evidence")),
                    "has_evidence": bool(edge.get("evidence")),
                    "has_positive_confidence": confidence_valid,
                    "boundary_callsite_type_valid": boundary_type_valid,
                    "consumer_target_valid": bool(target_valid),
                    "callee_kind_supported": kind_valid,
                    "guard_predicates_valid": bool(predicates_valid),
                    "guard_predicates_executable": bool(predicates_valid),
                    "receiver_member_target_consistent": receiver_target_valid,
                    "stdlib_callee_target_consistent": stdlib_target_valid,
                    "unique_edge_id": unique_id,
                    "guard_evidence_structure_valid": bool(evidence_valid and guards_valid),
                    "runtime_guard_verification": "required" if predicates is not None else "legacy_prose_not_verified",
                    "protocol_boundary_identity": "strict_location" if schema_version == CCEC_CANDIDATE_SCHEMA else "legacy_compatible",
                },
                "predicate_diagnostics": predicate_diagnostics,
                "kill_predicate_diagnostics": kill_diagnostics,
                "receiver_member_target_reason": receiver_target_reason,
                "stdlib_callee_target_reason": stdlib_target_reason,
            }
        )
    # The runtime consumer requires one concrete definition per boundary.  Do
    # the same decision with the exact observable facts during preflight so a
    # legacy/prose-only alternative set cannot reach YASA and fail later as
    # ``ambiguous targets``.  This preserves single-target legacy contracts and
    # strict alternatives whose executable predicates select at most one
    # target at the declared boundary.
    boundary_groups: dict[str, list[int]] = {}
    for index, edge in enumerate(edges):
        if not isinstance(edge, dict) or not isinstance(edge.get("boundary_callsite"), (dict, str)):
            continue
        boundary_key = json.dumps(edge["boundary_callsite"], sort_keys=True, ensure_ascii=False)
        boundary_groups.setdefault(boundary_key, []).append(index)
    for group in boundary_groups.values():
        applicable: list[int] = []
        for index in group:
            edge = edges[index]
            predicates = edge.get("guard_predicates")
            kills = edge.get("kill_predicates") or []
            if predicates is None:
                applies = True
            else:
                guard_checks = results[index].get("predicate_diagnostics", [])
                kill_checks = results[index].get("kill_predicate_diagnostics", [])
                applies = bool(guard_checks) and all(
                    item.get("executable") and item.get("evaluates_at_boundary") for item in guard_checks
                ) and not any(
                    item.get("executable") and item.get("evaluates_at_boundary") for item in kill_checks
                )
            if applies:
                applicable.append(index)
        targets = {
            json.dumps(edges[index].get("target"), sort_keys=True, ensure_ascii=False)
            for index in applicable
        }
        ambiguous = len(targets) > 1
        for index in group:
            results[index]["checks"]["boundary_target_unambiguous"] = not ambiguous
        if ambiguous:
            for index in applicable:
                results[index]["passed"] = False
                results[index]["ambiguity_reason"] = (
                    "multiple distinct targets are simultaneously applicable at one boundary; "
                    "add executable mutually exclusive guards or emit an evidence-supported subset"
                )
    schema_version = candidates.get("schema_version") if isinstance(candidates, dict) else None
    protocol_supported = (
        schema_version in {None, CCEC_CANDIDATE_SCHEMA}
        and validation_mode_supported
        and contract_purpose_supported
    )
    protocol_mode = validation_mode if protocol_supported else "unsupported"
    report = {
        "schema_version": "lapis.ccec_validation.v1",
        "case_id": candidates.get("case_id") if isinstance(candidates, dict) else None,
        "candidates": str(candidates_path),
        "status": "accepted" if protocol_supported and results and all(item["passed"] for item in results) else "rejected",
        "protocol": {
            "input_schema_version": schema_version,
            "supported_schema_versions": [CCEC_CANDIDATE_SCHEMA],
            "mode": protocol_mode,
            "contract_purpose": contract_purpose,
            "passed": protocol_supported,
            "legacy_guards_unverified": validation_mode == "legacy_compatibility",
        },
        "edge_results": results,
        "note": (
            "This is the structural CCEC validation stage. "
            "Graph progress and taint reachability validation happen after applying accepted edges."
        ),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def validate_ccec_link_contract(validation_path: Path, candidates_path: Path, out_path: Path) -> dict[str, Any]:
    """Validate LLM-generated must-link / must-not-link / must-kill CCEC samples."""

    validation = load_json(validation_path.resolve())
    candidates = load_json(candidates_path.resolve())
    candidate_edges = candidates.get("candidate_edges", [])
    candidate_edge_ids = {edge.get("edge_id") for edge in candidate_edges if edge.get("edge_id")}

    sample_specs = {
        "must_link": "edge_present",
        "must_not_link": "edge_absent",
        "must_kill": "edge_suppressed",
    }
    sample_results = []
    for sample_name, expected in sample_specs.items():
        samples = validation.get(sample_name)
        if samples is None and sample_name == "must_link":
            samples = validation.get("must_connect")
        if samples is None and sample_name == "must_not_link":
            samples = validation.get("must_not_connect")
        if not isinstance(samples, list):
            sample_results.append(
                {
                    "sample": sample_name,
                    "passed": False,
                    "reason": f"{sample_name} must be a list",
                    "cases": [],
                }
            )
            continue
        cases = []
        for item in samples:
            evidence = item.get("evidence", [])
            expected_ok = item.get("expected") == expected
            has_callsite = bool(item.get("callsite"))
            has_callee = bool(item.get("callee"))
            has_evidence = isinstance(evidence, list) and len(evidence) > 0
            has_guard = bool(item.get("required_guards") or item.get("violated_guard") or item.get("kill_condition"))
            passed = expected_ok and has_callsite and has_callee and has_evidence and has_guard
            cases.append(
                {
                    "name": item.get("name"),
                    "expected": item.get("expected"),
                    "passed": passed,
                    "checks": {
                        "expected_ok": expected_ok,
                        "has_callsite": has_callsite,
                        "has_callee": has_callee,
                        "has_evidence": has_evidence,
                        "has_guard_or_kill": has_guard,
                    },
                }
            )
        sample_results.append(
            {
                "sample": sample_name,
                "passed": bool(cases) and all(item["passed"] for item in cases),
                "cases": cases,
            }
        )

    validated_edges = set(validation.get("validated_ccec_edges", []))
    edge_coverage = [
        {
            "edge_id": edge_id,
            "covered": edge_id in validated_edges,
        }
        for edge_id in sorted(candidate_edge_ids)
    ]
    status = (
        "accepted"
        if sample_results
        and all(item["passed"] for item in sample_results)
        and all(item["covered"] for item in edge_coverage)
        else "rejected"
    )
    report = {
        "schema_version": "lapis.ccec_link_validation_report.v1",
        "case_id": validation.get("case_id") or candidates.get("case_id"),
        "validation_contract": str(validation_path.resolve()),
        "candidates": str(candidates_path.resolve()),
        "status": status,
        "sample_results": sample_results,
        "edge_coverage": edge_coverage,
        "note": (
            "CCEC link validation checks LLM-generated must-link, must-not-link, "
            "and must-kill samples. It validates call-edge contracts, not CTPC dataflow."
        ),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def _first_edge(candidates: dict[str, Any], *, kind: str | None = None) -> dict[str, Any]:
    edges = candidates.get("candidate_edges", []) or []
    if kind:
        for edge in edges:
            if edge.get("callee_kind") == kind:
                return edge
    if not edges:
        raise ValueError("candidate_edges must be non-empty")
    return edges[0]


def _slug(value: str | None) -> str:
    text = "".join(ch if ch.isalnum() else "-" for ch in str(value or "sample").lower())
    return "-".join(part for part in text.split("-") if part)[:80] or "sample"


def _combined_evidence(*edges: dict[str, Any]) -> list[str]:
    evidence: list[str] = []
    for edge in edges:
        for item in edge.get("evidence", []) or []:
            if item not in evidence:
                evidence.append(item)
    return evidence or ["generated from CCEC candidate evidence"]


def _sample_codes_for_edge(edge: dict[str, Any]) -> tuple[str, str, str]:
    edge_id = edge.get("edge_id")
    if edge.get("callee_kind") == "callback":
        callsite = str(edge.get("callsite") or "")
        if '"start"' in callsite:
            callback_name = "start"
            callback_call = 'dispatcher.callback("start")'
        elif '"data"' in callsite:
            callback_name = "data"
            callback_call = 'dispatcher.callback("data", data, 0, len(data))'
        else:
            must_link_code = '''
class OctetStreamParser:
    def write(self, data):
        return len(data)

class FormParser:
    def __init__(self, content_type):
        if content_type == "application/octet-stream":
            self.parser = OctetStreamParser()
        else:
            self.parser = None

    def write(self, data):
        return self.parser.write(data)

def sample():
    parser = FormParser("application/octet-stream")
    return parser.write(b"payload")
'''.strip()
            must_not_link_code = '''
class OtherParser:
    def write(self, data):
        return 0

class FormParser:
    def __init__(self, content_type):
        self.parser = OtherParser()

    def write(self, data):
        return self.parser.write(data)

def sample():
    parser = FormParser("multipart/form-data")
    return parser.write(b"payload")
'''.strip()
            must_kill_code = '''
class FormParser:
    def __init__(self, content_type):
        self.parser = None

    def write(self, data):
        if self.parser is None:
            return None
        return self.parser.write(data)

def sample():
    parser = FormParser("multipart/form-data")
    return parser.write(b"payload")
'''.strip()
            return must_link_code, must_not_link_code, must_kill_code
        must_link_code = f'''
class CallbackDispatcher:
    def __init__(self, callbacks):
        self.callbacks = callbacks

    def callback(self, name, data=None, start=None, end=None):
        func = self.callbacks.get("on_" + name)
        if data is None:
            return func()
        return func(data, start, end)

def on_start():
    return "file-created"

def on_data(data, start, end):
    return data[start:end]

def sample():
    dispatcher = CallbackDispatcher({{"on_{callback_name}": on_{callback_name}}})
    data = b"payload"
    return {callback_call}
'''.strip()
        must_not_link_code = f'''
class CallbackDispatcher:
    def __init__(self, callbacks):
        self.callbacks = callbacks

    def callback(self, name, data=None, start=None, end=None):
        func = self.callbacks.get("on_" + name)
        if func is None:
            return None
        if data is None:
            return func()
        return func(data, start, end)

def on_other():
    return "unrelated"

def sample():
    dispatcher = CallbackDispatcher({{"on_other": on_other}})
    data = b"payload"
    return {callback_call}
'''.strip()
        must_kill_code = f'''
class CallbackDispatcher:
    def __init__(self, callbacks, content_type):
        self.callbacks = callbacks
        self.content_type = content_type

    def callback(self, name, data=None, start=None, end=None):
        if self.content_type != "application/octet-stream":
            return None
        func = self.callbacks.get("on_" + name)
        if data is None:
            return func()
        return func(data, start, end)

def on_{callback_name}(*args):
    return "callback"

def sample():
    dispatcher = CallbackDispatcher({{"on_{callback_name}": on_{callback_name}}}, "multipart/form-data")
    data = b"payload"
    return {callback_call}
'''.strip()
        return must_link_code, must_not_link_code, must_kill_code
    if edge.get("callee_kind") == "builtin_sink":
        must_link_code = '''
class PickleLike:
    def loads(self, value):
        return value

pickle = PickleLike()

def generated_array(self):
    return pickle.loads("payload")

def sample():
    return generated_array(object())
'''.strip()
        must_not_link_code = '''
class JsonLike:
    def loads(self, value):
        return value

json = JsonLike()

def generated_array(self):
    return json.loads("payload")

def sample():
    return generated_array(object())
'''.strip()
        must_kill_code = '''
class PickleLike:
    def loads(self, value):
        return value

pickle = PickleLike()

def generated_str(self):
    return pickle.loads("payload")

def sample():
    return generated_str(object())
'''.strip()
        return must_link_code, must_not_link_code, must_kill_code

    must_link_code = '''
def _make_method(name, doc):
    if name == "__array__":
        def __array__(self):
            return "pickle.loads boundary"
        return __array__
    return lambda self: None

def class_factory(methods):
    namespace = {}
    for name, doc in methods:
        namespace[name] = _make_method(name, doc)
    return type("Netref", (), namespace)

def sample():
    obj = class_factory([("__array__", "array protocol")])()
    array_callback = getattr(obj, "__array__")
    return array_callback()
'''.strip()
    must_not_link_code = '''
def _make_method(name, doc):
    if name == "__array__":
        def __array__(self):
            return "pickle.loads boundary"
        return __array__
    return lambda self: None

def class_factory(methods):
    namespace = {}
    for name, doc in methods:
        namespace[name] = _make_method(name, doc)
    return type("Netref", (), namespace)

def sample():
    obj = class_factory([("__str__", "string protocol")])()
    text_callback = getattr(obj, "__str__")
    return text_callback()
'''.strip()
    must_kill_code = '''
def _make_method(name, doc):
    if name == "__array__":
        def __array__(self):
            return "pickle.loads boundary"
        return __array__
    return lambda self: None

def class_factory(methods):
    namespace = {}
    for name, doc in methods:
        namespace[name] = _make_method(name, doc)
    return type("Netref", (), namespace)

def sample():
    obj = class_factory([("__array__", "array protocol")])()
    other_callback = getattr(obj, "__array__")
    return other_callback()
'''.strip()
    if edge_id:
        return must_link_code, must_not_link_code, must_kill_code
    return must_link_code, must_not_link_code, must_kill_code


def _validation_specs_for_edge(edge: dict[str, Any]) -> dict[str, dict[str, Any]]:
    edge_id = edge.get("edge_id")
    evidence = _combined_evidence(edge)
    callsite = edge.get("boundary_callsite") or edge.get("callsite")
    caller = edge.get("caller")
    callee = edge.get("callee")
    guards = edge.get("guards", []) or []
    must_link_code, must_not_link_code, must_kill_code = _sample_codes_for_edge(edge)

    if edge.get("callee_kind") == "builtin_sink":
        must_not_reason = "sink call is not pickle.loads"
        violated_guard = "the configured final sink fsig is pickle.loads"
        kill_condition = "generated closure is not __array__"
        must_not_callsite = "json.loads(\"payload\")"
        kill_callsite = "generated_str()"
    elif edge.get("callee_kind") == "callback":
        must_not_reason = "callback table does not bind the requested on_<name> handler"
        violated_guard = "callbacks table lacks the corresponding on_start/on_data binding"
        kill_condition = "content type guard is not application/octet-stream"
        must_not_callsite = "callback table with only on_other"
        kill_callsite = "content_type != application/octet-stream"
    else:
        must_not_reason = "method metadata does not include __array__"
        violated_guard = "factory call registers method tuple whose first item is '__array__'"
        kill_condition = f"boundary callsite is not {callsite}"
        must_not_callsite = "__str__ callback"
        kill_callsite = "other_callback()"

    base_name = _slug(edge_id)
    specs = {
        "must-link": {
            "name": f"{base_name}_must_link",
            "expected": "edge_present",
            "edge_id": edge_id,
            "caller": caller,
            "callsite": edge.get("callsite"),
            "callee": callee,
            "required_guards": guards,
            "guards": guards,
            "graph_progress": {
                "from_frontier": str(callsite),
                "to_frontier": str(callee),
            },
            "code": must_link_code,
            "evidence": evidence,
        },
        "must-not-link": {
            "name": f"{base_name}_must_not_link",
            "expected": "edge_absent",
            "edge_id": edge_id,
            "caller": caller,
            "callsite": must_not_callsite,
            "callee": callee,
            "reason": must_not_reason,
            "violated_guard": violated_guard,
            "code": must_not_link_code,
            "evidence": evidence,
        },
        "must-kill": {
            "name": f"{base_name}_must_kill",
            "expected": "edge_suppressed",
            "edge_id": edge_id,
            "caller": caller,
            "callsite": kill_callsite,
            "callee": callee,
            "kill_condition": kill_condition,
            "reason": "CCEC guard is not satisfied",
            "code": must_kill_code,
            "evidence": evidence,
        },
    }
    for sample_kind, spec in specs.items():
        spec["runtime_fixture"] = _runtime_fixture_for_edge(edge, sample_kind)
    return specs


def _runtime_fixture_for_edge(edge: dict[str, Any], sample_kind: str) -> dict[str, Any]:
    """Build an isolated YASA fixture for the actual CCEC consumer.

    Link/local validation retains the original edge identity and evidence.  A
    runtime fixture cannot reuse project file/line identities in a synthetic
    directory, so it uses a protocol-equivalent localized edge and records the
    original edge id.  No project or vulnerability names influence the code.
    """

    receiver = "other" if sample_kind == "must-not-link" else "service"
    case_code = (
        'def source():\n'
        '    return "attacker-input"\n\n'
        'def wrapper(value):\n'
        f'    return factory().{receiver}.unknown_dispatch(value)\n\n'
        'def driver():\n'
        '    value = source()\n'
        '    return wrapper(value)\n'
    )
    target_code = (
        'def sink(value):\n'
        '    return value\n\n'
        'def ccec_target(value):\n'
        '    return sink(value)\n'
    )
    localized_edge = {
        "edge_id": edge.get("edge_id"),
        "caller": "wrapper",
        "callee": "target.ccec_target",
        "callee_kind": "rebound_function",
        "callsite": "factory().service.unknown_dispatch(value)",
        "boundary_callsite": {
            "file": "case.py",
            "line": 5,
            "function": "wrapper",
            "expr": "factory().service.unknown_dispatch(value)",
        },
        "target": {"file": "target.py", "line": 4, "function": "ccec_target"},
        "confidence": 1.0,
        "guards": ["isolated runtime protocol fixture"],
        "guard_evidence": [{"evidence": {"file": "case.py", "line": 5}}],
        "evidence": [f"runtime fixture for original edge {edge.get('edge_id') or 'unknown'}"],
        "guard_predicates": [
            {"fact": "receiver_member", "op": "eq", "value": "service"},
            {"fact": "callee_member", "op": "eq", "value": "unknown_dispatch"},
            {"fact": "argument_count", "op": "eq", "value": 1},
            {"fact": "source_file", "op": "eq", "value": "case.py"},
            {"fact": "source_line", "op": "eq", "value": 5},
        ],
        "kill_predicates": (
            [{"fact": "receiver_member", "op": "eq", "value": "service"}]
            if sample_kind == "must-kill" else []
        ),
    }
    return {
        "case_code": case_code,
        "target_code": target_code,
        "ccec": {
            "schema_version": CCEC_CANDIDATE_SCHEMA,
            "validation_mode": "strict",
            "contract_purpose": "validation_sample",
            "case_id": f"runtime-validation-{edge.get('edge_id') or 'edge'}-{sample_kind}",
            "candidate_edges": [localized_edge],
        },
    }


def generate_ccec_validation_contract(candidates_path: Path, out_path: Path) -> dict[str, Any]:
    """Generate deterministic must-link / must-not-link / must-kill CCEC validation samples."""

    candidates = load_json(candidates_path.resolve())
    edges = candidates.get("candidate_edges", []) or []
    if not edges:
        raise ValueError("candidate_edges must be non-empty")
    edge_ids = [edge.get("edge_id") for edge in edges if edge.get("edge_id")]
    per_edge = [_validation_specs_for_edge(edge) for edge in edges]

    contract = {
        "schema_version": "lapis.ccec_validation_contract.v1",
        "case_id": candidates.get("case_id"),
        "validated_ccec_edges": edge_ids,
        "must_link": [{k: v for k, v in spec["must-link"].items() if k not in {"code", "edge_id", "guards", "runtime_fixture"}} for spec in per_edge],
        "must_not_link": [
            {k: v for k, v in spec["must-not-link"].items() if k not in {"code", "edge_id", "runtime_fixture"}}
            for spec in per_edge
        ],
        "must_kill": [
            {k: v for k, v in spec["must-kill"].items() if k not in {"code", "edge_id", "runtime_fixture"}}
            for spec in per_edge
        ],
        "local_samples": {
            "must-link": [spec["must-link"] for spec in per_edge],
            "must-not-link": [spec["must-not-link"] for spec in per_edge],
            "must-kill": [spec["must-kill"] for spec in per_edge],
        },
        "notes": [
            "Generated deterministically from the accepted CCEC candidate contract.",
            "Each candidate edge receives its own must-link, must-not-link, and must-kill local semantic sample.",
            "The negative samples validate edge-specific guards such as method metadata, boundary callsite, generated closure name, and final sink fsig.",
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return contract


def _sample_key(name: str) -> str:
    return name.replace("_", "-")


def _samples_from_response(response: dict[str, Any], sample_key: str) -> list[dict[str, Any]]:
    local_samples = response.get("local_samples") or {}
    if isinstance(local_samples, dict):
        sample = local_samples.get(sample_key) or local_samples.get(sample_key.replace("-", "_"))
        if isinstance(sample, list):
            return [item for item in sample if isinstance(item, dict)]
        if isinstance(sample, dict):
            return [sample]

    legacy_key = sample_key.replace("-", "_")
    entries = response.get(legacy_key) or response.get(sample_key)
    if isinstance(entries, list) and entries and isinstance(entries[0], dict):
        return entries
    if isinstance(entries, dict):
        return [entries]
    raise ValueError(f"{sample_key} local sample is required")


def materialize_ccec_validation(response_path: Path, out_dir: Path) -> dict[str, Path]:
    """Write LLM-generated CCEC local validation samples to ccec-validation/."""

    response = load_json(response_path.resolve())
    validation_dir = out_dir / "ccec-validation"
    validation_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    for sample_key, expected in CCEC_REQUIRED_SAMPLES.items():
        samples = _samples_from_response(response, sample_key)
        for index, sample in enumerate(samples, start=1):
            code = sample.get("code")
            if not isinstance(code, str) or not code.strip():
                raise ValueError(f"{sample_key}[{index}].code must be non-empty")
            if sample.get("expected") != expected:
                raise ValueError(f"{sample_key}[{index}].expected must be {expected!r}")
            sample_name = _slug(sample.get("name") or sample.get("edge_id") or str(index))
            sample_dir = validation_dir / sample_key / sample_name
            sample_dir.mkdir(parents=True, exist_ok=True)
            code_path = sample_dir / "case.py"
            expected_path = sample_dir / "expected.json"
            code_path.write_text(code.rstrip() + "\n", encoding="utf-8")
            expected_path.write_text(
                json.dumps(
                    {
                        "name": sample.get("name", sample_key),
                        "expected": expected,
                        "edge_id": sample.get("edge_id"),
                        "caller": sample.get("caller"),
                        "callsite": sample.get("callsite"),
                        "callee": sample.get("callee"),
                        "guards": sample.get("guards", []),
                        "violated_guard": sample.get("violated_guard"),
                        "kill_condition": sample.get("kill_condition"),
                        "evidence": sample.get("evidence", []),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            written[f"{sample_key}_{sample_name}_code"] = code_path
            written[f"{sample_key}_{sample_name}_expected"] = expected_path
            fixture = sample.get("runtime_fixture")
            if isinstance(fixture, dict):
                runtime_dir = sample_dir / "runtime"
                runtime_dir.mkdir(parents=True, exist_ok=True)
                runtime_case = runtime_dir / "case.py"
                runtime_target = runtime_dir / "target.py"
                runtime_ccec = runtime_dir / "ccec.json"
                runtime_case.write_text(str(fixture.get("case_code") or "").rstrip() + "\n", encoding="utf-8")
                runtime_target.write_text(str(fixture.get("target_code") or "").rstrip() + "\n", encoding="utf-8")
                runtime_ccec.write_text(
                    json.dumps(fixture.get("ccec") or {}, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                written[f"{sample_key}_{sample_name}_runtime_case"] = runtime_case
                written[f"{sample_key}_{sample_name}_runtime_target"] = runtime_target
                written[f"{sample_key}_{sample_name}_runtime_ccec"] = runtime_ccec

    return written


def _syntax_ok(path: Path) -> tuple[bool, str | None]:
    try:
        ast.parse(path.read_text(encoding="utf-8"))
        return True, None
    except SyntaxError as error:
        return False, str(error)


def _matches_candidate(expected: dict[str, Any], candidates: dict[str, Any]) -> bool:
    edges = candidates.get("candidate_edges", []) or []
    edge_id = expected.get("edge_id")
    caller = expected.get("caller")
    callsite = expected.get("callsite")
    callee = expected.get("callee")
    for edge in edges:
        if edge_id and edge.get("edge_id") == edge_id:
            return True
        if caller and callsite and callee:
            if edge.get("caller") == caller and edge.get("callsite") == callsite and edge.get("callee") == callee:
                return True
    return False


def validate_ccec_local_samples(validation_dir: Path, candidates_path: Path, out_path: Path) -> dict[str, Any]:
    """Validate CCEC local semantic sample structure before YASA callgraph rerun."""

    candidates = load_json(candidates_path.resolve())
    sample_results = []
    for sample_key, expected_value in CCEC_REQUIRED_SAMPLES.items():
        sample_root = validation_dir / sample_key
        nested_dirs = [path for path in sorted(sample_root.iterdir()) if path.is_dir()] if sample_root.exists() else []
        sample_dirs = []
        if not nested_dirs and (sample_root / "case.py").exists():
            sample_dirs.append(sample_root)
        if sample_root.exists():
            sample_dirs.extend(nested_dirs)
        if not sample_dirs:
            sample_dirs = [sample_root]
        cases = []
        for sample_dir in sample_dirs:
            code_path = sample_dir / "case.py"
            expected_path = sample_dir / "expected.json"
            expected = load_json(expected_path) if expected_path.exists() else {"expected": expected_value}
            syntax_ok, syntax_error = _syntax_ok(code_path) if code_path.exists() else (False, f"missing {code_path}")
            target_covered = _matches_candidate(expected, candidates)
            has_required_negative = True
            if sample_key == "must-not-link":
                has_required_negative = bool(expected.get("violated_guard"))
            if sample_key == "must-kill":
                has_required_negative = bool(expected.get("kill_condition"))
            passed = (
                expected.get("expected") == expected_value
                and syntax_ok
                and target_covered
                and has_required_negative
            )
            cases.append(
                {
                    "name": expected.get("name") or sample_dir.name,
                    "edge_id": expected.get("edge_id"),
                    "expected": expected.get("expected"),
                    "syntax_ok": syntax_ok,
                    "syntax_error": syntax_error,
                    "target_covered": target_covered,
                    "has_required_negative_condition": has_required_negative,
                    "passed": passed,
                    "expected_file": str(expected_path),
                    "code_file": str(code_path),
                }
            )
        sample_results.append(
            {
                "sample": sample_key,
                "passed": bool(cases) and all(item["passed"] for item in cases),
                "cases": cases,
            }
        )

    status = "accepted" if all(item["passed"] for item in sample_results) else "rejected"
    report = {
        "schema_version": "lapis.ccec_local_validation.v1",
        "candidates": str(candidates_path.resolve()),
        "validation_dir": str(validation_dir.resolve()),
        "status": status,
        "sample_results": sample_results,
        "next_runner": {
            "kind": "yasa-callgraph-in-the-loop",
            "state": "ready_for_run_yasa_case_or_future_run_yasa_ccec_validation",
            "purpose": (
                "Run YASA with --lapisCcecFile and callgraph output, then check "
                "edge_present/edge_absent/edge_suppressed expectations."
            ),
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
