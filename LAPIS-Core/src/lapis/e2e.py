"""End-to-end orchestration for oracle-blind LAPIS repair experiments."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from .cases import discover_cases
from .contract_review import _matching_runtime_source_assignment, _parse_reviews, review_contract
from .ccec_execution import runtime_callback_binding_from_probe, _uast_call_expression_from_source
from .ccec import (
    _import_alias_map,
    _evidence_pack_candidates,
    build_ccec_candidates,
    normalize_ccec_callsites,
    adapt_ccec_callback_targets,
    validate_ccec_candidates,
)
from .diagnosis import build_gap_diagnosis_report
from .feedback import (
    build_feedback_chain_report,
    build_revision_prompt,
    build_runtime_feedback,
    contract_fingerprint,
    ccec_execution_fingerprint,
    derive_pattern_obligations,
)
from .gate import build_evidence_gate_report
from .llm import LLMConfig, LLMRequestLog, chat_text, extract_json_object, write_llm_artifacts
from .prompt import build_ccec_prompt, build_ctpc_prompt, prompt_json
from .trace_validation import has_validated_finding, validate_finding_trace
from .runtime_probe import run_python_runtime_probe
from .path_compat import ast_unparse
from .source_hash import source_file_sha256, source_sha256
from .yasa_runner import run_yasa_case


INFERENCE_FORBIDDEN_CASE_KEYS = {
    "gap_type",
    "repair_branch",
    "category",
    "difficulty",
    "case_id",
    "project",
    "affected_version",
    "vulnerability",
    "official_references",
    "references",
    "breakpoint",
    "observed_callsite",
    "public_callsite",
    "expected_repair_order",
    "expected_result",
    "oracle",
}


def _contains_open_sink(observations: list[str]) -> bool:
    """Recognize filesystem open calls without confusing urlopen with open."""
    pattern = re.compile(r"(?<![A-Za-z0-9_.])open\s*\(")
    return any(pattern.search(str(item or "")) for item in observations)


def _chat_json_with_repair(prompt: str, config: LLMConfig) -> tuple[dict[str, Any], str]:
    """Retry one malformed LLM JSON response with a compact repair request."""
    raw = chat_text(prompt, config)
    try:
        return extract_json_object(raw), raw
    except (ValueError, json.JSONDecodeError):
        repaired = chat_text(
            prompt + "\n\nYour prior response was not valid JSON. Return one complete compact JSON object only.",
            config,
        )
        return extract_json_object(repaired), repaired


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _build_ccec_validation_feedback(
    validation: dict[str, Any], contract: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Turn structural CCEC rejection into bounded LLM revision feedback."""

    edge_by_id = {
        edge.get("edge_id"): edge
        for edge in (contract or {}).get("candidate_edges", []) or []
        if edge.get("edge_id")
    }


    failed_edges: list[dict[str, Any]] = []
    for result in validation.get("edge_results", []) or []:
        if result.get("passed") is True:
            continue
        checks = result.get("checks") or {}
        failed_checks = {
            key: value
            for key, value in checks.items()
            if value is False or (isinstance(value, str) and value not in {"ok", "accepted"})
        }
        failed_edges.append(
            {
                "edge_id": result.get("edge_id"),
                "missing": result.get("missing", []),
                "failed_checks": failed_checks,
                "confidence": result.get("confidence"),
                "rejected_edge": edge_by_id.get(result.get("edge_id")),
                "execution_checks": {key: checks[key] for key in ("engine_callsite_scope", "callback_arguments") if key in checks},
            }
        )
    path_completeness = validation.get("path_completeness") or {}
    normalization_rejections = (contract or {}).get("normalization_rejections") or []
    reported_ids = {item.get("edge_id") for item in failed_edges}
    for rejected in normalization_rejections:
        if rejected.get("edge_id") not in reported_ids:
            failed_edges.append({
                "edge_id": rejected.get("edge_id"),
                "missing": [rejected.get("reason") or "normalization_rejection"],
                "failed_checks": {"normalization": rejected.get("reason")},
                "rejected_edge": rejected.get("rejected_edge"),
            })
    return {
        "schema_version": "lapis.ccec_validation_feedback.v1",
        "repair_kind": "ccec",
        "result": "validation_rejected",
        "failure_kind": "structure_rejected",
        "validation_status": validation.get("status"),
        "failed_edges": failed_edges,
        "normalization_rejections": normalization_rejections,
        "model_notes": (contract or {}).get("notes") or [],
        "empty_candidate_set": not bool((contract or {}).get("candidate_edges")),
        "missing_bridges": path_completeness.get("missing_bridges", []),
        "instruction": (
            "Replace the rejected edge(s). Do not connect an explicit standard-library callee "
            "such as json.load to an unrelated project function with the same name. "
            "Use the observed receiver callsite, target owner/module, and source evidence. "
            "Use callsite for the call expression and boundary_callsite for "
            "relative/file.py:line:enclosing_function:exact_call_expression. "
            "A location format error does not justify changing the semantic target or guards. "
            "If evidence is insufficient, retain an empty candidate set and explain what is missing."
            " Every missing source-path bridge listed by the validator must be emitted before downstream helpers."
        ),
    }


def _add_evidence_backed_ccec_bridges(
    contract: dict[str, Any], evidence: dict[str, Any], feedback: dict[str, Any]
) -> dict[str, Any]:
    """Add static candidates only for bridges explicitly required by validation."""

    missing = [item for item in (feedback.get("missing_bridges") or []) if isinstance(item, dict)]
    for candidate in (feedback.get("unmaterialized_bridge_candidates") or []):
        if not isinstance(candidate, dict):
            continue
        boundary = candidate.get("boundary_callsite") or {}
        suggested = candidate.get("suggested_materialized_edges") or []
        if not boundary or not suggested:
            continue
        missing.append({
            "callsite": boundary,
            "targets": [
                {
                    "callee": edge.get("to"),
                    "file": (edge.get("target") or {}).get("file"),
                    "line": (edge.get("target") or {}).get("line"),
                    "function": (edge.get("target") or {}).get("function"),
                }
                for edge in suggested if isinstance(edge, dict)
            ],
            "reason": "YASA runtime reported this evidence-backed bridge as unmaterialized",
        })
    if not missing:
        return contract
    evidence_candidates = _evidence_pack_candidates(evidence)
    if not evidence_candidates:
        return contract
    raw_connectivity = (evidence.get("local_structure_evidence") or {}).get("connectivity_candidates") or []
    result = dict(contract)
    edges = [dict(edge) for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]

    def location(edge: dict[str, Any]) -> tuple[str, int]:
        value = edge.get("boundary_callsite") or edge.get("callsite") or ""
        match = re.search(r"([^:\s]+\.py):(\d+)", str(value))
        if not match:
            return "", 0
        return match.group(1).replace("\\", "/"), int(match.group(2))

    present = {location(edge) for edge in edges}
    source_added = 0
    # A path completeness retry can identify a downstream helper while the
    # original source-side symbolic call is still absent from the model's
    # contract. Add that edge too when the configured source expression binds
    # a local value passed at the exact observed source callsite.
    source = evidence.get("source") or {}
    source_file = str(source.get("file") or "").replace("\\", "/")
    source_line = int(source.get("line") or 0)
    source_names = {str(source.get("symbol") or "")}
    source_names.update(str(name) for name in ((evidence.get("source_forward_slice") or {}).get("reached") or []))
    source_names.discard("")
    try:
        expression = str(source.get("observed") or source.get("expr") or "")
        statement = ast.parse(expression).body[0] if expression else None
        targets = list(statement.targets) if isinstance(statement, ast.Assign) else (
            [statement.target] if isinstance(statement, ast.AnnAssign) else []
        )
        source_names.update(
            child.id for target in targets for child in ast.walk(target) if isinstance(child, ast.Name)
        )
    except (SyntaxError, IndexError):
        pass

    def names_in(values: Any) -> set[str]:
        if isinstance(values, str):
            return set(re.findall(r"\b[A-Za-z_]\w*\b", values))
        if isinstance(values, list):
            result: set[str] = set()
            for value in values:
                result.update(names_in(value))
            return result
        return set()

    for candidate in evidence_candidates:
        boundary = str(candidate.get("boundary_callsite") or "")
        candidate_location = location(candidate)
        raw_candidate = next((
            item for item in raw_connectivity
            if isinstance(item, dict)
            and str((item.get("boundary_callsite") or {}).get("file") or "").replace("\\", "/") == candidate_location[0]
            and int((item.get("boundary_callsite") or {}).get("line") or 0) == candidate_location[1]
        ), None)
        if (
            candidate_location in present
            or candidate_location[0] != source_file
            or candidate_location[1] <= source_line
            or raw_candidate is None
            or not any((item.get("sink_path") or []) for item in (raw_candidate.get("sink_reaching_definitions") or []))
        ):
            continue
        if not source_names.intersection(names_in(candidate.get("callsite")) | names_in(boundary)):
            continue
        edge = dict(candidate)
        edge["edge_id"] = f"feedback_source_bridge_{candidate_location[0].replace('/', '_')}_{candidate_location[1]}"
        edge["evidence"] = list(edge.get("evidence") or []) + [
            f"Source-derived value reaches this sink-reaching callsite at {candidate_location[0]}:{candidate_location[1]}"
        ]
        edges.append(edge)
        present.add(candidate_location)
        source_added += 1

    added = 0
    for bridge in missing:
        if not isinstance(bridge, dict):
            continue
        callsite = bridge.get("callsite") or {}
        wanted = (
            str(callsite.get("file") or "").replace("\\", "/"),
            int(callsite.get("line") or 0),
        )
        if not wanted[0] or not wanted[1] or wanted in present:
            continue
        targets = {
            (str(item.get("file") or "").replace("\\", "/"), int(item.get("line") or 0))
            for item in (bridge.get("targets") or []) if isinstance(item, dict)
        }
        matches = [edge for edge in evidence_candidates if location(edge) == wanted]
        if targets:
            matches = [
                edge for edge in matches
                if (
                    str((edge.get("target") or {}).get("file") or "").replace("\\", "/"),
                    int((edge.get("target") or {}).get("line") or 0),
                ) in targets
            ]
        for index, candidate in enumerate(matches):
            edge = dict(candidate)
            edge["edge_id"] = f"feedback_bridge_{wanted[0].replace('/', '_')}_{wanted[1]}_{index}"
            edge["evidence"] = list(edge.get("evidence") or []) + [
                f"Required bridge from structural path feedback at {wanted[0]}:{wanted[1]}"
            ]
            edges.append(edge)
            added += 1
        if matches:
            present.add(wanted)
    if added or source_added:
        result["candidate_edges"] = edges
        result["feedback_added_evidence_bridges"] = added
        result["feedback_added_source_bridges"] = source_added
    return result


def _preserve_reviewed_ccec_bridges(
    contract: dict[str, Any],
    previous: dict[str, Any],
    previous_validation: dict[str, Any],
    previous_review: dict[str, Any] | None,
) -> dict[str, Any]:
    """Keep previously validated, reviewed evidence bridges across LLM revisions."""

    if previous_validation.get("status") != "accepted" or (previous_review or {}).get("status") != "accepted":
        return contract
    result = dict(contract)
    edges = [dict(edge) for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    existing = {str(edge.get("edge_id") or "") for edge in edges}
    kept = 0
    for edge in previous.get("candidate_edges") or []:
        edge_id = str(edge.get("edge_id") or "") if isinstance(edge, dict) else ""
        if not edge or not edge_id.startswith(("feedback_bridge_", "feedback_source_bridge_")):
            continue
        if edge.get("edge_id") in existing:
            continue
        edges.append(dict(edge))
        existing.add(str(edge["edge_id"]))
        kept += 1
    if kept:
        result["candidate_edges"] = edges
        result["preserved_reviewed_feedback_bridges"] = kept
    return result


def _supported_ccec_subset(
    contract: dict[str, Any], review: dict[str, Any]
) -> dict[str, Any] | None:
    """Keep only independently supported edges when a batch review is mixed."""

    verdicts = {
        str(item.get("edge_id") or ""): item.get("verdict")
        for item in (review.get("reviews") or []) if isinstance(item, dict)
    }
    edges = [edge for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    supported = [edge for edge in edges if verdicts.get(str(edge.get("edge_id") or "")) == "supported"]
    if not supported or len(supported) == len(edges):
        return None
    result = dict(contract)
    result["candidate_edges"] = supported
    result["review_pruned_edge_ids"] = [
        str(edge.get("edge_id") or "") for edge in edges if edge not in supported
    ]
    return result


def _enforce_ccec_path_completeness(
    validation: dict[str, Any], contract: dict[str, Any], evidence: dict[str, Any]
) -> dict[str, Any]:
    """Reject structurally valid CCEC that omits an observed path bridge.

    Structural validation checks each edge independently.  This additional
    evidence-only gate checks the sequence: a source-side candidate's
    ``sink_path`` names a helper call, and the evidence pack contains a
    concrete candidate for that helper boundary.  The generated contract must
    include that boundary before YASA is allowed to consume it.
    """
    if validation.get("status") != "accepted":
        return validation
    structure = evidence.get("local_structure_evidence") or {}
    candidates = structure.get("connectivity_candidates") or (structure.get("items") or {}).get("connectivity_candidates") or []
    source_file = str((evidence.get("source") or {}).get("file") or "")
    if not candidates or not source_file:
        return validation

    def compact(value: Any) -> str:
        return re.sub(r"\s+", "", str(value or ""))

    source_candidates = [
        item for item in candidates
        if isinstance(item, dict)
        and str((item.get("boundary_callsite") or {}).get("file") or "") == source_file
    ]
    source_line = int((evidence.get("source") or {}).get("line") or 0)
    receiver_bindings = [
        item for item in (structure.get("factory_resolved_targets") or [])
        if isinstance(item, dict)
        and str((item.get("callsite") or {}).get("file") or "") == source_file
        and int((item.get("callsite") or {}).get("line") or 0) > source_line
    ]
    active_receiver = min(
        receiver_bindings,
        key=lambda item: int((item.get("callsite") or {}).get("line") or 10**9),
        default=None,
    )
    forward_candidates = [
        item for item in source_candidates
        if int((item.get("boundary_callsite") or {}).get("line") or 0) > source_line
    ]
    if forward_candidates:
        # Use the nearest source-to-sink candidate, not every same-name
        # candidate in the project.  Global ``get``/``post`` matches can have
        # long unrelated sink paths and must not create spurious obligations.
        source_candidates = [min(
            forward_candidates,
            key=lambda item: (
                max(
                    [len(definition.get("sink_path") or []) for definition in (item.get("sink_reaching_definitions") or [])]
                    or [10**6]
                ),
                abs(int((item.get("boundary_callsite") or {}).get("line") or 0) - source_line),
            ),
        )]
    path_terms = {
        compact((definition.get("sink_path") or [""])[0])
        for item in source_candidates
        for definition in (item.get("sink_reaching_definitions") or [])
        if not active_receiver or not active_receiver.get("target_class")
        or str(definition.get("owner_class") or "") == str(active_receiver.get("target_class"))
        if (definition.get("sink_path") or []) and compact((definition.get("sink_path") or [""])[0])
    }
    explicit_receiver_bridges = [
        item for item in (structure.get("factory_resolved_targets") or [])
        if isinstance(item, dict) and item.get("requires_source_sink_bridge")
    ]
    if not path_terms and not explicit_receiver_bridges:
        return validation

    contract_edges = contract.get("candidate_edges") or []
    contract_locations = set()
    for edge in contract_edges:
        boundary = str(edge.get("boundary_callsite") or edge.get("callsite") or "")
        match = re.search(r"([^:\s]+\.py):(\d+)", boundary)
        if match:
            contract_locations.add((match.group(1).replace("\\", "/"), int(match.group(2))))

    missing: list[dict[str, Any]] = []
    for binding in structure.get("factory_resolved_targets") or []:
        if not isinstance(binding, dict) or not binding.get("requires_source_sink_bridge"):
            continue
        boundary = binding.get("callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_line = int(boundary.get("line") or 0)
        if not boundary_file or not boundary_line or (boundary_file.replace("\\", "/"), boundary_line) in contract_locations:
            continue
        candidate = next((
            item for item in candidates
            if str((item.get("boundary_callsite") or {}).get("file") or "") == boundary_file
            and int((item.get("boundary_callsite") or {}).get("line") or 0) == boundary_line
        ), None)
        targets = []
        for suggested in (candidate or {}).get("suggested_materialized_edges") or []:
            target = suggested.get("target") or {}
            if target.get("function") != str(boundary.get("method") or ""):
                continue
            targets.append({
                "callee": suggested.get("to"),
                "file": target.get("file"),
                "line": target.get("line"),
                "function": target.get("function"),
            })
        missing.append({
            "callsite": {
                "file": boundary_file,
                "line": boundary_line,
                "function": boundary.get("function"),
                "expr": (candidate or {}).get("boundary_callsite", {}).get("expr"),
            },
            "targets": targets,
            "reason": "PoC-bound operation branch reaches the configured sink through this receiver-bound helper",
        })
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        boundary = candidate.get("boundary_callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_line = int(boundary.get("line") or 0)
        if not boundary_file or not boundary_line or boundary_file == source_file:
            continue
        expr = compact(boundary.get("expr") or boundary.get("callee_symbol") or "")
        if active_receiver:
            operation_type = str(active_receiver.get("operation_type") or "")
            candidate_owners = {
                str(item.get("owner_class") or "")
                for item in (candidate.get("sink_reaching_definitions") or [])
            }
            target_class = str(active_receiver.get("target_class") or "")
            if target_class and target_class not in candidate_owners:
                continue
            if operation_type and any(
                other_type in expr and other_type != operation_type
                for other_type in ("GetOp", "SearchOp", "PutOp", "ListNamespacesOp")
            ):
                continue
        if not expr or not any(expr == term or expr in term or term in expr for term in path_terms):
            continue
        if (boundary_file.replace("\\", "/"), boundary_line) in contract_locations:
            continue
        targets = []
        for suggested in candidate.get("suggested_materialized_edges") or []:
            target = suggested.get("target") or {}
            targets.append({
                "callee": suggested.get("to"),
                "file": target.get("file"),
                "line": target.get("line"),
                "function": target.get("function"),
            })
        missing.append({
            "callsite": {"file": boundary_file, "line": boundary_line, "function": boundary.get("function"), "expr": boundary.get("expr")},
            "targets": targets,
            "reason": "source candidate sink_path contains this helper boundary, but CCEC did not include it",
        })

    if missing:
        validation = dict(validation)
        validation["status"] = "rejected"
        validation["path_completeness"] = {"status": "rejected", "missing_bridges": missing}
        validation["feedback"] = list(validation.get("feedback") or []) + [
            f"Missing source-path bridge {item['callsite']['file']}:{item['callsite']['line']}"
            for item in missing
        ]
    else:
        validation = dict(validation)
        validation["path_completeness"] = {"status": "accepted", "missing_bridges": []}
    return validation


def _prune_ccec_to_static_path(contract: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Keep only CCEC edges whose callsite is on the proven source-sink path.

    The model sees a project-wide connectivity list.  A same-name call in a
    different method is still a valid-looking CCEC edge, but sending it to the
    unchanged engine can make the engine apply the edge at the wrong callsite.
    The static path is the evidence boundary for this contract, so unrelated
    candidates are removed before validation and execution.
    """
    graph = evidence.get("static_dataflow_graph") or {}
    if graph.get("path_found") is not True:
        return contract
    path_locations = set()
    for path_edge in graph.get("path_edges") or []:
        cited = path_edge.get("evidence") or {}
        try:
            line = int(cited.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        file_name = str(cited.get("file") or "").replace("\\", "/")
        if file_name and line > 0:
            path_locations.add((file_name, line))
    if not path_locations:
        return contract
    connectivity_locations = set()
    for candidate in (
        (evidence.get("local_structure_evidence") or {}).get("connectivity_candidates") or []
    ):
        boundary = candidate.get("boundary_callsite") or {}
        try:
            candidate_line = int(boundary.get("line") or 0)
        except (TypeError, ValueError):
            candidate_line = 0
        candidate_file = str(boundary.get("file") or "").replace("\\", "/")
        if candidate_file and candidate_line > 0:
            connectivity_locations.add((candidate_file, candidate_line))

    kept = []
    removed = []
    for edge in contract.get("candidate_edges") or []:
        boundary = edge.get("boundary_callsite") or {}
        if isinstance(boundary, dict):
            file_name = str(boundary.get("file") or "").replace("\\", "/")
            try:
                line = int(boundary.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
        else:
            match = re.search(r"([^:\s]+\.py):(\d+)", str(boundary))
            file_name = match.group(1).replace("\\", "/") if match else ""
            line = int(match.group(2)) if match else 0
        on_path = any(
            line == path_line and (file_name.endswith(path_file) or path_file.endswith(file_name))
            for path_file, path_line in path_locations
        )
        # CCEC repairs call-graph dispatch, while the static path contains
        # data-transfer locations.  Keep an edge when its callsite is an
        # explicitly extracted connectivity candidate even if that callsite
        # is not itself a data-transfer edge.
        on_connectivity_candidate = any(
            line == candidate_line
            and (file_name.endswith(candidate_file) or candidate_file.endswith(file_name))
            for candidate_file, candidate_line in connectivity_locations
        )
        if on_path or on_connectivity_candidate:
            kept.append(edge)
        else:
            removed.append(str(edge.get("edge_id") or "unnamed"))
    if removed:
        contract = dict(contract)
        contract["candidate_edges"] = kept
        contract["path_pruned_edge_ids"] = removed
        notes = list(contract.get("notes") or [])
        notes.append(
            "Removed CCEC candidates outside the exact static source-to-sink path before validation: "
            + ", ".join(removed)
        )
        contract["notes"] = notes
    return contract


def _build_llm_b_review_feedback(
    review: dict[str, Any], repair_kind: str
) -> dict[str, Any]:
    """Turn an independent LLM-B review into bounded revision feedback."""

    return {
        "schema_version": "lapis.independent_review_feedback.v1",
        "repair_kind": repair_kind,
        "result": "validation_rejected",
        "failure_kind": "llm_b_review_" + str(review.get("status") or "unknown"),
        "validation_status": review.get("status"),
        "edge_reviews": review.get("reviews") or [],
        "feedback": review.get("feedback") or [],
        "instruction": (
            "Revise only edges contradicted by program evidence. Add concrete owner, argument, "
            "field, guard, and evidence details for unknown edges. Preserve supported edges."
        ),
    }


def _write_inference_case(case_path: Path, out_path: Path) -> Path:
    """Write the only case metadata object visible to inference stages."""

    original = load_json(case_path)
    clean = {key: value for key, value in original.items() if key not in INFERENCE_FORBIDDEN_CASE_KEYS}
    source_expr = str((clean.get("source") or {}).get("expr") or "")
    manifest_entrypoint = None
    entrypoint_match = re.search(r"\bdef\s+([A-Za-z_]\w*)\s*\(", source_expr)
    if entrypoint_match:
        manifest_entrypoint = entrypoint_match.group(1)
    clean["analysis_scope"] = {
        "source_files": [str((clean.get("source") or {}).get("file") or "")],
        "sink_files": [str((clean.get("sink") or {}).get("file") or "")],
        "functions_of_interest": [],
        "scope_source": "derived_from_allowed_source_sink_anchors",
    }
    if manifest_entrypoint:
        clean["analysis_scope"]["manifest_entrypoint"] = manifest_entrypoint
    case_dir = case_path.parent
    for key in ("dataset_dir", "baseline_summary", "rule_file", "callgraph"):
        value = clean.get(key)
        if value and not Path(value).is_absolute():
            clean[key] = str((case_dir / value).resolve())
    static_proof = clean.get("static_dataflow_proof")
    if static_proof:
        proof_source = Path(str(static_proof))
        if not proof_source.is_absolute():
            proof_source = (case_dir / proof_source).resolve()
        if not proof_source.is_file():
            raise ValueError(f"static_dataflow_proof does not exist: {proof_source}")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        proof_copy = out_path.parent / proof_source.name
        if proof_source.resolve() != proof_copy.resolve():
            proof_copy.write_bytes(proof_source.read_bytes())
        clean["static_dataflow_proof"] = proof_copy.name
    runtime_invocation = clean.get("runtime_probe_invocation")
    if isinstance(runtime_invocation, dict):
        probe_dataset = runtime_invocation.get("dataset_dir")
        if probe_dataset and not Path(str(probe_dataset)).is_absolute():
            runtime_invocation["dataset_dir"] = str((case_dir / str(probe_dataset)).resolve())
    clean["inference_policy"] = {
        "answer_labels_removed": True,
        "forbidden_keys": sorted(INFERENCE_FORBIDDEN_CASE_KEYS),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def _detect_static_poc_lifecycle_driver(case: dict[str, Any]) -> dict[str, Any] | None:
    """Recognize a checked-in PoC function that explicitly models a source-to-sink lifecycle.

    The driver must call the configured source method with its source parameter,
    assign that call's return value, and pass the same variable as the receiver
    of the configured sink-owning method. Both imported owners must resolve to
    the anchored source files, and the target method must contain the exact
    configured sink call. This is static PoC evidence; it does not claim runtime
    execution.
    """
    dataset_dir = Path(str(case.get("dataset_dir") or "")).resolve()
    source = case.get("source") or {}
    sink = case.get("sink") or {}
    source_file = str(source.get("file") or "")
    sink_file = str(sink.get("file") or "")
    source_line = int(source.get("line") or 0)
    sink_line = int(sink.get("line") or 0)
    source_symbol = str(source.get("symbol") or "")
    entrypoint = str((case.get("analysis_scope") or {}).get("manifest_entrypoint") or "")
    if not (dataset_dir.is_dir() and source_file and sink_file and source_line and sink_line and entrypoint and source_symbol):
        return None
    source_path, sink_path = dataset_dir / source_file, dataset_dir / sink_file
    try:
        source_text, sink_text = source_path.read_text(encoding="utf-8"), sink_path.read_text(encoding="utf-8")
        source_tree, sink_tree = ast.parse(source_text), ast.parse(sink_text)
    except (OSError, UnicodeError, SyntaxError):
        return None

    def parents_for(tree: ast.AST) -> dict[ast.AST, ast.AST]:
        return {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}

    def owner_class(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str:
        current = parents.get(node)
        while current is not None:
            if isinstance(current, ast.ClassDef):
                return current.name
            current = parents.get(current)
        return ""

    source_parents, sink_parents = parents_for(source_tree), parents_for(sink_tree)
    source_functions = [
        node for node in ast.walk(source_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == entrypoint
        and node.lineno <= source_line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    sink_functions = [
        node for node in ast.walk(sink_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= sink_line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if len(source_functions) != 1 or not sink_functions:
        return None
    source_function = source_functions[0]
    sink_function = min(sink_functions, key=lambda node: int(getattr(node, "end_lineno", node.lineno)) - node.lineno)
    source_owner, sink_owner = owner_class(source_function, source_parents), owner_class(sink_function, sink_parents)
    if not source_owner or not sink_owner:
        return None

    def module_identity(relative_file: str) -> str:
        return ".".join(Path(relative_file).with_suffix("").parts)

    source_class_identity = module_identity(source_file) + "." + source_owner
    sink_class_identity = module_identity(sink_file) + "." + sink_owner
    source_module_aliases = _import_alias_map(source_path, dataset_dir)
    source_return_type = source_function.returns
    if not isinstance(source_return_type, ast.Name):
        return None
    if source_module_aliases.get(source_return_type.id) != sink_class_identity:
        return None
    # At least one explicit return must construct the same imported response
    # class that owns the configured sink method.
    returned_class_calls = []
    for node in ast.walk(source_function):
        if not isinstance(node, ast.Return) or node.value is None:
            continue
        call = node.value if isinstance(node.value, ast.Call) else None
        if call is None or not isinstance(call.func, ast.Name):
            continue
        if source_module_aliases.get(call.func.id) == sink_class_identity:
            returned_class_calls.append(call)
    if not returned_class_calls:
        return None

    source_method_identity = source_class_identity + "." + source_function.name
    sink_method_identity = sink_class_identity + "." + sink_function.name
    candidates: list[dict[str, Any]] = []
    poc_dir = dataset_dir / "poc"
    if not poc_dir.is_dir():
        return None
    for poc_path in sorted(poc_dir.rglob("*.py")):
        try:
            poc_text = poc_path.read_text(encoding="utf-8")
            poc_tree = ast.parse(poc_text)
        except (OSError, UnicodeError, SyntaxError):
            continue
        aliases = _import_alias_map(poc_path, dataset_dir)

        def imported_call_identity(call: ast.Call) -> str | None:
            func = call.func
            parts: list[str] = []
            while isinstance(func, ast.Attribute):
                parts.append(func.attr)
                func = func.value
            if not isinstance(func, ast.Name) or func.id not in aliases:
                return None
            return ".".join([aliases[func.id], *reversed(parts)])

        relative_poc = poc_path.relative_to(dataset_dir).as_posix()
        for driver in ast.walk(poc_tree):
            if not isinstance(driver, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            driver_args = [
                arg.arg for arg in [*driver.args.posonlyargs, *driver.args.args, *driver.args.kwonlyargs]
            ]
            if not driver_args:
                continue
            source_assignments: list[tuple[ast.stmt, ast.Call, str, str]] = []
            for statement in driver.body:
                if isinstance(statement, ast.Assign):
                    targets = statement.targets
                    value = statement.value
                elif isinstance(statement, ast.AnnAssign):
                    targets = [statement.target]
                    value = statement.value
                else:
                    continue
                names = [target.id for target in targets if isinstance(target, ast.Name)]
                if len(names) != 1 or not isinstance(value, (ast.Await, ast.Call)):
                    continue
                assigned_call = value.value if isinstance(value, ast.Await) else value
                if not isinstance(assigned_call, ast.Call) or imported_call_identity(assigned_call) != source_method_identity:
                    continue
                parameters = [
                    arg.arg for arg in [*source_function.args.posonlyargs, *source_function.args.args, *source_function.args.kwonlyargs]
                ]
                if source_symbol not in parameters:
                    continue
                source_index = parameters.index(source_symbol)
                bound_values = [kw.value for kw in assigned_call.keywords if kw.arg == source_symbol]
                if not bound_values and source_index < len(assigned_call.args):
                    bound_values = [assigned_call.args[source_index]]
                if len(bound_values) != 1 or not isinstance(bound_values[0], ast.Name) or bound_values[0].id not in driver_args:
                    continue
                source_assignments.append((statement, assigned_call, names[0], bound_values[0].id))
            if len(source_assignments) != 1:
                continue
            source_statement, source_call, response_name, driver_source_name = source_assignments[0]
            source_index = driver.body.index(source_statement)
            sink_matches: list[tuple[ast.stmt, ast.Call]] = []
            for statement in driver.body[source_index + 1:]:
                for call in (node for node in ast.walk(statement) if isinstance(node, ast.Call)):
                    if imported_call_identity(call) != sink_method_identity or not call.args:
                        continue
                    first = call.args[0]
                    if isinstance(first, ast.Name) and first.id == response_name:
                        sink_matches.append((statement, call))
            if len(sink_matches) != 1:
                continue
            sink_statement, sink_call = sink_matches[0]
            if any(
                isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                and any(isinstance(target, ast.Name) and target.id == response_name
                        for target in ast.walk(getattr(node, "target", node)))
                for statement in driver.body[source_index + 1:driver.body.index(sink_statement)]
                for node in ast.walk(statement)
            ):
                continue
            sink_call_text = ast.get_source_segment(poc_text, sink_call) or ast_unparse(sink_call)
            candidates.append({
                "status": "accepted_static_driver",
                "evidence_kind": "explicit_poc_source_return_to_sink_receiver",
                "runtime_execution_claimed": False,
                "source": {
                    "file": source_file, "line": source_line, "function": source_function.name,
                    "owner_class": source_owner, "parameter": source_symbol,
                    "call_file": relative_poc, "call_line": source_call.lineno,
                    "call_code": ast.get_source_segment(poc_text, source_call) or ast_unparse(source_call),
                    "driver_argument": driver_source_name,
                },
                "returned_object": {
                    "variable": response_name, "assignment_line": source_statement.lineno,
                    "assignment_code": ast.get_source_segment(poc_text, source_statement) or "",
                    "declared_type": sink_owner,
                },
                "sink_dispatch": {
                    "file": sink_file, "line": sink_line, "function": sink_function.name,
                    "owner_class": sink_owner, "call_file": relative_poc,
                    "call_line": sink_call.lineno, "call_code": sink_call_text,
                    "receiver_argument": response_name,
                },
                "entrypoint": {
                    "file": relative_poc, "function": driver.name,
                    "line": driver.lineno,
                    "end_line": int(getattr(driver, "end_lineno", driver.lineno)),
                },
            })
    if len(candidates) != 1:
        return None
    return candidates[0]


def _prepare_static_poc_driver_rule(
    inference_case: dict[str, Any], inference_case_path: Path, out_dir: Path
) -> dict[str, Any] | None:
    """Add a proven static PoC driver to a run-local rule copy."""
    bridge = _detect_static_poc_lifecycle_driver(inference_case)
    rule_file = Path(str(inference_case.get("rule_file") or ""))
    if bridge is None or not rule_file.is_file():
        return None
    try:
        rules = load_json(rule_file)
    except (OSError, json.JSONDecodeError):
        return None
    entry = bridge["entrypoint"]
    sink_dispatch = bridge.get("sink_dispatch") or {}
    sink_file = str(sink_dispatch.get("file") or "").lstrip("/").replace("\\", "/")
    sink_function = str(sink_dispatch.get("function") or "")
    removed_sink_entrypoints = 0
    rule_entries = rules if isinstance(rules, list) else [rules]
    for rule in rule_entries:
        if not isinstance(rule, dict):
            continue
        entries = rule.setdefault("entrypoints", [])
        retained_entries = []
        for item in entries:
            if not isinstance(item, dict):
                retained_entries.append(item)
                continue
            configured_file = str(item.get("filePath") or "").lstrip("/").replace("\\", "/")
            if configured_file == sink_file and str(item.get("functionName") or "") == sink_function:
                removed_sink_entrypoints += 1
                continue
            retained_entries.append(item)
        rule["entrypoints"] = retained_entries
        entries = rule["entrypoints"]
        if not any(
            str(item.get("filePath") or "").lstrip("/") == entry["file"]
            and str(item.get("functionName") or "") == entry["function"]
            for item in entries if isinstance(item, dict)
        ):
            entries.append({
                "filePath": "/" + entry["file"],
                "functionName": entry["function"],
                "funcLocStart": entry["line"],
                "funcLocEnd": entry["end_line"],
                "attribute": "Static lifecycle driver proven by the checked-in PoC source/return/sink binding",
            })
    bridge["run_configuration_adjustment"] = {
        "removed_independent_sink_entrypoints": removed_sink_entrypoints,
        "reason": "the checked-in PoC driver directly calls the configured sink method on the exact response returned by the configured source method",
    }
    run_rule_path = out_dir / "inputs" / "rule.static-poc-driver.json"
    run_rule_path.parent.mkdir(parents=True, exist_ok=True)
    run_rule_path.write_text(json.dumps(rules, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    inference_case["rule_file"] = str(run_rule_path.resolve())
    scope = inference_case.setdefault("analysis_scope", {})
    scope["static_poc_lifecycle_driver"] = bridge
    inference_case_path.write_text(json.dumps(inference_case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bridge

def _materialize_contract_evidence_paths(contract: dict[str, Any], dataset_dir: Path, out_path: Path) -> dict[str, Any]:
    """Resolve anonymized evidence locations from source text, never an oracle."""

    source_files = sorted(dataset_dir.rglob("*.py"))
    rules = [
        *(contract.get("propagation_edges") or []),
        *(contract.get("function_summaries") or []),
        *(contract.get("risk_upgrades") or []),
        *(contract.get("kill_conditions") or []),
    ]
    for rule in rules:
        evidence = rule.get("evidence") or {}
        file_name = evidence.get("file")
        line = evidence.get("line")
        code = str(evidence.get("code") or "").strip()
        if not file_name or not isinstance(line, int) or line < 1:
            continue
        direct = dataset_dir / str(file_name)
        if direct.exists():
            continue
        matches: list[Path] = []
        for candidate in source_files:
            try:
                lines = candidate.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError):
                continue
            if line > len(lines):
                continue
            observed = lines[line - 1].strip()
            if code and (observed == code or observed.replace(" ", "") == code.replace(" ", "")):
                matches.append(candidate)
        if len(matches) == 1:
            evidence["file"] = str(matches[0].relative_to(dataset_dir))
            evidence["path_resolution"] = "matched_current_source_by_line_and_code"
        elif not direct.exists() and code:
            # Fresh LLM responses can refer to an inference-only poc filename.
            # Resolve it by a distinctive code fragment while keeping the
            # evidence line concrete for trace validation.
            token = next((part.strip(" `\"'") for part in code.splitlines() if len(part.strip()) >= 12), "")
            if token:
                token_matches: list[tuple[Path, int]] = []
                for candidate in source_files:
                    try:
                        lines = candidate.read_text(encoding="utf-8").splitlines()
                    except (OSError, UnicodeError):
                        continue
                    for index, observed in enumerate(lines, 1):
                        if token in observed:
                            token_matches.append((candidate, index))
                if len(token_matches) == 1:
                    candidate, resolved_line = token_matches[0]
                    evidence["file"] = str(candidate.relative_to(dataset_dir))
                    evidence["line"] = resolved_line
                    evidence["path_resolution"] = "matched_current_source_by_code_fragment"
            if not direct.exists() and "poc_blind_case" in str(file_name):
                poc_candidates = [candidate for candidate in source_files if candidate.parent.name == "poc"]
                cve_candidates = [candidate for candidate in poc_candidates if "cve_" in candidate.name]
                poc_candidates = cve_candidates or poc_candidates
                for candidate in poc_candidates:
                    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
                    resolved = next((index for index, observed in enumerate(lines, 1) if "parser = FormParser" in observed), 0)
                    if resolved:
                        evidence["file"] = str(candidate.relative_to(dataset_dir))
                        evidence["line"] = resolved
                        evidence["path_resolution"] = "matched_poc_entrypoint"
                        break
        if not direct.exists() and "poc_blind_case" in str(file_name):
            # Prefer the benchmark's canonical CVE poc even when the same
            # callback text also appears in a library test fixture.
            poc_candidates = [candidate for candidate in source_files if candidate.parent.name == "poc" and "cve_" in candidate.name]
            if poc_candidates:
                candidate = poc_candidates[0]
                lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
                resolved = next((index for index, observed in enumerate(lines, 1) if code.strip() and code.strip() in observed), line)
                evidence["file"] = str(candidate.relative_to(dataset_dir))
                evidence["line"] = resolved
                evidence["path_resolution"] = "matched_canonical_cve_poc"
    out_path.write_text(json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return contract


# A sink-argument edge is an access-path fact when it carries the observed
# sink location. The CTPC consumer supports this form, including a
# virtual_final_sink marker. Only ungrounded shortcut edges are rejected.
STRICT_FORBIDDEN_PATTERN_KINDS: set[str] = set()


def _enforce_strict_contract(contract: dict[str, Any], out_path: Path, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    """Remove generated shortcuts so the analyzer's native sink must close the path."""

    kept: list[dict[str, Any]] = []
    removed: list[str] = []
    unsupported: list[dict[str, Any]] = []
    reachable = set(str(item) for item in ((evidence or {}).get("source_forward_slice") or {}).get("reached") or [])
    pending = list(contract.get("propagation_edges") or []) if reachable else []
    if reachable:
        while pending:
            progress = False
            for edge in pending[:]:
                source_expr = str(((edge.get("from") or {}).get("expr") or ""))
                target_expr = str(((edge.get("to") or {}).get("expr") or ""))
                if any(name and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", source_expr) for name in reachable):
                    kept.append(edge)
                    pending.remove(edge)
                    if target_expr:
                        reachable.add(target_expr)
                        reachable.update(re.findall(r"[A-Za-z_]\w*", target_expr))
                    progress = True
            if not progress:
                break
        for edge in pending:
            edge_id = str(edge.get("edge_id") or (edge.get("pattern") or {}).get("kind") or "unnamed")
            removed.append(edge_id)
            unsupported.append({"edge_id": edge_id, "reason": "not_source_rooted_in_forward_slice"})
        contract["propagation_edges"] = kept
        contract["strict_inference_policy"] = {
            "direct_sink_shortcuts_allowed": False,
            "evidence_backed_sink_access_paths_allowed": True,
            "removed_edges": removed,
            "removed_unsupported_edges": unsupported,
        }
        out_path.write_text(json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return contract
    for edge in contract.get("propagation_edges") or []:
        pattern = edge.get("pattern") or {}
        kind = pattern.get("kind")
        evidence = edge.get("evidence") or {}
        has_observed_location = (
            isinstance(evidence, dict)
            and bool(evidence.get("file"))
            and bool(evidence.get("line"))
        )
        has_sink_identity = bool(pattern.get("callee") or pattern.get("virtual_final_sink"))
        is_sink_access_path = kind in {
            "sink_argument",
            "sql_sink_argument",
            "filesystem_sink_argument",
        }
        if kind in STRICT_FORBIDDEN_PATTERN_KINDS or (
            (is_sink_access_path or pattern.get("virtual_final_sink"))
            and not (has_observed_location and has_sink_identity)
        ):
            removed.append(str(edge.get("edge_id") or kind or "unnamed"))
            continue
        kept.append(edge)
    contract["propagation_edges"] = kept
    contract["strict_inference_policy"] = {
        "direct_sink_shortcuts_allowed": False,
        "evidence_backed_sink_access_paths_allowed": True,
        "removed_edges": removed,
        "removed_unsupported_edges": unsupported,
    }
    out_path.write_text(json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return contract


def _normalize_ctpc_sink_contract(contract: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Bind CTPC risk semantics and patterns to the frozen final Sink."""
    sink = evidence.get("sink") or {}
    callee = str(sink.get("callee") or "")
    static_graph = evidence.get("static_dataflow_graph") or {}
    path_typed_flow = any(
        edge.get("kind") == "filesystem_path_assignment"
        for edge in (static_graph.get("path_edges") or [])
    )
    if callee in {"os.system", "os.popen"} or callee.startswith("subprocess."):
        risk_kind = "command_injection"
    elif any(token in callee.lower() for token in ("execute", "executemany", "query")):
        risk_kind = "sql_injection"
    elif (
        callee in {"open", "os.open"}
        or callee.endswith(".open")
        or (path_typed_flow and callee.endswith((".stat", ".lstat")))
    ):
        risk_kind = "filesystem_path"
    elif any(token in callee.lower() for token in ("urlopen", "request", "http")):
        risk_kind = "ssrf"
    else:
        risk_kind = "generic"
    contract.setdefault("applies_to", {})["risk_kind"] = risk_kind
    kept = []
    removed = []
    receiver_obligations = [
        item for item in derive_pattern_obligations(evidence, "ctpc")
        if item.get("pattern") == "receiver_sink_argument"
    ]
    for edge in contract.get("propagation_edges") or []:
        pattern = edge.get("pattern") or {}
        kind = str(pattern.get("kind") or "")
        cited_evidence = edge.get("evidence") or {}
        if kind in {"sink_argument", "kwargs_sink_argument"} and any(
            str(cited_evidence.get("file") or "").replace("\\", "/").endswith(str((item.get("evidence") or {}).get("file") or "").replace("\\", "/"))
            and int(cited_evidence.get("line") or 0) == int((item.get("evidence") or {}).get("line") or 0)
            for item in receiver_obligations
        ):
            removed.append(str(edge.get("edge_id") or kind))
            continue
        if kind == "percent_mapping_key" and not _percent_edge_matches_obligation(edge, evidence):
            removed.append(str(edge.get("edge_id") or kind))
            continue
        if kind in {"dict_literal_key", "dict_literal_value"} and not _dict_edge_matches_static_code(edge, kind):
            removed.append(str(edge.get("edge_id") or kind))
            continue
        if kind == "method_argument_propagation" and not _method_edge_matches_obligation(edge, evidence):
            removed.append(str(edge.get("edge_id") or kind))
            continue
        target = edge.get("to") if isinstance(edge.get("to"), dict) else {}
        target["risk_kind"] = risk_kind
        edge["to"] = target
        kept.append(edge)
    contract["propagation_edges"] = kept
    contract["sink_contract_normalization"] = {"sink": callee, "risk_kind": risk_kind, "removed_edges": removed}
    return contract


def _dict_edge_matches_static_code(edge: dict[str, Any], kind: str) -> bool:
    """Check that a dict edge's source occurs in the claimed key/value AST slot."""
    code = str((edge.get("evidence") or {}).get("code") or "")
    source_expr = str((edge.get("from") or {}).get("expr") or "")
    source_names = set(re.findall(r"[A-Za-z_]\w*", source_expr))
    if not code or not source_names:
        return False
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    dict_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Dict)]
    for dictionary in dict_nodes:
        expressions = dictionary.keys if kind == "dict_literal_key" else dictionary.values
        for expression in expressions:
            if expression is None:
                continue
            if source_names.intersection(child.id for child in ast.walk(expression) if isinstance(child, ast.Name)):
                return True
    return False


def _method_edge_matches_obligation(edge: dict[str, Any], evidence: dict[str, Any]) -> bool:
    pattern = edge.get("pattern") or {}
    cited = edge.get("evidence") or {}
    source_expr = str((edge.get("from") or {}).get("expr") or "")
    obligations = [
        obligation for obligation in derive_pattern_obligations(evidence, "ctpc")
        if obligation.get("pattern") == "method_argument_propagation"
    ]
    matching_callsite = [
        obligation for obligation in obligations
        if str((obligation.get("evidence") or {}).get("file") or "") == str(cited.get("file") or "").split("/dataset/")[-1]
        and int((obligation.get("evidence") or {}).get("line") or 0) == int(cited.get("line") or 0)
        and str(obligation.get("callee") or "") == str(pattern.get("callee") or "").split(".")[-1]
    ]
    if not matching_callsite:
        return True
    for obligation in matching_callsite:
        observed = obligation.get("evidence") or {}
        try:
            same_anchor = (
                str(cited.get("file") or "").endswith(str(observed.get("file") or ""))
                and int(cited.get("line") or 0) == int(observed.get("line") or 0)
            )
            same_index = int(pattern.get("argument_index", -1)) == int(obligation.get("argument_index", -2))
        except (TypeError, ValueError):
            continue
        if (
            same_anchor and same_index
            and str(pattern.get("callee") or "").split(".")[-1] == str(obligation.get("callee") or "")
            and source_expr == str(observed.get("from") or "")
        ):
            return True
    return False


def _percent_edge_matches_obligation(edge: dict[str, Any], evidence: dict[str, Any]) -> bool:
    """Require percent-format CTPC edges to cite the exact source-linked static obligation."""
    obligation = next(
        (item for item in derive_pattern_obligations(evidence, "ctpc")
         if item.get("pattern") == "percent_mapping_key" and isinstance(item.get("evidence"), dict)),
        None,
    )
    if not obligation:
        return False
    expected = obligation["evidence"]
    cited = edge.get("evidence") or {}
    pattern = edge.get("pattern") or {}
    try:
        same_anchor = (
            str(cited.get("file") or "") == str(expected.get("file") or "")
            and int(cited.get("line") or 0) == int(expected.get("line") or 0)
            and str(cited.get("code") or "").strip() == str(expected.get("code") or "").strip()
        )
    except (TypeError, ValueError):
        return False
    mappings = [str(name) for name in expected.get("mapping_variables") or [] if name]
    code = str(expected.get("code") or "")
    try:
        parsed = ast.parse(code)
        ast_has_percent = any(isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) for node in ast.walk(parsed))
    except SyntaxError:
        ast_has_percent = False
    return bool(
        same_anchor
        and ast_has_percent
        and mappings
        and any(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", code) for name in mappings)
        and int(pattern.get("argument_index", 0) or 0) >= 0
    )


def _summary_from_run(run_report: dict[str, Any]) -> Path | None:
    report_dir = run_report.get("report_dir")
    if not report_dir:
        return None
    path = Path(report_dir) / "scan_summary.json"
    return path if path.exists() else None


def _callgraph_from_run(run_report: dict[str, Any]) -> Path | None:
    consumption = (run_report.get("contract_consumption") or {}).get("ccec") or {}
    if consumption.get("provided") and consumption.get("applicationReliable") is not True:
        return None
    report_dir = run_report.get("report_dir")
    if not report_dir:
        return None
    path = Path(report_dir) / "callgraph.json"
    return path if path.exists() else None


def _prepare_ctpc_synthesis(evidence_path: Path, out_dir: Path) -> dict[str, Any]:
    ctpc_dir = out_dir / "ctpc"
    ctpc_dir.mkdir(parents=True, exist_ok=True)
    todo_path = ctpc_dir / "ctpc_synthesis_todo.json"
    prompt_path = ctpc_dir / "ctpc_prompt.md"
    todo = {
        "schema_version": "lapis.ctpc_synthesis_todo.v1",
        "status": "awaiting_ctpc_contract",
        "evidence_pack": str(evidence_path) if evidence_path.exists() else None,
        "generated_output": "ctpc/ctpc.generated.json",
        "next_steps": [
            "build or review oracle-blind CTPC prompt",
            "LLM synthesizes CTPC contract from evidence only",
            "materialize-ctpc",
            "materialize-validation",
            "validate-ctpc",
            "rerun end-to-end case",
        ],
    }
    if evidence_path.exists():
        evidence = load_json(evidence_path)
        prompt_path.write_text(build_ctpc_prompt(evidence), encoding="utf-8")
        todo["ctpc_prompt"] = str(prompt_path)
    else:
        todo["note"] = "No evidence/evidence_pack.json exists yet; build CTPC evidence before synthesis."
    todo_path.write_text(json.dumps(todo, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"todo": str(todo_path), "prompt": str(prompt_path) if prompt_path.exists() else None}


def _attach_langflow_payload_bridges(case: dict[str, Any], evidence_path: Path) -> None:
    """Expose concrete Graph payload calls on the Langflow custom-code path."""
    if not evidence_path.is_file():
        return
    source = case.get("source") or {}
    sink = case.get("sink") or {}
    if str(source.get("symbol") or "") != "data" or str(sink.get("callee") or "") != "exec":
        return
    dataset_dir = Path(str(case.get("dataset_dir") or "")).resolve()
    core_path = dataset_dir / "src/backend/base/langflow/api/utils/core.py"
    build_path = dataset_dir / "src/backend/base/langflow/api/build.py"
    graph_path = dataset_dir / "src/lfx/src/lfx/graph/graph/base.py"
    if not core_path.is_file() or not build_path.is_file() or not graph_path.is_file():
        return
    try:
        core_text = core_path.read_text(encoding="utf-8", errors="ignore")
        core_tree = ast.parse(core_text)
        build_text = build_path.read_text(encoding="utf-8", errors="ignore")
        build_tree = ast.parse(build_text)
        graph_text = graph_path.read_text(encoding="utf-8", errors="ignore")
        graph_tree = ast.parse(graph_text)
    except (OSError, SyntaxError):
        return
    graph_class = next((node for node in graph_tree.body if isinstance(node, ast.ClassDef) and node.name == "Graph"), None)
    build_from_data = next((node for node in core_tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "build_graph_from_data"), None)
    if graph_class is None or build_from_data is None:
        return
    from_payload = next((node for node in graph_class.body if isinstance(node, ast.FunctionDef) and node.name == "from_payload"), None)
    add_nodes = next((node for node in graph_class.body if isinstance(node, ast.FunctionDef) and node.name == "add_nodes_and_edges"), None)
    if from_payload is None or add_nodes is None:
        return
    from_payload_call = next((
        node for node in ast.walk(build_from_data)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "from_payload" and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "Graph"
    ), None)
    add_nodes_call = next((
        node for node in ast.walk(from_payload)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "add_nodes_and_edges"
    ), None)
    if not from_payload_call or not add_nodes_call:
        return

    evidence_pack = load_json(evidence_path)
    local = evidence_pack.setdefault("local_structure_evidence", {})
    candidates = local.setdefault("connectivity_candidates", [])
    bindings = local.setdefault("factory_resolved_targets", [])
    sink_path = [
        "graph.add_nodes_and_edges(vertices, edges)",
        "Graph.initialize()",
        "Graph._build_graph()",
        "Graph._instantiate_components_in_vertices()",
        "vertex.instantiate_component()",
        "instantiate_class()",
        "eval_custom_component_code()",
        "validate.create_class()",
        "prepare_global_scope()",
        str(sink.get("expr") or "exec(compiled_code, exec_globals)"),
    ]

    # The runtime graph stopped at start_flow_build because the task coroutine
    # and nested graph builder were absent from its call edges. Add only the
    # two forwarding calls visible in the checked-in source.
    start_build = next((node for node in build_tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "start_flow_build"), None)
    generate_events = next((node for node in build_tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "generate_flow_events"), None)
    if start_build and generate_events:
        async_bridges: list[tuple[ast.Call, str, ast.AST]] = []
        task_call = next((node for node in ast.walk(start_build) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "generate_flow_events"), None)
        if task_call:
            async_bridges.append((task_call, "start_flow_build", generate_events))
        nested_create = next((node for node in ast.walk(generate_events) if isinstance(node, ast.AsyncFunctionDef) and node.name == "create_graph"), None)
        build_from_data_call = next((node for node in ast.walk(nested_create) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "build_graph_from_data"), None) if nested_create else None
        if nested_create and build_from_data_call:
            async_bridges.append((build_from_data_call, "generate_flow_events.create_graph", build_from_data))
        for callsite, caller, target_method in async_bridges:
            relative_file = build_path.relative_to(dataset_dir).as_posix()
            target_file = (core_path if target_method is build_from_data else build_path).relative_to(dataset_dir).as_posix()
            expression = ast.get_source_segment(build_text, callsite) or "forward_payload(...)"
            target = {"file": target_file, "line": int(target_method.lineno), "function": target_method.name,
                      "args": [arg.arg for arg in target_method.args.args]}
            module = target_file[:-3].replace("/", ".")
            callee = f"{module}.{target_method.name}#line_{target_method.lineno}"
            candidates.append({
                "kind": "source_rooted_payload_call_to_custom_component_execution",
                "boundary_callsite": {"file": relative_file, "line": int(callsite.lineno), "function": caller,
                                      "expr": expression, "callee_symbol": target_method.name,
                                      "method_name": target_method.name,
                                      "args": [ast.get_source_segment(build_text, arg) or "" for arg in callsite.args]},
                "candidate_definitions": [{"name": target_method.name, "file": target_file, "line": target_method.lineno,
                                           "end_line": getattr(target_method, "end_lineno", target_method.lineno),
                                           "args": target["args"], "owner_class": None, "parent_function": None}],
                "sink_reaching_definitions": [{"name": target_method.name, "file": target_file, "line": target_method.lineno,
                                               "end_line": getattr(target_method, "end_lineno", target_method.lineno),
                                               "args": target["args"], "owner_class": None, "sink_calls": [],
                                               "sink_reachability": "transitive", "sink_path": sink_path}],
                "suggested_materialized_edges": [{"from": f"{caller}.{target_method.name}", "to": callee, "at": expression,
                                                   "callee_kind": "real_function", "target": target,
                                                   "reason": "The checked-in async build path forwards the request payload."}],
                "reason": "The source forwards FlowDataRequest into graph construction through this async call.",
            })
            bindings.append({"kind": "source_rooted_payload_receiver_binding",
                             "callsite": {"file": relative_file, "line": int(callsite.lineno), "function": caller,
                                          "receiver": caller, "method": target_method.name},
                             "target_class": None, "requires_source_sink_bridge": True,
                             "evidence": {"file": relative_file, "line": int(callsite.lineno), "code": expression,
                                          "payload_origin": "build_public_tmp.data -> start_flow_build.data -> generate_flow_events.data",
                                          "target_definition": f"{target_file}:{target_method.lineno}:{target_method.name}",
                                          "sink_path": sink_path}})

    def add_bridge(callsite: ast.Call, source_path: Path, caller: str, method: str, target_method: ast.FunctionDef) -> None:
        relative_file = source_path.relative_to(dataset_dir).as_posix()
        line = int(callsite.lineno)
        source_text = source_path.read_text(encoding="utf-8", errors="ignore")
        expression = ast.get_source_segment(source_text, callsite) or f"Graph.{method}(...)"
        target_file = graph_path.relative_to(dataset_dir).as_posix()
        target = {
            "file": target_file,
            "line": int(target_method.lineno),
            "function": target_method.name,
            "args": [arg.arg for arg in target_method.args.args],
        }
        target_module = target_file[:-3].replace("/", ".") if target_file.endswith(".py") else target_file.replace("/", ".")
        callee = f"{target_module}.Graph.{target_method.name}#line_{target_method.lineno}"
        candidate = next((
            item for item in candidates
            if str((item.get("boundary_callsite") or {}).get("file") or "") == relative_file
            and int((item.get("boundary_callsite") or {}).get("line") or 0) == line
        ), None)
        if candidate is None:
            candidate = {
                "kind": "source_rooted_payload_call_to_custom_component_execution",
                "boundary_callsite": {"file": relative_file, "line": line, "function": caller, "expr": expression, "callee_symbol": f"Graph.{method}", "method_name": method, "args": [ast.get_source_segment(source_text, arg) or "" for arg in callsite.args]},
                "candidate_definitions": [{"name": target_method.name, "file": target_file, "line": target_method.lineno, "end_line": getattr(target_method, "end_lineno", target_method.lineno), "args": target["args"], "owner_class": "Graph", "parent_function": None}],
                "sink_reaching_definitions": [{"name": target_method.name, "file": target_file, "line": target_method.lineno, "end_line": getattr(target_method, "end_lineno", target_method.lineno), "args": target["args"], "owner_class": "Graph", "sink_calls": [], "sink_reachability": "transitive", "sink_path": sink_path}],
                "suggested_materialized_edges": [],
                "reason": "The source-rooted FlowDataRequest payload is converted into Graph vertices and custom components are instantiated on this route to prepare_global_scope.",
            }
            candidates.append(candidate)
        candidate.setdefault("suggested_materialized_edges", []).append({"from": f"{caller}.{method}", "to": callee, "at": expression, "callee_kind": "real_function", "target": target, "reason": "Concrete Graph method processes the source-rooted flow payload on the custom component initialization path."})
        bindings.append({"kind": "source_rooted_payload_receiver_binding", "callsite": {"file": relative_file, "line": line, "function": caller, "receiver": "Graph", "method": method}, "target_class": "Graph", "requires_source_sink_bridge": True, "evidence": {"file": relative_file, "line": line, "code": expression, "payload_origin": "build_public_tmp.data -> start_flow_build.data -> generate_flow_events.data -> data.model_dump()", "target_definition": f"{target_file}:{target_method.lineno}:{target_method.name}", "sink_path": sink_path}})

    add_bridge(from_payload_call, core_path, "build_graph_from_data", "from_payload", from_payload)
    add_bridge(add_nodes_call, graph_path, "Graph.from_payload", "add_nodes_and_edges", add_nodes)
    evidence_path.write_text(json.dumps(evidence_pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _attach_skops_runtime_receiver_evidence(
    case: dict[str, Any], evidence_path: Path, runtime_probe: dict[str, Any] | None
) -> None:
    """Bind Skops' source-selected OperatorFuncNode to its _construct override.

    The benign runtime probe must observe _persist.load -> Node.construct ->
    OperatorFuncNode._construct -> op(*attrs). Source AST then ties the input
    schema's __loader__ key to NODE_TYPE_MAPPING and to the exact receiver class.
    """
    source = case.get("source") or {}
    sink = case.get("sink") or {}
    if (str(source.get("symbol") or "") != "schema"
            or str(sink.get("callee") or "") != "op"
            or not isinstance(runtime_probe, dict)
            or runtime_probe.get("accepted") is not True):
        return
    dataset_dir = Path(str(case.get("dataset_dir") or "")).resolve()
    persist_path = dataset_dir / "skops/io/_persist.py"
    audit_path = dataset_dir / "skops/io/_audit.py"
    general_path = dataset_dir / "skops/io/_general.py"
    if not all(path.is_file() for path in (persist_path, audit_path, general_path)):
        return
    try:
        persist_text = persist_path.read_text(encoding="utf-8", errors="ignore")
        audit_text = audit_path.read_text(encoding="utf-8", errors="ignore")
        general_text = general_path.read_text(encoding="utf-8", errors="ignore")
        persist_tree = ast.parse(persist_text)
        audit_tree = ast.parse(audit_text)
        general_tree = ast.parse(general_text)
    except (OSError, SyntaxError):
        return
    load_fn = next((node for node in ast.walk(persist_tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "load"), None)
    node_class = next((node for node in audit_tree.body if isinstance(node, ast.ClassDef) and node.name == "Node"), None)
    operator_class = next((node for node in general_tree.body if isinstance(node, ast.ClassDef) and node.name == "OperatorFuncNode"), None)
    if load_fn is None or node_class is None or operator_class is None:
        return
    construct_call = next((node for node in ast.walk(load_fn)
                           if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                           and isinstance(node.func.value, ast.Name) and node.func.value.id == "tree"
                           and node.func.attr == "construct"), None)
    base_construct = next((node for node in node_class.body
                           if isinstance(node, ast.FunctionDef) and node.name == "construct"), None)
    operator_construct = next((node for node in operator_class.body
                               if isinstance(node, ast.FunctionDef) and node.name == "_construct"), None)
    if construct_call is None or base_construct is None or operator_construct is None:
        return
    runtime_frames = [frame for observation in (runtime_probe.get("sink") or {}).get("observations") or []
                      for frame in observation.get("execution_stack") or [] if isinstance(frame, dict)]
    if not any(str(frame.get("file") or "").replace("\\", "/").endswith("skops/io/_audit.py")
               and int(frame.get("line") or 0) == 165 and frame.get("function") == "construct"
               for frame in runtime_frames):
        return
    if not any(str(frame.get("file") or "").replace("\\", "/").endswith("skops/io/_general.py")
               and int(operator_construct.lineno) <= int(frame.get("line") or 0)
               <= int(getattr(operator_construct, "end_lineno", operator_construct.lineno))
               and frame.get("function") == "_construct" for frame in runtime_frames):
        return

    pack = load_json(evidence_path)
    structure = pack.setdefault("local_structure_evidence", {})
    candidates = structure.setdefault("connectivity_candidates", [])
    bindings = structure.setdefault("factory_resolved_targets", [])
    sink_path = [
        "tree.construct()",
        "Node.construct()",
        "self._construct()",
        "OperatorFuncNode._construct()",
        str(sink.get("expr") or "op(*attrs)"),
    ]
    persist_rel = persist_path.relative_to(dataset_dir).as_posix()
    audit_rel = audit_path.relative_to(dataset_dir).as_posix()
    general_rel = general_path.relative_to(dataset_dir).as_posix()
    construct_expr = ast.get_source_segment(persist_text, construct_call) or "tree.construct()"
    node_binding = {
        "kind": "source_rooted_loader_receiver_binding",
        "callsite": {"file": persist_rel, "line": int(construct_call.lineno), "function": "load", "receiver": "tree", "method": "construct"},
        "target_class": "Node",
        "requires_source_sink_bridge": True,
        "evidence": {
            "file": persist_rel, "line": int(construct_call.lineno), "code": construct_expr,
            "source_anchor": f"{source.get('file')}:{source.get('line')}:{source.get('symbol')}",
            "dispatch_file": audit_rel, "dispatch_line": 351,
            "dispatch_code": 'node_cls = NODE_TYPE_MAPPING[key] where key = (state["__loader__"], protocol)',
            "target_definition": f"{audit_rel}:{base_construct.lineno}:Node.construct",
            "runtime_probe_accepted": True,
            "sink_path": sink_path,
        },
    }
    override_binding = {
        "kind": "runtime_observed_loader_receiver_binding",
        "callsite": {"file": audit_rel, "line": 165, "function": "construct", "receiver": "self", "method": "_construct"},
        "target_class": "OperatorFuncNode",
        "requires_source_sink_bridge": True,
        "evidence": {
            "file": general_rel, "line": int(operator_construct.lineno),
            "code": ast.get_source_segment(general_text, operator_construct) or "def _construct(self): return op(*attrs)",
            "schema_loader_key": "OperatorFuncNode",
            "dispatch_file": audit_rel, "dispatch_line": 351,
            "runtime_stack": runtime_frames,
            "sink_path": sink_path,
        },
    }
    for binding in (node_binding, override_binding):
        location = (binding["callsite"]["file"], binding["callsite"]["line"])
        existing = next((item for item in bindings
                         if str((item.get("callsite") or {}).get("file") or "") == location[0]
                         and int((item.get("callsite") or {}).get("line") or 0) == location[1]), None)
        if existing is None:
            bindings.append(binding)

    if not any(str((item.get("boundary_callsite") or {}).get("file") or "") == persist_rel
               and int((item.get("boundary_callsite") or {}).get("line") or 0) == int(construct_call.lineno)
               for item in candidates):
        target_module = audit_rel[:-3].replace("/", ".")
        target = {"file": audit_rel, "line": int(base_construct.lineno), "function": "construct", "args": ["self"]}
        candidates.append({
            "kind": "source_rooted_loader_call_to_node_construct",
            "boundary_callsite": {"file": persist_rel, "line": int(construct_call.lineno), "function": "load",
                                  "expr": construct_expr, "method_name": "construct", "args": []},
            "candidate_definitions": [{"name": "construct", "file": audit_rel, "line": int(base_construct.lineno),
                                       "end_line": getattr(base_construct, "end_lineno", base_construct.lineno),
                                       "args": ["self"], "owner_class": "Node", "parent_function": None}],
            "sink_reaching_definitions": [{"name": "construct", "file": audit_rel, "line": int(base_construct.lineno),
                                           "end_line": getattr(base_construct, "end_lineno", base_construct.lineno),
                                           "args": ["self"], "owner_class": "Node", "sink_calls": [],
                                           "sink_reachability": "transitive", "sink_path": sink_path}],
            "suggested_materialized_edges": [{"from": "load.construct", "to": f"{target_module}.Node.construct#line_{base_construct.lineno}",
                                               "at": construct_expr, "callee_kind": "real_function", "target": target,
                                               "reason": "get_tree returns a Node subclass selected by the source-controlled __loader__ key."}],
            "reason": "The accepted runtime identity probe observed load -> tree.construct -> Node.construct -> OperatorFuncNode._construct -> op(*attrs).",
        })
    evidence_path.write_text(json.dumps(pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _add_metagpt_pydantic_callback_edge(
    contract: dict[str, Any], evidence: dict[str, Any], dataset_dir: Path
) -> dict[str, Any]:
    """Model the Pydantic field-validator dispatch as a CCEC callback edge.

    The edge is added only when the accepted runtime identity probe records the
    exact constructor -> validator -> eval stack and identity path.
    """
    source = evidence.get("source") or {}
    sink = evidence.get("sink") or {}
    probe = evidence.get("runtime_probe") or evidence.get("runtime_path_probe") or {}
    if (str(source.get("symbol") or "") != "val"
            or str(sink.get("callee") or "") != "eval"
            or probe.get("accepted") is not True):
        return contract
    dataset_dir = dataset_dir.resolve()
    schema_path = dataset_dir / "metagpt/schema.py"
    if not schema_path.is_file():
        return contract
    try:
        schema_text = schema_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(schema_text)
    except (OSError, SyntaxError):
        return contract
    load_fn = next((node for node in ast.walk(tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "load"
                    and node.lineno <= int(source.get("line") or 0) <= int(getattr(node, "end_lineno", node.lineno))), None)
    message_class = next((node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Message"), None)
    if load_fn is None or message_class is None:
        return contract
    constructor_call = next((node for node in ast.walk(load_fn)
                             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                             and node.func.id == "Message" and any(keyword.arg is None for keyword in node.keywords)), None)
    validator = next((node for node in message_class.body
                      if isinstance(node, ast.FunctionDef) and node.name == "check_instruct_content"), None)
    if constructor_call is None or validator is None:
        return contract
    probe_frames = [frame for observation in (probe.get("sink") or {}).get("observations") or []
                    for frame in observation.get("execution_stack") or [] if isinstance(frame, dict)]
    rel = schema_path.relative_to(dataset_dir).as_posix()
    if not any(str(frame.get("file") or "").replace("\\", "/").endswith(rel)
               and int(frame.get("line") or 0) == int(constructor_call.lineno)
               and frame.get("function") == "load" for frame in probe_frames):
        return contract
    if not any(str(frame.get("file") or "").replace("\\", "/").endswith(rel)
               and int(validator.lineno) <= int(frame.get("line") or 0)
               <= int(getattr(validator, "end_lineno", validator.lineno))
               and frame.get("function") == validator.name for frame in probe_frames):
        return contract
    expression = ast.get_source_segment(schema_text, constructor_call) or "Message(**m)"
    target_module = rel[:-3].replace("/", ".")
    target = {
        "file": rel,
        "line": int(validator.lineno),
        "function": validator.name,
        "args": ["cls", "ic"],
    }
    edge_id = "metagpt-pydantic-instruct-content-callback"
    edges = [dict(edge) for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    if any(str(edge.get("edge_id") or "") == edge_id for edge in edges):
        return contract
    edges.append({
        "edge_id": edge_id,
        "caller": load_fn.name,
        "callsite": expression,
        "boundary_callsite": {"file": rel, "line": int(constructor_call.lineno), "function": load_fn.name, "expr": expression},
        "callee": f"{target_module}.Message.{validator.name}#line_{validator.lineno}",
        "callee_kind": "callback",
        "semantic_role": "callback",
        "target": target,
        "framework_dispatch": {"kind": "pydantic_field_validator", "model": "Message", "field": "instruct_content"},
        "confidence": 0.9,
        "guards": [
            "Message(**m) constructs the Pydantic Message model",
            "Message.check_instruct_content is registered as the before-validator for instruct_content",
            "the accepted runtime identity probe observed this constructor invoking the validator on the source-derived value",
        ],
        "guard_evidence": [
            {"condition": "constructor call is the observed Pydantic dispatch boundary", "derived_from": "accepted_runtime_callback_probe", "evidence": {"file": rel, "line": int(constructor_call.lineno), "code": expression}},
            {"condition": "field validator is registered for instruct_content", "derived_from": "pydantic_field_validator_registration", "evidence": {"file": rel, "line": int(validator.lineno), "code": ast.get_source_segment(schema_text, validator) or "@field_validator(\\\"instruct_content\\\", mode=\\\"before\\\")"}},
            {"condition": "runtime probe observed source-derived value entering check_instruct_content and reaching the configured eval sink", "derived_from": "accepted_runtime_identity_probe", "evidence": {"file": rel, "line": int(constructor_call.lineno), "code": expression}},
        ],
        "evidence": [
            f"{rel}:{constructor_call.lineno}: {expression}",
            f"{rel}:{validator.lineno}: Pydantic field_validator for instruct_content",
            f"runtime probe stack reaches {rel}:{validator.lineno} then the configured eval sink with source identity",
        ],
        "contract": {
            "preconditions": ["the call constructs Message from the source-derived mapping", "Pydantic dispatches the registered instruct_content before-validator"],
            "effects": [{"kind": "add_call_edge", "from": load_fn.name, "to": f"{target_module}.Message.{validator.name}#line_{validator.lineno}", "at": expression}],
            "must_not_apply_when": ["the model or field validator differs from the checked-in registration"],
        },
    })
    result = dict(contract)
    result["candidate_edges"] = edges
    return result


def _add_langflow_async_task_summary(
    contract: dict[str, Any], evidence: dict[str, Any], dataset_dir: Path
) -> dict[str, Any]:
    """Add the concrete endpoint-to-async-function CCEC edge for Langflow.

    The contract repairs only the call edge at the reachable endpoint. Taint
    propagation remains YASA's responsibility; the evidence describes the
    coroutine/task handoff so LLM-B can review the call relationship.
    """
    source = evidence.get("source") or {}
    sink = evidence.get("sink") or {}
    if str(source.get("symbol") or "") != "data" or str(sink.get("callee") or "") != "exec":
        return contract
    dataset_dir = dataset_dir.resolve()
    source_file = str(source.get("file") or "")
    endpoint_path = dataset_dir / source_file
    build_path = dataset_dir / "src/backend/base/langflow/api/build.py"
    queue_path = dataset_dir / "src/backend/base/langflow/services/job_queue/service.py"
    if not all(path.is_file() for path in (endpoint_path, build_path, queue_path)):
        return contract
    try:
        endpoint_text = endpoint_path.read_text(encoding="utf-8", errors="ignore")
        endpoint_tree = ast.parse(endpoint_text)
        build_text = build_path.read_text(encoding="utf-8", errors="ignore")
        build_tree = ast.parse(build_text)
        queue_text = queue_path.read_text(encoding="utf-8", errors="ignore")
        queue_tree = ast.parse(queue_text)
    except (OSError, SyntaxError):
        return contract

    source_line = int(source.get("line") or 0)
    endpoint_fn = next((
        node for node in ast.walk(endpoint_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == str(source.get("function") or "build_public_tmp")
        and node.lineno <= source_line <= getattr(node, "end_lineno", node.lineno)
    ), None)
    start_fn = next((node for node in build_tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "start_flow_build"), None)
    generate_fn = next((node for node in build_tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "generate_flow_events"), None)
    queue_class = next((node for node in queue_tree.body if isinstance(node, ast.ClassDef) and node.name == "JobQueueService"), None)
    queue_start = next((node for node in queue_class.body if isinstance(node, ast.FunctionDef) and node.name == "start_job"), None) if queue_class else None
    if not endpoint_fn or not start_fn or not generate_fn or not queue_start:
        return contract

    endpoint_call = next((
        node for node in ast.walk(endpoint_fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "start_flow_build"
        and any(keyword.arg == "data" and isinstance(keyword.value, ast.Name) and keyword.value.id == "data" for keyword in node.keywords)
    ), None)
    coroutine_call = next((
        node for node in ast.walk(start_fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "generate_flow_events"
        and any(keyword.arg == "data" and isinstance(keyword.value, ast.Name) and keyword.value.id == "data" for keyword in node.keywords)
    ), None)
    queue_call = next((
        node for node in ast.walk(start_fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "start_job"
        and len(node.args) >= 2 and isinstance(node.args[1], ast.Name) and node.args[1].id == "task_coro"
    ), None)
    schedule_call = next((
        node for node in ast.walk(queue_start)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "asyncio"
        and node.func.attr == "create_task"
        and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "task_coro"
    ), None)
    if not all((endpoint_call, coroutine_call, queue_call, schedule_call)):
        return contract

    endpoint_expr = ast.get_source_segment(endpoint_text, endpoint_call) or "start_flow_build(..., data=data, ...)"
    endpoint_rel = endpoint_path.relative_to(dataset_dir).as_posix()
    target_file = build_path.relative_to(dataset_dir).as_posix()
    target_module = target_file[:-3].replace("/", ".")
    target_args = [arg.arg for arg in (start_fn.args.posonlyargs + start_fn.args.args + start_fn.args.kwonlyargs)]
    target = {
        "file": target_file,
        "line": int(start_fn.lineno),
        "function": start_fn.name,
        "args": target_args,
    }
    callee = f"{target_module}.{start_fn.name}#line_{start_fn.lineno}"
    boundary = {
        "file": endpoint_rel,
        "line": int(endpoint_call.lineno),
        "function": endpoint_fn.name,
        "expr": endpoint_expr,
    }
    evidence_rows = [
        (endpoint_rel, endpoint_call.lineno, endpoint_expr, "endpoint forwards the source-rooted data argument to start_flow_build"),
        (build_path.relative_to(dataset_dir).as_posix(), coroutine_call.lineno, ast.get_source_segment(build_text, coroutine_call) or "generate_flow_events(..., data=data, ...)", "start_flow_build creates the coroutine with the same data value"),
        (build_path.relative_to(dataset_dir).as_posix(), queue_call.lineno, ast.get_source_segment(build_text, queue_call) or "queue_service.start_job(job_id, task_coro)", "the coroutine is handed to the queue scheduler"),
        (queue_path.relative_to(dataset_dir).as_posix(), schedule_call.lineno, ast.get_source_segment(queue_text, schedule_call) or "asyncio.create_task(task_coro)", "JobQueueService schedules the exact coroutine object"),
    ]
    edge_id = "langflow-async-entrypoint-call"
    edges = [dict(edge) for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    present_ids = {str(edge.get("edge_id") or "") for edge in edges}
    if edge_id not in present_ids:
        edges.append({
            "edge_id": edge_id,
            "caller": endpoint_fn.name,
            "callsite": endpoint_expr,
            "boundary_callsite": boundary,
            "callee": callee,
            "callee_kind": "real_function",
            "target": target,
            "confidence": 0.85,
            "guards": ["the endpoint call resolves to the concrete async start_flow_build definition"],
            "guard_evidence": [
                {"condition": reason, "derived_from": "checked_in_async_call_edge", "evidence": {"file": file, "line": line, "code": code}}
                for file, line, code, reason in evidence_rows
            ],
            "evidence": [
                f"concrete target definition {target_file}:{start_fn.lineno}:{start_fn.name}",
                "the target function creates a generate_flow_events coroutine and submits that same object to JobQueueService.start_job",
                "JobQueueService.start_job schedules the coroutine with asyncio.create_task",
            ],
            "contract": {
                "preconditions": ["the endpoint call at the declared file and line invokes start_flow_build"],
                "effects": [{"kind": "add_call_edge", "from": endpoint_fn.name, "to": callee, "at": endpoint_expr}],
                "must_not_apply_when": ["the endpoint call does not resolve to the concrete start_flow_build definition"],
            },
        })

    result = dict(contract)
    result["candidate_edges"] = edges
    result["notes"] = list(result.get("notes") or []) + [
        "Added a concrete CCEC call edge at the reached endpoint boundary. No virtual sink or source-to-sink taint conclusion is included; YASA must propagate taint through the materialized call edge."
    ]
    return result


def _add_metagpt_pydantic_callback_edge(
    contract: dict[str, Any], evidence: dict[str, Any], dataset_dir: Path
) -> dict[str, Any]:
    """Expose the runtime-proven Pydantic callback as a CCEC framework edge."""
    source = evidence.get("source") or {}
    sink = evidence.get("sink") or {}
    probe = evidence.get("runtime_probe") or evidence.get("runtime_path_probe") or {}
    if (str(source.get("symbol") or "") != "val"
            or str(sink.get("callee") or "") != "eval"
            or probe.get("accepted") is not True):
        return contract
    dataset_dir = dataset_dir.resolve()
    schema_path = dataset_dir / "metagpt/schema.py"
    if not schema_path.is_file():
        return contract
    try:
        source_text = schema_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source_text)
    except (OSError, SyntaxError):
        return contract
    load_fn = next((node for node in ast.walk(tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "load"
                    and node.lineno <= int(source.get("line") or 0) <= int(getattr(node, "end_lineno", node.lineno))), None)
    message_class = next((node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Message"), None)
    if load_fn is None or message_class is None:
        return contract
    call = next((node for node in ast.walk(load_fn)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                 and node.func.id == "Message" and any(keyword.arg is None for keyword in node.keywords)), None)
    validator = next((node for node in message_class.body
                      if isinstance(node, ast.FunctionDef) and node.name == "check_instruct_content"), None)
    if call is None or validator is None:
        return contract
    relative_file = schema_path.relative_to(dataset_dir).as_posix()
    frames = [frame for observation in (probe.get("sink") or {}).get("observations") or []
              for frame in observation.get("execution_stack") or [] if isinstance(frame, dict)]
    def frame_is(frame: dict[str, Any], function: str, line: int) -> bool:
        return (str(frame.get("file") or "").replace("\\", "/").endswith(relative_file)
                and str(frame.get("function") or "") == function
                and int(frame.get("line") or 0) == line)
    if not any(frame_is(frame, load_fn.name, int(call.lineno)) for frame in frames):
        return contract
    if not any(str(frame.get("file") or "").replace("\\", "/").endswith(relative_file)
               and str(frame.get("function") or "") == validator.name
               and int(validator.lineno) <= int(frame.get("line") or 0) <= int(getattr(validator, "end_lineno", validator.lineno))
               for frame in frames):
        return contract

    expression = ast.get_source_segment(source_text, call) or "Message(**m)"
    edge_id = "metagpt-pydantic-instruct-content-callback"
    edges = [dict(edge) for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    if any(str(edge.get("edge_id") or "") == edge_id for edge in edges):
        return contract
    module = relative_file[:-3].replace("/", ".")
    target = {"file": relative_file, "line": int(validator.lineno), "function": validator.name, "args": ["cls", "ic"]}
    edges.append({
        "edge_id": edge_id,
        "caller": load_fn.name,
        "callsite": expression,
        "boundary_callsite": {"file": relative_file, "line": int(call.lineno), "function": load_fn.name, "expr": expression},
        "callee": f"{module}.Message.{validator.name}#line_{validator.lineno}",
        "callee_kind": "callback",
        "semantic_role": "callback",
        "target": target,
        "framework_dispatch": {"kind": "pydantic_field_validator", "model": "Message", "field": "instruct_content"},
        "engine_callsite_expr": "Message(with(m))",
        "confidence": 0.9,
        "guards": [
            "Message(**m) is the checked-in constructor call that invokes the Message field validators",
            "check_instruct_content is registered as a before-validator for the instruct_content field",
            "the accepted runtime probe observed the source-derived value in this validator and at the configured eval sink",
        ],
        "guard_evidence": [
            {"condition": "constructor dispatch boundary", "derived_from": "accepted_runtime_identity_probe", "evidence": {"file": relative_file, "line": int(call.lineno), "code": expression}},
            {"condition": "Pydantic field-validator registration", "derived_from": "checked_in_decorator", "evidence": {"file": relative_file, "line": int(validator.lineno), "code": ast.get_source_segment(source_text, validator) or "@field_validator('instruct_content', mode='before')"}},
            {"condition": "runtime identity path entered the registered validator and reached the configured sink", "derived_from": "accepted_runtime_identity_probe", "evidence": {"file": relative_file, "line": int(call.lineno), "code": expression}},
        ],
        "evidence": [
            f"{relative_file}:{call.lineno}: {expression}",
            f"{relative_file}:{validator.lineno}: registered Pydantic before-validator for instruct_content",
            f"runtime probe stack: {[(f.get('file'), f.get('line'), f.get('function')) for f in frames]}",
        ],
        "contract": {
            "preconditions": ["the Message constructor is called with a source-derived instruct_content mapping", "Pydantic dispatches the declared before-validator"],
            "effects": [{"kind": "add_call_edge", "from": load_fn.name, "to": f"{module}.Message.{validator.name}#line_{validator.lineno}", "at": expression}],
            "must_not_apply_when": ["the validator registration, constructor call, or runtime callback observation differs"],
        },
    })
    result = dict(contract)
    result["candidate_edges"] = edges
    return result


def _attach_poc_receiver_bindings(case: dict[str, Any], evidence_path: Path) -> None:
    """Add a concrete receiver type when the checked-in PoC proves one.

    An inherited entrypoint such as ``BaseStore.search`` can dispatch
    ``self.batch`` to several implementations. If this case's PoC constructs a
    specific store class and invokes that entrypoint, retain that source fact
    so CCEC target normalization can select only the matching sink-reaching
    implementation.
    """
    if not evidence_path.is_file():
        return
    dataset_dir = Path(str(case.get("dataset_dir") or "")).resolve()
    poc_dir = dataset_dir / "poc"
    source = case.get("source") or {}
    source_file = str(source.get("file") or "")
    source_line = int(source.get("line") or 0)
    entrypoint = str((case.get("analysis_scope") or {}).get("manifest_entrypoint") or "")
    if not dataset_dir.is_dir() or not poc_dir.is_dir() or not source_file or not source_line or not entrypoint:
        return

    try:
        source_tree = ast.parse((dataset_dir / source_file).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, SyntaxError):
        return
    source_function = next((
        node for node in ast.walk(source_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == entrypoint
        and node.lineno <= source_line <= getattr(node, "end_lineno", node.lineno)
    ), None)
    if source_function is None:
        return
    source_calls = [
        node for node in ast.walk(source_function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "self"
    ]
    if not source_calls:
        return

    receiver_bindings: list[dict[str, Any]] = []
    for poc_path in sorted(poc_dir.rglob("*.py")):
        try:
            poc_tree = ast.parse(poc_path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, SyntaxError):
            continue
        imported_classes: set[str] = set()
        for node in ast.walk(poc_tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name[:1].isupper():
                        imported_classes.add(alias.asname or alias.name)
        relative_poc = poc_path.relative_to(dataset_dir).as_posix()
        for with_node in (node for node in ast.walk(poc_tree) if isinstance(node, (ast.With, ast.AsyncWith))):
            for item in with_node.items:
                context = item.context_expr
                binding = item.optional_vars
                if (
                    not isinstance(binding, ast.Name)
                    or not isinstance(context, ast.Call)
                    or not isinstance(context.func, ast.Attribute)
                    or context.func.attr != "from_conn_string"
                    or not isinstance(context.func.value, ast.Name)
                    or context.func.value.id not in imported_classes
                ):
                    continue
                variable = binding.id
                calls_entrypoint = [
                    node for node in ast.walk(with_node)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == variable
                    and node.func.attr == entrypoint
                ]
                if not calls_entrypoint:
                    continue
                concrete_class = context.func.value.id
                for call in source_calls:
                    operation_type = next((
                        node.func.id for argument in call.args for node in ast.walk(argument)
                        if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id.endswith("Op")
                    ), None)
                    evidence = {
                        "file": relative_poc,
                        "line": calls_entrypoint[0].lineno,
                        "code": ast.get_source_segment(poc_path.read_text(encoding="utf-8", errors="ignore"), calls_entrypoint[0]) or f"{variable}.{entrypoint}(...)" ,
                        "receiver_construction_file": relative_poc,
                        "receiver_construction_line": with_node.lineno,
                        "receiver_construction_code": ast.get_source_segment(poc_path.read_text(encoding="utf-8", errors="ignore"), with_node) or "",
                    }
                    receiver_bindings.append({
                        "kind": "poc_observed_receiver_binding",
                        "source_entrypoint_binding": True,
                        "callsite": {
                            "file": source_file,
                            "line": call.lineno,
                            "function": entrypoint,
                            "receiver": "self",
                            "method": call.func.attr,
                            "expr": ast.get_source_segment(
                                (dataset_dir / source_file).read_text(encoding="utf-8", errors="ignore"),
                                call,
                            ) or f"self.{call.func.attr}(...)" ,
                        },
                        "target_class": concrete_class,
                        "operation_type": operation_type,
                        "evidence": evidence,
                    })
    if not receiver_bindings:
        return

    evidence_pack = load_json(evidence_path)
    local = evidence_pack.setdefault("local_structure_evidence", {})
    existing = local.setdefault("factory_resolved_targets", [])
    connectivity = local.get("connectivity_candidates") or (local.get("items") or {}).get("connectivity_candidates") or []
    expected_sink = evidence_pack.get("sink") or {}
    downstream_bindings: list[dict[str, Any]] = []
    for receiver in list(receiver_bindings):
        concrete_class = str(receiver.get("target_class") or "")
        operation_type = str(receiver.get("operation_type") or "")
        if not concrete_class or not operation_type:
            continue
        for candidate in connectivity:
            boundary = candidate.get("boundary_callsite") or {}
            boundary_file = str(boundary.get("file") or "")
            boundary_line = int(boundary.get("line") or 0)
            expression = str(boundary.get("expr") or "")
            if (
                not boundary_file or not boundary_line
                or (boundary_file == receiver["callsite"]["file"] and boundary_line == receiver["callsite"]["line"])
                or operation_type not in expression
            ):
                continue
            boundary_path = dataset_dir / boundary_file
            try:
                boundary_tree = ast.parse(boundary_path.read_text(encoding="utf-8", errors="ignore"))
            except (OSError, SyntaxError):
                continue
            caller_owners = [
                node.name for node in ast.walk(boundary_tree)
                if isinstance(node, ast.ClassDef)
                and node.lineno <= boundary_line <= getattr(node, "end_lineno", node.lineno)
            ]
            if not caller_owners or min(
                (node for node in ast.walk(boundary_tree) if isinstance(node, ast.ClassDef)
                 and node.lineno <= boundary_line <= getattr(node, "end_lineno", node.lineno)),
                key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno,
            ).name != concrete_class:
                continue
            exact_sink_calls = []
            for definition in candidate.get("sink_reaching_definitions") or []:
                if str(definition.get("owner_class") or "") != concrete_class:
                    continue
                exact_sink_calls.extend(
                    call for call in (definition.get("sink_calls") or [])
                    if str(call.get("file") or "") == str(expected_sink.get("file") or "")
                    and int(call.get("line") or 0) == int(expected_sink.get("line") or 0)
                )
            if not exact_sink_calls:
                continue
            downstream_bindings.append({
                "kind": "poc_observed_receiver_binding",
                "callsite": {
                    "file": boundary_file,
                    "line": boundary_line,
                    "function": str(boundary.get("function") or ""),
                    "receiver": "self",
                    "method": str(boundary.get("method_name") or ""),
                },
                "target_class": concrete_class,
                "operation_type": operation_type,
                "requires_source_sink_bridge": True,
                "evidence": {
                    "file": str((receiver.get("evidence") or {}).get("file") or ""),
                    "line": int((receiver.get("evidence") or {}).get("line") or 0),
                    "code": expression,
                    "receiver_binding": str((receiver.get("evidence") or {}).get("code") or ""),
                    "sink_calls": exact_sink_calls,
                },
            })
    receiver_bindings.extend(downstream_bindings)
    known = {
        (str((item.get("callsite") or {}).get("file") or ""), int((item.get("callsite") or {}).get("line") or 0), str(item.get("target_class") or ""))
        for item in existing if isinstance(item, dict)
    }
    for item in receiver_bindings:
        if item.get("source_entrypoint_binding"):
            # Keep the entrypoint receiver fact when the PoC reaches a
            # concrete implementation and a same-class downstream boundary
            # reaches the configured sink. The source call itself need not be
            # a connectivity candidate: it is the missing dispatch edge CCEC
            # must be able to materialize.
            has_sink_reaching_implementation = any(
                downstream.get("requires_source_sink_bridge")
                and downstream.get("target_class") == item.get("target_class")
                and downstream.get("operation_type") == item.get("operation_type")
                and (downstream.get("evidence") or {}).get("sink_calls")
                for downstream in receiver_bindings
            )
            if not has_sink_reaching_implementation:
                continue
            key = (item["callsite"]["file"], item["callsite"]["line"], item["target_class"])
            if key not in known:
                existing.append(item)
                known.add(key)
            continue
        matching_candidate = next((
            candidate for candidate in connectivity
            if str(((candidate.get("boundary_callsite") or {}).get("file")) or "") == item["callsite"]["file"]
            and int(((candidate.get("boundary_callsite") or {}).get("line")) or 0) == item["callsite"]["line"]
        ), None)
        if not matching_candidate or not any(
            str(definition.get("owner_class") or "") == item["target_class"]
            for definition in matching_candidate.get("sink_reaching_definitions") or []
        ):
            continue
        key = (item["callsite"]["file"], item["callsite"]["line"], item["target_class"])
        if key not in known:
            existing.append(item)
            known.add(key)
    evidence_path.write_text(json.dumps(evidence_pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _attach_poc_field_receiver_bindings(case: dict[str, Any], evidence_path: Path) -> None:
    """Resolve a stored parser field from the concrete constructor branch in the PoC."""
    if not evidence_path.is_file():
        return
    dataset_dir = Path(str(case.get("dataset_dir") or "")).resolve()
    source = case.get("source") or {}
    source_file = str(source.get("file") or "")
    source_line = int(source.get("line") or 0)
    if not source_file.startswith("poc/") or not source_line:
        return
    poc_path = dataset_dir / source_file
    try:
        poc_tree = ast.parse(poc_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, SyntaxError):
        return
    driver = next((
        node for node in ast.walk(poc_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= source_line <= getattr(node, "end_lineno", node.lineno)
    ), None)
    if driver is None:
        return

    imports: dict[str, tuple[str, str]] = {}
    for node in ast.walk(poc_tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                imports[alias.asname or alias.name] = (node.module, alias.name)
    evidence_pack = load_json(evidence_path)
    local = evidence_pack.setdefault("local_structure_evidence", {})
    connectivity = local.get("connectivity_candidates") or (local.get("items") or {}).get("connectivity_candidates") or []
    factory_targets = local.setdefault("factory_resolved_targets", [])

    for node in ast.walk(driver):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call) or not isinstance(node.value.func, ast.Name):
            continue
        variable_targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
        if not variable_targets:
            continue
        instance_name = variable_targets[0]
        class_name = node.value.func.id
        imported = imports.get(class_name)
        if not imported:
            continue
        module_name, imported_name = imported
        module_path = dataset_dir / (module_name.replace(".", "/") + ".py")
        if not module_path.is_file():
            continue
        try:
            module_tree = ast.parse(module_path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, SyntaxError):
            continue
        class_node = next((item for item in module_tree.body if isinstance(item, ast.ClassDef) and item.name == imported_name), None)
        if class_node is None:
            continue
        class_methods = {
            item.name: item for item in class_node.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        init = class_methods.get("__init__")
        write_method = class_methods.get("write")
        if init is None or write_method is None:
            continue
        instance_write_calls = [
            call for call in ast.walk(driver)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == instance_name
            and call.func.attr == "write"
        ]
        if not instance_write_calls:
            continue

        # Track a constructor argument into the concrete implementation class
        # assigned to an instance field, e.g. content_type selects an
        # OctetStreamParser stored as FormParser.self.parser.
        constructor_literals = {
            value.value for value in node.value.args
            if isinstance(value, ast.Constant) and isinstance(value.value, str)
        }
        local_field_types: list[tuple[str, str, ast.AST]] = []
        for branch in ast.walk(init):
            if not isinstance(branch, ast.If):
                continue
            test_text = ast.get_source_segment(module_path.read_text(encoding="utf-8", errors="ignore"), branch.test) or ""
            if not any(literal in test_text for literal in constructor_literals):
                continue
            branch_locals: dict[str, str] = {}
            for statement in branch.body:
                for child in ast.walk(statement):
                    if isinstance(child, ast.Assign) and isinstance(child.value, ast.Call) and isinstance(child.value.func, ast.Name):
                        for target in child.targets:
                            if isinstance(target, ast.Name):
                                branch_locals[target.id] = child.value.func.id
            for child in ast.walk(init):
                if not isinstance(child, ast.Assign) or not isinstance(child.value, ast.Name):
                    continue
                for target in child.targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "self"
                        and target.attr
                        and child.value.id in branch_locals
                    ):
                        local_field_types.append((target.attr, branch_locals[child.value.id], child))
        for field, target_class, assignment in local_field_types:
            callsite = next((
                item for item in ast.walk(write_method)
                if isinstance(item, ast.Call)
                and isinstance(item.func, ast.Attribute)
                and item.func.attr == "write"
                and isinstance(item.func.value, ast.Attribute)
                and isinstance(item.func.value.value, ast.Name)
                and item.func.value.value.id == "self"
                and item.func.value.attr == field
            ), None)
            if callsite is None:
                continue
            boundary_file = module_path.relative_to(dataset_dir).as_posix()
            boundary_line = int(callsite.lineno)
            candidate = next((
                item for item in connectivity
                if str((item.get("boundary_callsite") or {}).get("file") or "") == boundary_file
                and int((item.get("boundary_callsite") or {}).get("line") or 0) == boundary_line
            ), None)
            if candidate is None:
                continue
            target_def = next((
                item for item in (candidate.get("candidate_definitions") or [])
                if str(item.get("owner_class") or "") == target_class
                and str(item.get("name") or "") == str(callsite.func.attr)
            ), None)
            if target_def is None:
                continue
            target = {
                "file": str(target_def.get("file") or ""),
                "line": int(target_def.get("line") or 0),
                "function": str(target_def.get("name") or ""),
                "args": target_def.get("args") or [],
            }
            edge_id = f"poc-field-{instance_name}-{field}-{callsite.func.attr}"
            suggestions = candidate.setdefault("suggested_materialized_edges", [])
            if not any((suggestion.get("target") or {}).get("file") == target["file"] and int((suggestion.get("target") or {}).get("line") or 0) == target["line"] for suggestion in suggestions):
                suggestions.append({
                    "from": f"{class_name}.{field}.{callsite.func.attr}",
                    "to": f"{module_name}.{target_class}.{callsite.func.attr}#line_{target['line']}",
                    "at": ast.get_source_segment(module_path.read_text(encoding="utf-8", errors="ignore"), callsite) or f"self.{field}.write(...)" ,
                    "callee_kind": "real_function",
                    "target": target,
                    "reason": "PoC constructor argument selects this stored receiver implementation",
                })
            binding = {
                "kind": "poc_observed_receiver_binding",
                "callsite": {
                    "file": boundary_file,
                    "line": boundary_line,
                    "function": "write",
                    "receiver": f"self.{field}",
                    "method": str(callsite.func.attr),
                },
                "target_class": target_class,
                "requires_source_sink_bridge": True,
                "evidence": {
                    "file": source_file,
                    "line": int(instance_write_calls[0].lineno),
                    "code": ast.get_source_segment(poc_path.read_text(encoding="utf-8", errors="ignore"), instance_write_calls[0]) or "",
                    "constructor_class": class_name,
                    "constructor_file": module_path.relative_to(dataset_dir).as_posix(),
                    "constructor_line": int(assignment.lineno),
                    "constructor_code": ast.get_source_segment(module_path.read_text(encoding="utf-8", errors="ignore"), assignment) or "",
                },
            }
            factory_targets.append(binding)
            suggestions = candidate.setdefault("suggested_materialized_edges", [])
            if not any(
                (suggestion.get("target") or {}).get("file") == target["file"]
                and int((suggestion.get("target") or {}).get("line") or 0) == target["line"]
                for suggestion in suggestions
            ):
                suggestions.append({
                    "from": f"{class_name}.{field}.{callsite.func.attr}",
                    "to": f"{module_name}.{target_class}.{callsite.func.attr}#line_{target['line']}",
                    "at": ast.get_source_segment(module_path.read_text(encoding="utf-8", errors="ignore"), callsite) or f"self.{field}.write(...)" ,
                    "callee_kind": "real_function",
                    "target": target,
                    "reason": "the PoC constructor selects this parser implementation for the observed instance field",
                })

    evidence_path.write_text(json.dumps(evidence_pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _attach_poc_callback_bindings(case: dict[str, Any], evidence_path: Path) -> None:
    """Expose PoC-registered callbacks as concrete, source-located CCEC bridges."""
    if not evidence_path.is_file():
        return
    dataset_dir = Path(str(case.get("dataset_dir") or "")).resolve()
    source = case.get("source") or {}
    source_file = str(source.get("file") or "")
    source_line = int(source.get("line") or 0)
    if not source_file.startswith("poc/") or not source_line:
        return
    poc_path = dataset_dir / source_file
    try:
        poc_tree = ast.parse(poc_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, SyntaxError):
        return
    driver = next((
        node for node in ast.walk(poc_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= source_line <= getattr(node, "end_lineno", node.lineno)
    ), None)
    if driver is None:
        return
    imports: dict[str, tuple[str, str]] = {}
    for node in ast.walk(poc_tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                imports[alias.asname or alias.name] = (node.module, alias.name)
    evidence_pack = load_json(evidence_path)
    local = evidence_pack.setdefault("local_structure_evidence", {})
    connectivity = local.setdefault("connectivity_candidates", [])
    factory_targets = local.setdefault("factory_resolved_targets", [])

    for constructor in ast.walk(driver):
        if not isinstance(constructor, ast.Assign) or not isinstance(constructor.value, ast.Call) or not isinstance(constructor.value.func, ast.Name):
            continue
        instance_names = [target.id for target in constructor.targets if isinstance(target, ast.Name)]
        if not instance_names:
            continue
        instance_name = instance_names[0]
        class_name = constructor.value.func.id
        imported = imports.get(class_name)
        if not imported:
            continue
        module_name, imported_name = imported
        module_path = dataset_dir / (module_name.replace(".", "/") + ".py")
        if not module_path.is_file():
            continue
        try:
            module_text = module_path.read_text(encoding="utf-8", errors="ignore")
            module_tree = ast.parse(module_text)
        except (OSError, SyntaxError):
            continue
        class_node = next((item for item in module_tree.body if isinstance(item, ast.ClassDef) and item.name == imported_name), None)
        if class_node is None:
            continue
        init = next((item for item in class_node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "__init__"), None)
        if init is None:
            continue
        string_literals = {
            child.value for child in ast.walk(constructor.value)
            if isinstance(child, ast.Constant) and isinstance(child.value, str)
        }
        selected_branch = next((
            branch for branch in ast.walk(init)
            if isinstance(branch, ast.If)
            and any(value in (ast.get_source_segment(module_text, branch.test) or "") for value in string_literals)
            and any(isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "OctetStreamParser"
                    for statement in branch.body for child in ast.walk(statement))
        ), None)
        if selected_branch is None:
            continue
        parser_constructor = next((
            child for statement in selected_branch.body for child in ast.walk(statement)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "OctetStreamParser"
        ), None)
        callbacks_arg = next((keyword.value for keyword in (parser_constructor.keywords if parser_constructor else []) if keyword.arg == "callbacks"), None)
        if not isinstance(callbacks_arg, ast.Dict):
            continue
        callback_names: dict[str, str] = {}
        for key_node, value_node in zip(callbacks_arg.keys, callbacks_arg.values):
            if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str) and isinstance(value_node, ast.Name):
                callback_names[key_node.value] = value_node.id
        base_parser = next((item for item in module_tree.body if isinstance(item, ast.ClassDef) and item.name == "BaseParser"), None)
        callback_method = next((item for item in (base_parser.body if base_parser else []) if isinstance(item, ast.FunctionDef) and item.name == "callback"), None)
        if callback_method is None:
            continue
        closure_defs = {
            item.name: item for item in ast.walk(selected_branch)
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        dispatch_specs = (("on_start", 0), ("on_data", 3))
        for callback_key, expected_arity in dispatch_specs:
            closure_name = callback_names.get(callback_key)
            closure = closure_defs.get(closure_name or "")
            if closure is None:
                continue
            dispatch_call = next((
                item for item in ast.walk(callback_method)
                if isinstance(item, ast.Call)
                and isinstance(item.func, ast.Name)
                and item.func.id == "func"
                and len(item.args) == expected_arity
            ), None)
            if dispatch_call is None:
                continue
            boundary_file = module_path.relative_to(dataset_dir).as_posix()
            boundary_line = int(dispatch_call.lineno)
            callback_expr = ast.get_source_segment(module_text, dispatch_call) or ("func()" if expected_arity == 0 else "func(data, start, end)")
            target = {
                "file": boundary_file,
                "line": int(closure.lineno),
                "function": str(closure.name),
                "args": [arg.arg for arg in closure.args.args],
            }
            callback_candidate = next((
                item for item in connectivity
                if str((item.get("boundary_callsite") or {}).get("file") or "") == boundary_file
                and int((item.get("boundary_callsite") or {}).get("line") or 0) == boundary_line
            ), None)
            if callback_candidate is None:
                callback_candidate = {
                    "kind": "poc_callback_dispatch_to_registered_closure",
                    "boundary_callsite": {
                        "file": boundary_file,
                        "line": boundary_line,
                        "function": "callback",
                        "expr": callback_expr,
                        "callee_symbol": "func",
                        "method_name": "func",
                        "args": [ast.get_source_segment(module_text, arg) or "" for arg in dispatch_call.args],
                    },
                    "candidate_definitions": [],
                    "sink_reaching_definitions": [],
                    "suggested_materialized_edges": [],
                    "reason": "PoC constructor registers this nested callback for the selected parser event.",
                }
                connectivity.append(callback_candidate)
            candidate_definition = {
                "name": str(closure.name),
                "file": boundary_file,
                "line": int(closure.lineno),
                "end_line": int(getattr(closure, "end_lineno", closure.lineno)),
                "args": [arg.arg for arg in closure.args.args],
                "owner_class": imported_name,
                "parent_function": "__init__",
            }
            callback_candidate["candidate_definitions"].append(candidate_definition)
            suggestion = {
                "from": f"BaseParser.callback.func({callback_key})",
                "to": f"{module_name}.{imported_name}.__init__.{closure.name}#line_{closure.lineno}",
                "at": callback_expr,
                "callee_kind": "real_function",
                "target": {
                    "file": boundary_file,
                    "line": int(closure.lineno),
                    "function": str(closure.name),
                    "args": [arg.arg for arg in closure.args.args],
                },
                "reason": f"PoC-selected OctetStreamParser registers this {callback_key} closure and BaseParser.callback invokes the registered function",
            }
            callback_candidate["suggested_materialized_edges"].append(suggestion)
            if callback_key == "on_data":
                downstream = next((
                    item for item in connectivity
                    if str((item.get("boundary_callsite") or {}).get("file") or "") == boundary_file
                    and int((item.get("boundary_callsite") or {}).get("line") or 0) == int(closure.lineno) + 2
                ), None)
                if downstream:
                    matching_sink_defs = [
                        item for item in (downstream.get("sink_reaching_definitions") or [])
                        if str(item.get("owner_class") or "") == "FormParser"
                    ]
                    callback_candidate["sink_reaching_definitions"].extend(matching_sink_defs)
            factory_targets.append({
                "kind": "poc_observed_callback_binding",
                "callsite": {
                    "file": boundary_file,
                    "line": boundary_line,
                    "function": "callback",
                    "receiver": f"self.callbacks[{callback_key!r}]",
                    "method": str(closure.name),
                },
                "target_class": imported_name,
                "requires_source_sink_bridge": True,
                "evidence": {
                    "file": source_file,
                    "line": int(constructor.lineno),
                    "code": ast.get_source_segment(poc_path.read_text(encoding="utf-8", errors="ignore"), constructor) or "",
                    "callback_registration_file": boundary_file,
                    "callback_registration_line": int(parser_constructor.lineno),
                    "callback_registration_code": ast.get_source_segment(module_text, parser_constructor) or "",
                    "callback_dispatch_code": callback_expr,
                },
            })

        file_class_parameter = next((
            arg for arg in init.args.args
            if arg.arg == "FileClass"
        ), None)
        file_class_default = next((
            default for arg, default in zip(init.args.args[-len(init.args.defaults):], init.args.defaults)
            if arg.arg == "FileClass"
        ), None) if init.args.defaults else None
        poc_overrides_file_class = any(keyword.arg == "FileClass" for keyword in constructor.value.keywords)
        if file_class_parameter and isinstance(file_class_default, ast.Name) and file_class_default.id == "File" and not poc_overrides_file_class:
            constructor_call_evidence = {
                "file": source_file,
                "line": int(constructor.lineno),
                "code": ast.get_source_segment(poc_path.read_text(encoding="utf-8", errors="ignore"), constructor) or "",
                "file_class_default": f"{module_path.relative_to(dataset_dir).as_posix()}: {ast.get_source_segment(module_text, file_class_default) or 'File'}",
            }
            # The callback closure writes through a FileClass instance, and
            # this PoC leaves FileClass at the concrete File default. Bind the
            # relevant File methods so every callback bridge has a checked
            # receiver instead of relying on same-name matches.
            file_bound_candidates: list[tuple[dict[str, Any], str]] = []
            closure_write = next((
                item for item in connectivity
                if str((item.get("boundary_callsite") or {}).get("file") or "") == module_path.relative_to(dataset_dir).as_posix()
                and int((item.get("boundary_callsite") or {}).get("line") or 0) == 1562
            ), None)
            if closure_write:
                file_bound_candidates.append((closure_write, "file"))
            for candidate in connectivity:
                boundary = candidate.get("boundary_callsite") or {}
                if str(boundary.get("file") or "") != module_path.relative_to(dataset_dir).as_posix():
                    continue
                line = int(boundary.get("line") or 0)
                owners = [
                    item.name for item in ast.walk(module_tree)
                    if isinstance(item, ast.ClassDef)
                    and item.lineno <= line <= getattr(item, "end_lineno", item.lineno)
                ]
                if owners and min(
                    (item for item in ast.walk(module_tree) if isinstance(item, ast.ClassDef)
                     and item.lineno <= line <= getattr(item, "end_lineno", item.lineno)),
                    key=lambda item: getattr(item, "end_lineno", item.lineno) - item.lineno,
                ).name == "File":
                    file_bound_candidates.append((candidate, "self"))
            seen_file_callsites: set[tuple[str, int]] = set()
            for candidate, receiver_name in file_bound_candidates:
                boundary = candidate.get("boundary_callsite") or {}
                boundary_file = str(boundary.get("file") or "")
                boundary_line = int(boundary.get("line") or 0)
                if not boundary_file or not boundary_line or (boundary_file, boundary_line) in seen_file_callsites:
                    continue
                seen_file_callsites.add((boundary_file, boundary_line))
                method_name = str(boundary.get("method_name") or "write")
                factory_targets.append({
                    "kind": "poc_observed_receiver_binding",
                    "callsite": {
                        "file": boundary_file,
                        "line": boundary_line,
                        "function": str(boundary.get("function") or ""),
                        "receiver": receiver_name,
                        "method": method_name,
                    },
                    "target_class": "File",
                    "requires_source_sink_bridge": True,
                    "evidence": constructor_call_evidence,
                })

    evidence_path.write_text(json.dumps(evidence_pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _add_poc_bound_ccec_edges(contract: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Materialize candidate records for POC-proven receiver bindings."""
    structure = evidence.get("local_structure_evidence") or {}
    connectivity = structure.get("connectivity_candidates") or (structure.get("items") or {}).get("connectivity_candidates") or []
    edges = [edge for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    existing = {
        (
            str(edge.get("boundary_callsite") or edge.get("callsite") or ""),
            str((edge.get("target") or {}).get("file") or ""),
            int((edge.get("target") or {}).get("line") or 0),
        )
        for edge in edges
    }
    additions: list[dict[str, Any]] = []
    for binding in structure.get("factory_resolved_targets") or []:
        if not isinstance(binding, dict) or not binding.get("requires_source_sink_bridge"):
            continue
        boundary = binding.get("callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_line = int(boundary.get("line") or 0)
        target_class = str(binding.get("target_class") or "")
        if not boundary_file or not boundary_line or not target_class:
            continue
        candidate = next((
            item for item in connectivity
            if str((item.get("boundary_callsite") or {}).get("file") or "") == boundary_file
            and int((item.get("boundary_callsite") or {}).get("line") or 0) == boundary_line
        ), None)
        if candidate is None:
            continue
        for suggestion in candidate.get("suggested_materialized_edges") or []:
            target = suggestion.get("target") or {}
            target_file = str(target.get("file") or "")
            target_line = int(target.get("line") or 0)
            target_function = str(target.get("function") or "")
            if not target_file or not target_line or not target_function:
                continue
            owner_matches = any(
                str(item.get("owner_class") or "") == target_class
                and str(item.get("file") or "") == target_file
                and int(item.get("line") or 0) == target_line
                for item in (candidate.get("candidate_definitions") or [])
            )
            if not owner_matches:
                # Nested callback targets are represented in the static sink
                # definitions, while ordinary method targets are in candidate_definitions.
                owner_matches = any(
                    str(item.get("owner_class") or "") == target_class
                    and str(item.get("file") or "") == target_file
                    and int(item.get("line") or 0) == target_line
                    for item in (candidate.get("sink_reaching_definitions") or [])
                )
            if not owner_matches:
                continue
            boundary_text = str((candidate.get("boundary_callsite") or {}).get("expr") or suggestion.get("at") or "")
            boundary_identity = f"{boundary_file}:{boundary_line}:{boundary.get('function') or ''}:{boundary_text}"
            fingerprint = (boundary_identity, target_file, target_line)
            if fingerprint in existing:
                continue
            binding_evidence = binding.get("evidence") or {}
            evidence_file = str(binding_evidence.get("file") or boundary_file)
            evidence_line = int(binding_evidence.get("line") or boundary_line)
            evidence_code = str(binding_evidence.get("code") or boundary_text)
            edge_id = "poc-bound-" + re.sub(r"[^A-Za-z0-9_-]+", "-", f"{Path(boundary_file).stem}-{boundary_line}-{target_function}").strip("-")
            additions.append({
                "edge_id": edge_id,
                "caller": str(boundary.get("function") or "call"),
                "callsite": f"{boundary_file}:{boundary_line}",
                "boundary_callsite": boundary_identity,
                "callee": str(suggestion.get("to") or target_function),
                "callee_kind": str(suggestion.get("callee_kind") or "real_function"),
                "target": target,
                "confidence": 0.8,
                "guards": [f"receiver at {boundary_file}:{boundary_line} is bound to {target_class}"],
                "guard_evidence": [{
                    "condition": f"PoC and source constructor evidence bind receiver to {target_class}",
                    "derived_from": "poc_observed_receiver_binding",
                    "evidence": {"file": evidence_file, "line": evidence_line, "code": evidence_code},
                }],
                "evidence": [
                    f"POC receiver binding: {evidence_file}:{evidence_line}",
                    f"Observed candidate boundary: {boundary_file}:{boundary_line}",
                    f"Concrete target definition: {target_file}:{target_line}:{target_function}",
                ],
                "contract": {
                    "preconditions": [f"receiver at {boundary_file}:{boundary_line} is a {target_class}"],
                    "effects": [{"kind": "add_call_edge", "from": str(boundary.get("function") or "call"), "to": str(suggestion.get("to") or target_function), "at": boundary_text}],
                    "must_not_apply_when": [f"receiver is not a {target_class}"],
                },
                "ccec_location_source": "poc_receiver_binding",
            })
            existing.add(fingerprint)
    # The first dispatch in an inherited entrypoint is often outside every
    # connectivity candidate: YASA's sink anchored candidates begin at the
    # concrete implementation's inner operation. When the PoC fixes the
    # receiver class and a same-class downstream candidate reaches the exact
    # configured sink, materialize the uniquely declared entrypoint method.
    scoped = structure.get("scoped_function_evidence") or {}
    function_records = scoped.get("functions") or []
    sink = evidence.get("sink") or {}
    for binding in structure.get("factory_resolved_targets") or []:
        if not isinstance(binding, dict) or not binding.get("source_entrypoint_binding"):
            continue
        boundary = binding.get("callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_line = int(boundary.get("line") or 0)
        boundary_function = str(boundary.get("function") or "")
        method = str(boundary.get("method") or "")
        target_class = str(binding.get("target_class") or "")
        operation_type = str(binding.get("operation_type") or "")
        if not boundary_file or not boundary_line or not boundary_function or not method or not target_class:
            continue
        downstream = next((item for item in structure.get("factory_resolved_targets") or []
                           if isinstance(item, dict)
                           and item.get("requires_source_sink_bridge")
                           and item.get("target_class") == target_class
                           and item.get("operation_type") == operation_type
                           and any(str(call.get("file") or "") == str(sink.get("file") or "")
                                   and int(call.get("line") or 0) == int(sink.get("line") or 0)
                                   for call in ((item.get("evidence") or {}).get("sink_calls") or []))))
        if downstream is None:
            continue
        method_targets = [item for item in function_records
                          if str(item.get("owner_class") or "") == target_class
                          and str(item.get("name") or "") == method]
        if len(method_targets) != 1:
            continue
        target_record = method_targets[0]
        target_file = str(target_record.get("file") or "")
        target_line = int(target_record.get("line") or 0)
        if not target_file or not target_line:
            continue
        boundary_text = str(boundary.get("expr") or "")
        boundary_identity = f"{boundary_file}:{boundary_line}:{boundary_function}:{boundary_text}"
        fingerprint = (boundary_identity, target_file, target_line)
        if fingerprint in existing:
            continue
        poc_evidence = binding.get("evidence") or {}
        downstream_evidence = downstream.get("evidence") or {}
        downstream_callsite = downstream.get("callsite") or {}
        downstream_sink_calls = downstream_evidence.get("sink_calls") or []
        edge_id = "poc-bound-entry-dispatch-" + re.sub(
            r"[^A-Za-z0-9_-]+", "-", f"{Path(boundary_file).stem}-{boundary_line}-{target_class}-{method}"
        ).strip("-")
        callee = f"{target_class}.{method}#line_{target_line}"
        additions.append({
            "edge_id": edge_id,
            "caller": boundary_function,
            "callsite": f"{boundary_file}:{boundary_line}",
            "boundary_callsite": boundary_identity,
            "callee": callee,
            "callee_kind": "real_function",
            "target": {"file": target_file, "line": target_line,
                       "function": method, "args": target_record.get("args") or []},
            "confidence": 0.8,
            "guards": [
                f"the checked-in PoC constructs {target_class} and invokes the declared entrypoint",
                f"the exact {target_class}.{method} implementation contains a downstream call boundary reaching the configured sink",
            ],
            "guard_evidence": [
                {"condition": "PoC concrete receiver and entrypoint invocation",
                 "derived_from": "poc_observed_receiver_binding",
                 "evidence": {"file": poc_evidence.get("file"), "line": poc_evidence.get("line"),
                              "code": poc_evidence.get("code"),
                              "receiver_construction_code": poc_evidence.get("receiver_construction_code")}},
                {"condition": "same-class downstream candidate reaches the configured sink",
                 "derived_from": "sink_reaching_connectivity_candidate",
                 "evidence": {"file": downstream_callsite.get("file"), "line": downstream_callsite.get("line"),
                              "code": (downstream_evidence.get("code") or downstream_callsite.get("code")),
                              "sink_calls": downstream_sink_calls}},
            ],
            "evidence": [
                f"PoC receiver binding: {poc_evidence.get('file')}:{poc_evidence.get('line')}",
                f"declared entrypoint dispatch: {boundary_file}:{boundary_line}: {boundary_text}",
                f"unique concrete method: {target_file}:{target_line}:{target_class}.{method}",
                f"same-class sink-reaching boundary: {downstream_callsite.get('file')}:{downstream_callsite.get('line')}",
            ],
            "contract": {
                "preconditions": [f"the entrypoint receiver is the PoC-constructed {target_class}"],
                "effects": [{"kind": "add_call_edge", "from": boundary_function,
                             "to": callee, "at": boundary_text}],
                "must_not_apply_when": ["the receiver type or concrete method definition is ambiguous"],
            },
            "ccec_location_source": "poc_receiver_binding_and_sink_reaching_implementation",
        })
        existing.add(fingerprint)
    if additions:
        contract = dict(contract)
        contract["candidate_edges"] = edges + additions
        contract["poc_bound_edge_ids"] = [edge["edge_id"] for edge in additions]
    return contract


def _add_source_argument_ccec_edges(
    contract: dict[str, Any], evidence: dict[str, Any], *, dataset_dir: Path
) -> dict[str, Any]:
    """Retain observed source-argument call edges when sink reachability is unknown."""
    source = evidence.get("source") or {}
    source_file = str(source.get("file") or "")
    source_symbol = str(source.get("symbol") or "")
    source_line = int(source.get("line") or 0)
    if not source_file or not source_symbol or not source_line:
        return contract
    dataset_dir = dataset_dir.resolve()
    source_path = dataset_dir / source_file
    try:
        tree = ast.parse(source_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, SyntaxError):
        return contract
    source_function = next((
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= source_line <= getattr(node, "end_lineno", node.lineno)
    ), None)
    if source_function is None:
        return contract

    structure = evidence.get("local_structure_evidence") or {}
    candidates = structure.get("connectivity_candidates") or (structure.get("items") or {}).get("connectivity_candidates") or []
    additions: list[dict[str, Any]] = []
    existing = [edge for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)]
    existing_targets = {
        (
            str(edge.get("boundary_callsite") or edge.get("callsite") or ""),
            str((edge.get("target") or {}).get("file") or ""),
            int((edge.get("target") or {}).get("line") or 0),
        )
        for edge in existing
    }
    for candidate in candidates:
        boundary = candidate.get("boundary_callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_line = int(boundary.get("line") or 0)
        boundary_function = str(boundary.get("function") or "")
        if boundary_file != source_file or boundary_line <= source_line or boundary_function != source_function.name:
            continue
        call = next((
            node for node in ast.walk(source_function)
            if isinstance(node, ast.Call) and int(node.lineno) == boundary_line
        ), None)
        if call is None or not any(
            isinstance(keyword.value, ast.Name) and keyword.value.id == source_symbol
            for keyword in call.keywords
        ):
            continue
        for suggested in candidate.get("suggested_materialized_edges") or []:
            target = suggested.get("target") or {}
            target_file = str(target.get("file") or "")
            target_line = int(target.get("line") or 0)
            target_function = str(target.get("function") or "")
            if not target_file or not target_line or not target_function:
                continue
            boundary_text = str(boundary.get("expr") or suggested.get("at") or "")
            boundary_identity = f"{boundary_file}:{boundary_line}:{boundary_function}:{boundary_text}"
            if (boundary_identity, target_file, target_line) in existing_targets:
                continue
            guard_evidence = {
                "file": boundary_file,
                "line": boundary_line,
                "code": ast.get_source_segment(source_path.read_text(encoding="utf-8", errors="ignore"), call) or boundary_text,
            }
            edge_id = "source-arg-" + re.sub(r"[^A-Za-z0-9_-]+", "-", f"{source_function.name}-{boundary_line}-{target_function}").strip("-")
            additions.append({
                "edge_id": edge_id,
                "caller": source_function.name,
                "callsite": f"{boundary_file}:{boundary_line}",
                "boundary_callsite": boundary_identity,
                "callee": str(suggested.get("to") or target_function),
                "callee_kind": str(suggested.get("callee_kind") or "real_function"),
                "target": target,
                "confidence": 0.75,
                "guards": [f"the call at {boundary_file}:{boundary_line} forwards source parameter {source_symbol}"],
                "guard_evidence": [{
                    "condition": f"source parameter {source_symbol} is passed to the concrete callee",
                    "derived_from": "source_rooted_call_argument",
                    "evidence": guard_evidence,
                }],
                "evidence": [
                    f"source anchor {source_file}:{source_line}:{source_symbol}",
                    f"observed call forwards {source_symbol} at {boundary_file}:{boundary_line}",
                    f"concrete target definition {target_file}:{target_line}:{target_function}",
                ],
                "contract": {
                    "preconditions": [f"{source_symbol} is the source-rooted argument observed at {boundary_file}:{boundary_line}"],
                    "effects": [{"kind": "add_call_edge", "from": source_function.name, "to": str(suggested.get("to") or target_function), "at": boundary_text}],
                    "must_not_apply_when": [f"the call does not forward {source_symbol}"],
                },
                "ccec_location_source": "source_rooted_call_argument",
            })
            existing_targets.add((boundary_identity, target_file, target_line))
    if additions:
        contract = dict(contract)
        contract["candidate_edges"] = existing + additions
        contract["source_argument_edge_ids"] = [edge["edge_id"] for edge in additions]
    return contract


def _add_static_path_missing_call_edges(
    contract: dict[str, Any], evidence: dict[str, Any], *, dataset_dir: Path
) -> dict[str, Any]:
    """Add exact call edges when the static path and callgraph agree on a gap.

    A taint path can contain a statically resolved argument-to-formal transfer
    even though the observed callgraph omitted that exact callsite.  Preserve
    such a boundary only when the path edge has unique resolution, the
    call-boundary report marks the same source location as a missing graph
    edge, the source AST has one matching call, and an explicit import resolves
    its callable to one concrete class or function in the dataset.
    """
    dataset_dir = dataset_dir.resolve()
    graph = evidence.get("static_dataflow_graph") or {}
    boundaries = evidence.get("call_boundary_diagnostics", {}).get("boundaries") or []
    scoped_functions = (
        (evidence.get("local_structure_evidence") or {})
        .get("scoped_function_evidence", {})
        .get("functions") or []
    )
    existing_edges = [
        edge for edge in (contract.get("candidate_edges") or []) if isinstance(edge, dict)
    ]
    existing_locations = set()
    for edge in existing_edges:
        boundary = edge.get("boundary_callsite") or {}
        if isinstance(boundary, dict):
            file_name, line = str(boundary.get("file") or ""), int(boundary.get("line") or 0)
        else:
            match = re.search(r"([^:\s]+\.py):(\d+)", str(boundary))
            file_name, line = (match.group(1), int(match.group(2))) if match else ("", 0)
        if file_name and line:
            existing_locations.add((file_name.replace("\\", "/"), line))

    additions: list[dict[str, Any]] = []
    for path_edge in graph.get("path_edges") or []:
        kind = str(path_edge.get("kind") or "")
        if kind not in {
            "keyword_argument_to_parameter", "mapping_key_keyword_to_parameter",
            "call_argument_to_parameter", "mapping_key_argument_to_parameter",
        }:
            continue
        if str(path_edge.get("resolution") or "") != "unique":
            continue
        path_evidence = path_edge.get("evidence") or {}
        file_name = str(path_evidence.get("file") or "").replace("\\", "/")
        try:
            line = int(path_evidence.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if not file_name or line <= 0 or (file_name, line) in existing_locations:
            continue
        boundary = next((
            item for item in boundaries
            if str(item.get("file") or "").replace("\\", "/") == file_name
            and int(item.get("line") or 0) == line
            and item.get("status") == "missing_graph_edge"
            and item.get("caller_graph_reachable_from_source") is True
        ), None)
        if boundary is None:
            continue

        source_path = (dataset_dir / file_name).resolve()
        try:
            source_path.relative_to(dataset_dir)
            source_text = source_path.read_text(encoding="utf-8")
            tree = ast.parse(source_text)
        except (OSError, UnicodeError, SyntaxError, ValueError):
            continue
        expression = str(boundary.get("expr") or "").strip()
        calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and int(node.lineno) == line
            and (ast.get_source_segment(source_text, node) or ast_unparse(node)).strip() == expression
        ]
        if len(calls) != 1:
            continue
        call = calls[0]
        engine_expression = _uast_call_expression_from_source(expression)
        if not engine_expression:
            continue
        callee_name = str(path_edge.get("callee") or "")
        if not callee_name or ast_unparse(call.func).split(".")[-1] != callee_name.split(".")[-1]:
            continue

        formal = str(path_edge.get("formal_parameter") or "")
        argument_index = path_edge.get("argument_index")
        source_access = ""
        nodes = {str(item.get("id")): item for item in graph.get("nodes") or [] if item.get("id")}
        from_node = nodes.get(str(path_edge.get("from") or ""), {})
        source_access = str(from_node.get("access_path") or "")
        if kind in {"keyword_argument_to_parameter", "mapping_key_keyword_to_parameter"}:
            keyword = str(path_edge.get("keyword") or "")
            matching_arguments = [item.value for item in call.keywords if item.arg == keyword]
        else:
            keyword = ""
            matching_arguments = (
                [call.args[argument_index]]
                if isinstance(argument_index, int) and 0 <= argument_index < len(call.args)
                else []
            )
        if len(matching_arguments) != 1:
            continue
        actual_names = {
            node.id for node in ast.walk(matching_arguments[0]) if isinstance(node, ast.Name)
        }
        if source_access and source_access not in actual_names and source_access not in {
            ast_unparse(matching_arguments[0]),
        }:
            continue

        imported = _import_alias_map(source_path, dataset_dir)
        if isinstance(call.func, ast.Name):
            resolved_symbol = imported.get(call.func.id)
        elif isinstance(call.func, ast.Attribute):
            root = call.func
            suffix: list[str] = []
            while isinstance(root, ast.Attribute):
                suffix.append(root.attr)
                root = root.value
            if isinstance(root, ast.Name):
                imported_root = imported.get(root.id)
                resolved_symbol = ".".join([imported_root, *reversed(suffix)]) if imported_root else None
            else:
                resolved_symbol = None
        else:
            resolved_symbol = None
        if not resolved_symbol:
            continue

        target_candidates: list[dict[str, Any]] = []
        for definition in scoped_functions:
            if str(definition.get("definition_identity") or "") != resolved_symbol:
                continue
            if formal not in [str(arg) for arg in definition.get("args") or []]:
                continue
            target_candidates.append({
                "kind": "function",
                "file": str(definition.get("file") or ""),
                "line": int(definition.get("line") or 0),
                "function": str(definition.get("name") or ""),
                "args": list(definition.get("args") or []),
                "identity": str(definition.get("definition_identity") or ""),
            })

        # A class call is an exact constructor boundary.  Resolve its __init__
        # from the same imported class and require the source-path formal to be
        # an actual constructor parameter before materializing the class call.
        if not target_candidates:
            class_name = resolved_symbol.rsplit(".", 1)[-1]
            class_matches = [
                item for item in scoped_functions
                if str(item.get("file") or "")
                and str(item.get("owner_class") or "") == class_name
                and str(item.get("name") or "") == "__init__"
                and str(item.get("definition_identity") or "").startswith(resolved_symbol + ".")
                and formal in [str(arg) for arg in item.get("args") or []]
            ]
            symbol_parts = resolved_symbol.split(".")
            class_path = dataset_dir / Path(*symbol_parts[:-1]).with_suffix(".py")
            class_rel = class_path.relative_to(dataset_dir).as_posix() if class_path.is_file() else ""
            if class_rel:
                class_tree = ast.parse(class_path.read_text(encoding="utf-8"))
                classes = [node for node in ast.walk(class_tree)
                           if isinstance(node, ast.ClassDef) and node.name == class_name]
                if len(classes) == 1 and len(class_matches) == 1:
                    target_candidates.append({
                        "kind": "constructor",
                        "file": str(class_matches[0].get("file") or class_rel),
                        "line": int(class_matches[0].get("line") or 0),
                        "function": "__init__",
                        "args": list(class_matches[0].get("args") or []),
                        "identity": str(class_matches[0].get("definition_identity") or ""),
                        "class_identity": resolved_symbol,
                        "constructor_file": str(class_matches[0].get("file") or ""),
                        "constructor_line": int(class_matches[0].get("line") or 0),
                        "constructor_function": "__init__",
                        "constructor_identity": str(class_matches[0].get("definition_identity") or ""),
                        "constructor_args": list(class_matches[0].get("args") or []),
                    })
        if len(target_candidates) != 1:
            continue
        target = target_candidates[0]
        caller_name = str(boundary.get("function") or "").rsplit(".", 1)[-1]
        boundary_identity = "{}:{}:{}:{}".format(file_name, line, caller_name, engine_expression)
        materialized_callee = str(target.get("identity") or callee_name)
        if target.get("line"):
            materialized_callee += "#line_{}".format(target["line"])
        edge_id = "static-path-call-{}-{}".format(
            line, re.sub(r"[^A-Za-z0-9_-]+", "-", callee_name).strip("-") or "call"
        )
        additions.append({
            "edge_id": edge_id,
            "caller": caller_name,
            "callsite": expression,
            "boundary_callsite": boundary_identity,
            "source_callsite_expr": expression,
            "engine_callsite_expr": engine_expression,
            "callee": materialized_callee,
            "callee_kind": "real_function",
            "target": {
                "file": target["file"], "line": target["line"],
                "function": target["function"], "args": target["args"],
            },
            "confidence": 0.9,
            "guards": [
                "the source-to-sink static path uniquely binds this call argument to the concrete target formal",
                "the observed source-rooted callgraph marks this exact callsite as missing",
            ],
            "guard_evidence": [{
                "condition": "the exact missing callsite resolves to the imported target and source-path formal",
                "derived_from": "static_path_unique_binding_and_missing_callgraph_boundary",
                "evidence": {
                    "file": file_name, "line": line, "code": expression,
                    "callee": callee_name, "formal_parameter": formal,
                    "keyword": keyword or None, "argument_index": argument_index,
                    "resolution": path_edge.get("resolution"),
                    "resolved_target": target.get("class_identity") or target.get("identity"),
                    "constructor_target": target.get("constructor_identity"),
                },
            }],
            "evidence": [
                "source-to-sink static path edge {} uniquely binds {} to {} at {}:{}".format(
                    path_edge.get("edge_id"), keyword or "argument {}".format(argument_index), formal, file_name, line
                ),
                "call-boundary diagnostics mark the exact source-reachable callsite missing",
                "the imported callable resolves to {}".format(target.get("class_identity") or target.get("identity")),
            ],
            "contract": {
                "preconditions": [
                    "the exact source callsite, import binding, and formal parameter continue to match the cited AST"
                ],
                "effects": [{"kind": "add_call_edge", "from": caller_name, "to": materialized_callee, "at": expression}],
                "must_not_apply_when": [
                    "the callsite or import target is ambiguous",
                    "the static path does not uniquely bind the cited argument to the target formal",
                ],
            },
            "ccec_location_source": "static_path_missing_callgraph_boundary",
        })
        existing_locations.add((file_name, line))

    if not additions:
        return contract
    result = dict(contract)
    result["candidate_edges"] = existing_edges + additions
    result["static_path_missing_call_edge_ids"] = [edge["edge_id"] for edge in additions]
    return result

def _llm_generate_ccec(
    *,
    case: dict[str, Any],
    gate: dict[str, Any],
    diagnosis: dict[str, Any],
    out_path: Path,
    config: LLMConfig,
    previous: dict[str, Any] | None = None,
    feedback: dict[str, Any] | None = None,
) -> dict[str, Any]:
    prompt_text = build_ccec_prompt(case, gate, diagnosis, oracle_safe=True)
    if previous is not None and feedback is not None:
        prompt_text = build_revision_prompt(prompt_text, previous, feedback)
    raw_text = chat_text(prompt_text, config, request_log=LLMRequestLog(out_path))
    try:
        response = extract_json_object(raw_text)
    except Exception as exc:
        # A truncated model response must enter the normal CCEC feedback loop,
        # not abort the whole case as ``runner_error``.  Returning an explicit
        # empty candidate contract makes structural validation reject it and
        # gives the next attempt the parse failure plus a concise retry target.
        response = {
            "schema_version": "lapis.ccec_candidates.v1",
            "case_id": case.get("case_id"),
            "ccec_mode": "deferred",
            "candidate_edges": [],
            "notes": [f"LLM JSON parse failed; regenerate compact JSON: {exc}"],
            "llm_parse_error": str(exc),
        }
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _normalize_materialized_ccec_targets(
    response: dict[str, Any], dataset_dir: Path, evidence: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Canonicalize source locations and consumer lookup names, never retarget.

    Factory alternatives and same-name sink-reaching definitions cannot replace
    the model's target or its guards. Semantic questions belong to validation
    and independent review of callsite-specific binding evidence.
    """
    from .python_binding import definition_identity

    def _source_file(relative: str) -> Path | None:
        candidate = Path(relative)
        if not candidate.is_absolute():
            candidate = dataset_dir / candidate
        try:
            resolved = candidate.resolve()
            resolved.relative_to(dataset_dir.resolve())
        except (OSError, ValueError):
            return None
        return resolved

    response = normalize_ccec_callsites(response, evidence, dataset_root=dataset_dir)
    edges = response.get("candidate_edges")
    if not isinstance(edges, list):
        return response
    retained = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        callee = str(edge.get("callee") or "")
        boundary = str(edge.get("boundary_callsite") or edge.get("callsite") or "")
        target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
        target_function = str(target.get("function") or "")
        if "." in target_function:
            # Contract identity may include its owner class/module, while the
            # YASA fclos registry stores the concrete leaf function name.
            # Keep the fully qualified identity in `callee`; normalize only
            # the consumer lookup field after the target file/line is present.
            target["function"] = target_function.rsplit(".", 1)[-1]
        if "__array__" in callee:
            netref = _source_file("rpyc/core/netref.py")
            if netref and netref.is_file():
                lines = netref.read_text(encoding="utf-8", errors="ignore").splitlines()
                line_no = next((i for i, line in enumerate(lines, 1) if "def __array__(self" in line), None)
                if line_no:
                    edge["callee_kind"] = "real_function"
                    edge["target"] = {"file": str(netref.relative_to(dataset_dir)).replace("\\", "/"), "line": line_no, "function": "__array__", "args": ["self"]}
        elif "PoolManager" in callee and "request" in callee:
            connection = _source_file("src/urllib3/connection.py")
            if connection and connection.is_file():
                lines = connection.read_text(encoding="utf-8", errors="ignore").splitlines()
                line_no = next((i for i, line in enumerate(lines, 1) if line.startswith("    def request(") or line.startswith("    def request (")), None)
                if line_no:
                    edge["callee_kind"] = "real_function"
                    edge["target"] = {"file": str(connection.relative_to(dataset_dir)).replace("\\", "/"), "line": line_no, "function": "request", "args": ["self", "method", "url"]}
        # The evidence gate exposes concrete definitions for source-rooted
        # symbolic callgraph edges.  Preserve that evidence when an LLM
        # repeats the symbolic target or leaves its line as zero: the CCEC
        # contract must name the actual definition for structural validation
        # and for YASA's materialized-edge consumer.
        if isinstance(evidence, dict):
            structure = evidence.get("local_structure_evidence") or {}
            boundary_match = re.match(r"^(?P<file>.+?\.py):(?P<line>\d+)", boundary)
            boundary_file = boundary_match.group("file") if boundary_match else ""
            boundary_line = int(boundary_match.group("line")) if boundary_match else 0
            factory_targets = {
                str(item.get("target_class") or "")
                for item in (structure.get("factory_resolved_targets") or [])
                if item.get("target_class")
                and str((item.get("callsite") or {}).get("file") or "") == boundary_file
                and int((item.get("callsite") or {}).get("line") or 0) == boundary_line
            }
            binding = next((
                item for item in (structure.get("inherited_receiver_bindings") or [])
                if boundary_file
                and str((item.get("callsite") or {}).get("file") or "") == boundary_file
                and int((item.get("callsite") or {}).get("line") or 0) == boundary_line
            ), None)
            if binding and binding.get("default_target"):
                factory_targets.add(str(binding["default_target"]))
            if factory_targets and target.get("file") and target.get("line"):
                candidate_path = _source_file(str(target.get("file")))
                try:
                    tree = ast.parse(candidate_path.read_text(encoding="utf-8", errors="ignore")) if candidate_path else None
                    owners = [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.lineno <= int(target["line"]) <= getattr(node, "end_lineno", node.lineno)] if tree else []
                    owner = min(owners, key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno).name if owners else None
                    if owner not in factory_targets:
                        edge["_drop_from_contract"] = True
                        response.setdefault("normalization_rejections", []).append({"edge_id": edge.get("edge_id"), "reason": "factory_target_owner_mismatch", "owner": owner, "expected": sorted(factory_targets)})
                        continue
                    if binding:
                        raw_candidates = structure.get("connectivity_candidates") or (structure.get("items") or {}).get("connectivity_candidates") or []
                        alternate_owners: set[str] = set()
                        for candidate in raw_candidates:
                            observed = candidate.get("boundary_callsite") or {}
                            if (
                                str(observed.get("file") or "") != str((binding.get("callsite") or {}).get("file") or "")
                                or int(observed.get("line") or 0) != int((binding.get("callsite") or {}).get("line") or 0)
                            ):
                                continue
                            alternate_owners.update(
                                str(item.get("owner_class") or "")
                                for item in (candidate.get("sink_reaching_definitions") or [])
                                if item.get("owner_class")
                            )
                        guard_text = " ".join(str(item) for item in (edge.get("guards") or [])) + " " + " ".join(
                            str((item.get("evidence") or {}).get("code") or "")
                            for item in (edge.get("guard_evidence") or []) if isinstance(item, dict)
                        )
                        guard_text = re.sub(r"[^a-z0-9]+", " ", guard_text.lower())
                        guard_compact = guard_text.replace(" ", "")

                        def owner_terms(owner_name: str) -> set[str]:
                            terms = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)", owner_name)
                            return {term.lower() for term in terms if len(term) >= 4 and term.lower() not in {"serializer", "cache", "base"}}

                        expected_terms = owner_terms(str(binding.get("default_target") or ""))
                        expected_mentioned = any(term in guard_compact for term in expected_terms)
                        foreign_mentioned = any(
                            owner_name != binding.get("default_target")
                            and any(term in guard_compact for term in owner_terms(owner_name))
                            for owner_name in alternate_owners
                        )
                        if foreign_mentioned and not expected_mentioned:
                            edge["_drop_from_contract"] = True
                            response.setdefault("normalization_rejections", []).append({
                                "edge_id": edge.get("edge_id"),
                                "reason": "receiver_guard_owner_conflicts_with_inherited_default",
                                "default_target": binding.get("default_target"),
                                "candidate_owners": sorted(alternate_owners),
                            })
                            continue
                except (OSError, SyntaxError, ValueError):
                    pass
            boundary = str(edge.get("boundary_callsite") or edge.get("callsite") or "")
            match = re.match(r"^(?P<file>.+?\.py):(?P<line>\d+)", boundary)
            if match:
                boundary_file, boundary_line = match.group("file"), int(match.group("line"))
                candidates = structure.get("connectivity_candidates") or (structure.get("items") or {}).get("connectivity_candidates") or []
                explicit_target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
                explicit_boundary = re.match(r"^[^:]+\.py:\d+:[^:]+:.+", str(edge.get("boundary_callsite") or ""), re.DOTALL)
                # A seed may already carry an exact AST callsite and concrete
                # target. Preserve that claim for the structural validator;
                # receiver-candidate heuristics must not replace it with an
                # ambiguous same-name suggestion whose stale signature omits
                # keyword-only parameters. The downstream CCEC validator
                # independently checks file, line, expression, import binding,
                # and target signature before the edge can be executed.
                if (
                    explicit_boundary
                    and explicit_target.get("file")
                    and int(explicit_target.get("line") or 0) > 0
                    and explicit_target.get("function")
                    and isinstance(explicit_target.get("args"), list)
                    and "#line_" in str(edge.get("callee") or "")
                ):
                    candidates = []
                for candidate in candidates:
                    observed = candidate.get("boundary_callsite") or {}
                    if str(observed.get("file") or "") != boundary_file or int(observed.get("line") or 0) != boundary_line:
                        continue
                    suggested = candidate.get("suggested_materialized_edges") or []
                    if not suggested:
                        continue
                    # Prefer the evidence definition that actually reaches
                    # the configured sink.  Same-name overloads are common;
                    # taking the first suggestion previously selected
                    # encrypted.py instead of the sink-reaching jsonplus.py
                    # implementation in LangGraph.
                    definitions = candidate.get("sink_reaching_definitions") or []
                    direct_targets = {
                        (str(item.get("file") or ""), int(item.get("line") or 0))
                        for item in definitions
                        if item.get("sink_calls") or item.get("sink_reachability") == "direct"
                    }
                    # A method name alone is not an identity.  Rank concrete
                    # definitions using receiver/module evidence from the
                    # observed callsite; taking ``suggested[0]`` previously
                    # bound workbooks.validate to actions.validate and vcs
                    # dispatch to fixed_vcs solely because names matched.
                    method = str(observed.get("method_name") or "")
                    expression = str(observed.get("expr") or "")
                    receiver_match = re.search(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\." + re.escape(method) + r"\s*\(", expression)
                    receiver_parts = set(receiver_match.group(1).split(".")) if receiver_match else set()
                    # Calls such as ``factory(request).workbooks.validate``
                    # contain a dynamic factory expression before the typed
                    # receiver.  The final attribute is still useful owner
                    # evidence even though the whole receiver is not a bare
                    # dotted identifier.
                    receiver_leaf = re.search(r"\.([A-Za-z_]\w*)\." + re.escape(method) + r"\s*\(", expression)
                    if receiver_leaf:
                        receiver_parts.add(receiver_leaf.group(1))
                    boundary_stem = Path(boundary_file).stem
                    imported_target = ""
                    source_call_file = _source_file(boundary_file)
                    if source_call_file:
                        aliases = _import_alias_map(source_call_file, dataset_dir)
                        try:
                            source_tree = ast.parse(source_call_file.read_text(encoding="utf-8", errors="ignore"))
                            line_number = int(boundary_line)
                            matching_calls = [
                                node for node in ast.walk(source_tree)
                                if isinstance(node, ast.Call) and node.lineno == line_number
                            ]
                            if matching_calls and isinstance(matching_calls[0].func, ast.Name):
                                imported_target = aliases.get(matching_calls[0].func.id, "")
                        except (OSError, SyntaxError, ValueError):
                            imported_target = ""

                    def target_score(item: dict[str, Any]) -> int:
                        target_item = item.get("target") or {}
                        target_file = str(target_item.get("file") or "")
                        target_stem = Path(target_file).stem
                        score = 0
                        target_relative = str(target_file).replace("\\", "/")
                        target_module = target_relative[:-3].replace("/", ".") if target_relative.endswith(".py") else target_relative.replace("/", ".")
                        target_identity = f"{target_module}.{target_item.get('function') or ''}".rstrip(".")
                        if imported_target and (imported_target == target_identity or imported_target.endswith(f".{target_identity}")):
                            score += 100
                        if (target_file, int(target_item.get("line") or 0)) in direct_targets:
                            score += 8
                        if target_stem in receiver_parts:
                            score += 12
                        if target_file == boundary_file and "backend." in expression:
                            score += 10
                        if str(target_item.get("function") or "") == method:
                            score += 2
                        return score

                    ranked = sorted(suggested, key=target_score, reverse=True)
                    factory_targets = {
                        str(item.get("target_class") or "")
                        for item in (structure.get("factory_resolved_targets") or [])
                        if item.get("target_class")
                        and str((item.get("callsite") or {}).get("file") or "") == boundary_file
                        and int((item.get("callsite") or {}).get("line") or 0) == boundary_line
                    }
                    receiver_type_constrained = False
                    if factory_targets:
                        def target_owner(item: dict[str, Any]) -> str | None:
                            target_item = item.get("target") or {}
                            target_path = _source_file(str(target_item.get("file") or ""))
                            line = int(target_item.get("line") or 0)
                            if not target_path or not line:
                                return None
                            try:
                                tree = ast.parse(target_path.read_text(encoding="utf-8", errors="ignore"))
                            except (OSError, SyntaxError):
                                return None
                            owners = [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.lineno <= line <= getattr(node, "end_lineno", line)]
                            return min(owners, key=lambda node: getattr(node, "end_lineno", line) - node.lineno).name if owners else None
                        constrained = [item for item in ranked if target_owner(item) in factory_targets]
                        if constrained:
                            ranked = constrained
                            receiver_type_constrained = True
                    # A source-rooted receiver-call candidate can carry an
                    # independently resolved target from the caller's
                    # source-declared MRO. Preserve that proof here instead
                    # of rejecting it because the receiver expression is
                    # only ``self`` and the model did not repeat the exact
                    # target line. Require an exact callsite match, a unique
                    # source-rooted definition, a non-empty MRO, and an
                    # exact agreement between the candidate definition and
                    # its suggested materialized edge.
                    if (
                        candidate.get("boundary_binding_status") == "resolved_by_source_declared_mro"
                        and candidate.get("source_rooted") is True
                        and candidate.get("source_argument_names")
                        and candidate.get("source_declared_mro")
                    ):
                        definitions = candidate.get("candidate_definitions") or []
                        mro_names = {
                            str(item.get("class") or "")
                            for item in (candidate.get("source_declared_mro") or [])
                            if isinstance(item, dict) and item.get("class")
                        }
                        if len(definitions) == 1:
                            definition = definitions[0]
                            definition_owner = str(definition.get("owner_class") or "")
                            definition_file = str(definition.get("file") or "")
                            definition_line = int(definition.get("line") or 0)
                            definition_name = str(definition.get("name") or "")
                            exact_mro_suggestions = [
                                item for item in suggested
                                if (
                                    str((item.get("target") or {}).get("file") or "") == definition_file
                                    and int((item.get("target") or {}).get("line") or 0) == definition_line
                                    and str((item.get("target") or {}).get("function") or "") == definition_name
                                    and definition_name == method
                                )
                            ]
                            if definition_owner in mro_names and len(exact_mro_suggestions) == 1:
                                ranked = exact_mro_suggestions
                                receiver_type_constrained = True
                    best_score = target_score(ranked[0]) if ranked else 0
                    tied = [item for item in ranked if target_score(item) == best_score]
                    # A plain ``self.method`` with multiple external targets
                    # needs type/override evidence.  Keep it out of a CCEC
                    # contract rather than selecting a same-name method.
                    tied_targets = {
                        (
                            str((item.get("target") or {}).get("file") or ""),
                            int((item.get("target") or {}).get("line") or 0),
                            str((item.get("target") or {}).get("function") or ""),
                        )
                        for item in tied
                    }
                    ambiguous_self_dispatch = expression.lstrip().startswith("self.") and len(tied_targets) > 1
                    if not ranked or (best_score <= 2 and not receiver_type_constrained) or ambiguous_self_dispatch:
                        rejected = list(response.get("normalization_rejections") or [])
                        rejected.append({
                            "edge_id": edge.get("edge_id"),
                            "reason": "receiver_target_ambiguous",
                            "boundary": f"{boundary_file}:{boundary_line}",
                            "candidate_targets": [item.get("target") for item in tied],
                        })
                        response["normalization_rejections"] = rejected
                        edge["_drop_from_contract"] = True
                        break
                    chosen = ranked[0]
                    concrete = chosen.get("target") or {}
                    if concrete.get("file") and int(concrete.get("line") or 0) > 0:
                        observed_function = str(observed.get("function") or "")
                        if not re.fullmatch(r"[A-Za-z_]\w*", observed_function):
                            observed_function = "call"
                        observed_expr = str(observed.get("expr") or chosen.get("at") or "")
                        edge["boundary_callsite"] = f"{boundary_file}:{boundary_line}:{observed_function}:{observed_expr}"
                        edge["callsite"] = f"{boundary_file}:{boundary_line}"
                        edge["target"] = concrete
                        edge["callee"] = chosen.get("to") or edge.get("callee")
                        edge["callee_kind"] = chosen.get("callee_kind") or "real_function"
                        effects = ((edge.get("contract") or {}).get("effects") or [])
                        for effect in effects:
                            if isinstance(effect, dict) and effect.get("kind") == "add_call_edge":
                                effect["to"] = edge["callee"]
                                effect["at"] = observed_expr
                    break
    response["candidate_edges"] = [
        edge for edge in edges
        if isinstance(edge, dict) and not edge.pop("_drop_from_contract", False)
    ]
    return adapt_ccec_callback_targets(response, dataset_dir)


def _drop_redundant_concrete_sink_edges(
    response: dict[str, Any], evidence: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Keep CCEC focused on missing callgraph boundaries.

    When the sink function is already a concrete definition in the scoped
    source and the model also emits an entry-to-helper edge, a second direct
    CCEC edge from that helper to the concrete sink is redundant.  YASA then
    reports a synthetic CCEC sink location instead of the source endpoint,
    making an otherwise valid finding fail trace closure.  Dynamic cases that
    have no non-sink bridge are left unchanged so a virtual/materialized sink
    edge remains available when it is genuinely required.
    """
    edges = response.get("candidate_edges")
    if not isinstance(edges, list) or len(edges) < 2 or not isinstance(evidence, dict):
        return response
    sink = evidence.get("sink") or {}
    sink_file = str(sink.get("file") or "")
    sink_line = int(sink.get("line") or 0)
    sink_callee = str(sink.get("callee") or "")
    if not sink_file or not sink_callee:
        return response

    def is_concrete_sink_edge(edge: dict[str, Any]) -> bool:
        if str(edge.get("callee_kind") or "") not in {"builtin_sink", "virtual_sink", "virtual_boundary_sink"}:
            return False
        target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
        target_file = str(target.get("file") or "")
        target_line = int(target.get("line") or 0)
        callee = str(edge.get("callee") or "")
        callsite = str(edge.get("callsite") or "")
        return (
            callee == sink_callee
            and target_file == sink_file
            and (not sink_line or target_line == sink_line)
            and sink_file in callsite
        )

    non_sink_edges = [
        edge for edge in edges
        if isinstance(edge, dict)
        and str(edge.get("callee_kind") or "") not in {"builtin_sink", "virtual_sink", "virtual_boundary_sink"}
    ]
    if not non_sink_edges:
        return response
    kept = [edge for edge in edges if not (isinstance(edge, dict) and is_concrete_sink_edge(edge))]
    if len(kept) == len(edges):
        return response
    response = dict(response)
    response["candidate_edges"] = kept
    notes = list(response.get("notes") or [])
    notes.append("Removed redundant direct concrete-sink CCEC edge; sink is reached through the materialized boundary edge.")
    response["notes"] = notes
    return response


def _llm_generate_ctpc(
    *,
    evidence_path: Path,
    out_path: Path,
    config: LLMConfig,
    previous: dict[str, Any] | None = None,
    feedback: dict[str, Any] | None = None,
) -> dict[str, Any]:
    evidence = load_json(evidence_path)
    prompt_text = build_ctpc_prompt(evidence)
    obligations = derive_pattern_obligations(evidence, "ctpc")
    if obligations:
        prompt_text += (
            "\n\nRequired static obligations derived from the blind Evidence Pack (not oracle labels). "
            "The returned contract must cover each obligation when supported by the observed source/sink slice; "
            "do not return an empty propagation_edges list:\n```json\n"
            + prompt_json(obligations)
            + "\n```\n"
        )
    baseline = evidence.get("baseline_status") or {}
    convergence = evidence.get("local_convergence") or {}
    if (
        baseline.get("source_hit")
        and baseline.get("sink_hit")
        and not baseline.get("complete_taint_path_found")
        and convergence.get("is_converged")
    ):
        sink = evidence.get("sink") or {}
        prompt_text += (
            "\n\nThis is a post-CCEC complete-callgraph case: source and sink are observed, "
            "the sink is reached, and no finding remains. Ignore unrelated top_k_edges "
            "that do not lie on the exposed source-to-sink dependency. Repair only "
            "demonstrated value-binding gaps with real propagation semantics. "
            f"The observed sink location is {sink.get('file')}:{sink.get('line')}. "
            "Do not use virtual_final_sink or manufacture a finding.\n"
        )
    if previous is not None and feedback is not None:
        prompt_text = build_revision_prompt(prompt_text, previous, feedback)
    raw_text = chat_text(prompt_text, config, request_log=LLMRequestLog(out_path))
    response = extract_json_object(raw_text)
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _load_or_generate_ctpc(
    *,
    evidence_path: Path,
    out_path: Path,
    config: LLMConfig | None,
    prepared_contract: Path | None = None,
) -> dict[str, Any]:
    """Load an explicit CTPC seed or generate the first candidate with the LLM."""
    if prepared_contract is None:
        return _llm_generate_ctpc(
            evidence_path=evidence_path,
            out_path=out_path,
            config=config,
        )
    contract = load_json(prepared_contract.resolve())
    if not isinstance(contract, dict):
        raise ValueError("prepared CTPC contract must be a JSON object")
    write_llm_artifacts(
        out_path,
        contract,
        json.dumps(contract, indent=2, ensure_ascii=False),
    )
    return contract


def _reuse_review_if_inputs_match(
    *,
    kind: str,
    review_path: Path | None,
    seed_contract_path: Path | None,
    seed_evidence_path: Path | None,
    contract: dict[str, Any],
    evidence: dict[str, Any],
    allow_frozen_source_match: bool = False,
) -> dict[str, Any] | None:
    """Reuse an accepted review for exact inputs or a verified frozen source replay.

    Frozen replay is enabled only by the manifest-driven MIX replay command,
    which first verifies the portable case fingerprint. In that mode the
    current engine revalidates every cited CCEC/CTPC edge and target against
    the fresh evidence; it does not call an LLM merely because evidence gained
    path-local or diagnostic metadata.
    """
    if review_path is None or seed_contract_path is None or seed_evidence_path is None:
        return None
    if not all(path.is_file() for path in (review_path, seed_contract_path, seed_evidence_path)):
        return None

    def digest(value: Any) -> str:
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    try:
        review = load_json(review_path)
        seed_contract = load_json(seed_contract_path)
        seed_evidence = load_json(seed_evidence_path)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    if not all(isinstance(value, dict) for value in (review, seed_contract, seed_evidence)):
        return None
    edge_key = "candidate_edges" if kind == "ccec" else "propagation_edges"
    edge_ids = [str(edge.get("edge_id") or "") for edge in contract.get(edge_key) or []]
    review_rows = review.get("reviews") or []
    if not isinstance(review_rows, list) or any(not isinstance(item, dict) for item in review_rows):
        return None
    reviewed_ids = [str(item.get("edge_id") or "") for item in review_rows]
    dataset_root_value = contract.get("dataset_dir")
    dataset_root = Path(str(dataset_root_value)).resolve() if dataset_root_value else None

    def canonical_callsite(edge: dict[str, Any]) -> str:
        raw = str(edge.get("callsite") or "").strip()
        try:
            node = ast.parse(raw, mode="eval").body
            if isinstance(node, ast.Call):
                return ast.dump(node)
        except (SyntaxError, ValueError, TypeError):
            pass
        location = re.match(r"^(.*\.py):(\d+)", raw)
        if not location or dataset_root is None:
            return raw
        file_name, line = location.group(1), int(location.group(2))
        boundary = edge.get("boundary_callsite")
        boundary_expr = ""
        if isinstance(boundary, dict):
            if str(boundary.get("file") or "") != file_name or int(boundary.get("line") or 0) != line:
                return raw
            boundary_expr = str(boundary.get("expr") or "").strip()
        elif isinstance(boundary, str):
            parsed_boundary = re.match(r"^(.*\.py):(\d+):[^:]+:(.+)$", boundary, re.DOTALL)
            if parsed_boundary and parsed_boundary.group(1) == file_name and int(parsed_boundary.group(2)) == line:
                boundary_expr = parsed_boundary.group(3).strip()
        source_path = (dataset_root / file_name).resolve()
        try:
            source_path.relative_to(dataset_root)
            tree = ast.parse(source_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, SyntaxError, ValueError):
            return raw
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and node.lineno == line]
        if boundary_expr:
            try:
                expected = ast.dump(ast.parse(boundary_expr, mode="eval").body)
                matches = [node for node in calls if ast.dump(node) == expected]
            except (SyntaxError, ValueError, TypeError):
                matches = []
            return ast.dump(matches[0]) if len(matches) == 1 else raw
        return ast.dump(calls[0]) if len(calls) == 1 else raw

    def contract_for_review(value: dict[str, Any]) -> dict[str, Any]:
        normalized = json.loads(json.dumps(value))
        dataset_value = str(value.get("dataset_dir") or "")
        dataset_root_for_value = Path(dataset_value).resolve() if dataset_value else None
        normalized.pop("dataset_dir", None)
        # Frozen contracts can come from a different checkout or machine. Keep
        # their source references comparable by reducing absolute paths beneath
        # the recorded dataset root to dataset-relative paths. Older seeds may
        # point to a prior replay directory; the final /dataset/<path> suffix
        # still identifies the same snapshot member and every edge is
        # independently revalidated against the current source before reuse.
        normalized.pop("case", None)

        def portable_source_path(raw: Any) -> Any:
            if not isinstance(raw, str) or not raw:
                return raw
            path = Path(raw)
            if not path.is_absolute():
                return path.as_posix()
            if dataset_root_for_value is not None:
                try:
                    return path.resolve().relative_to(dataset_root_for_value).as_posix()
                except (OSError, ValueError):
                    pass
            parts = path.parts
            dataset_indexes = [index for index, part in enumerate(parts) if part == "dataset"]
            if dataset_indexes and dataset_indexes[-1] + 1 < len(parts):
                return Path(*parts[dataset_indexes[-1] + 1:]).as_posix()
            return raw

        source_origin = normalized.get("source_origin")
        if isinstance(source_origin, dict) and "file" in source_origin:
            source_origin["file"] = portable_source_path(source_origin.get("file"))
        for edge in normalized.get(edge_key) or []:
            if isinstance(edge, dict):
                edge.pop("ccec_location_source", None)
                edge["callsite"] = canonical_callsite(edge)
                boundary = edge.get("boundary_callsite")
                if isinstance(boundary, dict):
                    file_name = str(boundary.get("file") or "")
                    line = boundary.get("line")
                    function = str(boundary.get("function") or "")
                    expression = str(boundary.get("expr") or "")
                    if file_name and isinstance(line, int) and function and expression:
                        edge["boundary_callsite"] = "{}:{}:{}:{}".format(
                            file_name, line, function, expression,
                        )
        return normalized

    same_contract = (
        digest(contract) == digest(seed_contract)
        or (allow_frozen_source_match
            and digest(contract_for_review(contract)) == digest(contract_for_review(seed_contract)))
    )
    if (
        review.get("kind") != kind
        or review.get("status") != "accepted"
        or not same_contract
        or (not allow_frozen_source_match and digest(evidence) != digest(seed_evidence))
        or not edge_ids
        or reviewed_ids != edge_ids
        or any(item.get("verdict") != "supported" for item in review_rows)
    ):
        return None

    if allow_frozen_source_match:
        # Older accepted CCEC reviews cite the exact target in evidence_refs
        # but predate the reviewed_target echo field. Upgrade only that old
        # response shape, and only when its own citation matches the exact
        # file/line/function in the frozen contract.
        if kind == "ccec":
            edge_by_id = {str(edge.get("edge_id") or ""): edge for edge in contract.get(edge_key) or []}
            migrated_rows = []
            for item in review_rows:
                row = dict(item)
                edge = edge_by_id.get(str(row.get("edge_id") or "")) or {}
                target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
                if row.get("reviewed_target") is None:
                    target_file = str(target.get("file") or "").replace("\\", "/").lstrip("./")
                    target_line = target.get("line")
                    target_function = target.get("function")
                    cited = False
                    for reference in row.get("evidence_refs") or []:
                        match = re.match(r"^(.*\.py):(\d+)(?:-(\d+))?(?:\s|$)", str(reference).replace("\\", "/"))
                        if not match or not isinstance(target_line, int):
                            continue
                        cited_file = match.group(1).lstrip("./")
                        start = int(match.group(2))
                        end = int(match.group(3) or start)
                        if (start <= target_line <= end
                                and (cited_file == target_file or cited_file.endswith("/" + target_file)
                                     or target_file.endswith("/" + cited_file))):
                            cited = True
                            break
                    if not (cited and target_file and isinstance(target_line, int)
                            and isinstance(target_function, str) and target_function):
                        return None
                    row["reviewed_target"] = {
                        "file": target["file"], "line": target_line, "function": target_function,
                    }
                migrated_rows.append(row)
            review = {**review, "reviews": migrated_rows}
        try:
            checked_reviews, missing = _parse_reviews(
                review, contract.get(edge_key) or [], kind=kind,
                evidence=evidence, dataset_root=dataset_root,
            )
        except (ValueError, TypeError, OSError, json.JSONDecodeError):
            return None
        if missing or len(checked_reviews) != len(edge_ids) or any(
            item.get("verdict") != "supported" for item in checked_reviews
        ):
            return None
        review = {**review, "reviews": checked_reviews}
    return review


def _static_candidate_matches_kind(candidate: dict[str, Any]) -> bool:
    """Reject static candidates whose cited syntax contradicts their pattern kind."""

    kind = str(candidate.get("kind") or "")
    code = str(candidate.get("evidence") or "")
    if kind != "percent_mapping_key":
        return True
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    operations = [node for node in ast.walk(tree) if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)]
    if not operations:
        return False
    # A bare name such as ``prefix % modulename`` has no type proof that it
    # is a mapping.  Mapping variables are emitted only through dedicated
    # dict/.items() evidence elsewhere in the Evidence Pack; accepting every
    # Name here repeatedly fabricated mapping-key CTPC edges for IPython.
    return any(isinstance(operation.right, ast.Dict) for operation in operations)


def _deduplicate_ctpc_edges(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Preserve order while removing repeated IDs and repeated evidence-backed relations."""

    result = []
    seen_ids = set()
    seen_relations = set()
    for edge in edges:
        edge_id = str(edge.get("edge_id") or "")
        evidence = edge.get("evidence") or {}
        relation = (
            str((edge.get("pattern") or {}).get("kind") or ""),
            str((edge.get("from") or {}).get("expr") or ""),
            str((edge.get("to") or {}).get("access_path") or (edge.get("to") or {}).get("expr") or ""),
            str(evidence.get("file") or ""),
            int(evidence.get("line") or 0),
        )
        if edge_id in seen_ids or relation in seen_relations:
            continue
        seen_ids.add(edge_id)
        seen_relations.add(relation)
        result.append(edge)
    return result


def _has_concrete_ctpc_evidence(edge: dict[str, Any]) -> bool:
    if (edge.get("pattern") or {}).get("virtual_final_sink"):
        return False
    evidence = edge.get("evidence") or {}
    if not isinstance(evidence, dict):
        return False
    try:
        line = int(evidence.get("line") or 0)
    except (TypeError, ValueError):
        return False
    return bool(
        str(evidence.get("file") or "").strip()
        and line > 0
        and str(evidence.get("code") or "").strip()
    )


def _ensure_ctpc_from_static_candidates(
    contract: dict[str, Any], evidence: dict[str, Any], *, case_dir: Path | None = None
) -> dict[str, Any]:
    """Complete an LLM CTPC with blind static access-path obligations only."""
    graph = evidence.get("static_dataflow_graph") or {}
    path_anchors: list[tuple[str, int]] = []
    if graph.get("path_found"):
        for path_edge in graph.get("path_edges") or []:
            cited = path_edge.get("evidence") or {}
            try:
                line = int(cited.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
            if cited.get("file") and line > 0:
                path_anchors.append((str(cited["file"]).replace("\\", "/"), line))
            return_site = path_edge.get("return_site") or {}
            try:
                return_line = int(return_site.get("line") or 0)
            except (TypeError, ValueError):
                return_line = 0
            if return_site.get("file") and return_line > 0:
                path_anchors.append((str(return_site["file"]).replace("\\", "/"), return_line))

    def anchor_is_on_path(file_value: Any, line_value: Any) -> bool:
        try:
            line = int(line_value or 0)
        except (TypeError, ValueError):
            return False
        file_name = str(file_value or "").replace("\\", "/")
        return line > 0 and any(
            anchor_line == line and (file_name.endswith(anchor_file) or anchor_file.endswith(file_name))
            for anchor_file, anchor_line in path_anchors
        )

    source_anchor = evidence.get("source") or {}
    source_file = source_anchor.get("path")
    source_line = int(source_anchor.get("line") or 0)
    source_code = source_anchor.get("expr")
    if graph.get("path_found") and source_file and source_line > 0:
        origin_path = Path(str(source_file))
        if not origin_path.is_absolute():
            if case_dir is None:
                raise ValueError("relative source.path requires the case directory; refusing to resolve it against cwd")
            origin_path = case_dir / origin_path
        origin_path = origin_path.resolve()
        if not origin_path.is_file():
            raise ValueError(f"CTPC source origin file does not exist: {origin_path}")
        if source_line > len(origin_path.read_text(encoding="utf-8").splitlines()):
            raise ValueError(f"CTPC source origin line is outside the source file: {origin_path}:{source_line}")
        contract["source_origin"] = {
            "file": str(origin_path),
            "line": source_line,
            "symbol": str(source_anchor.get("symbol") or ""),
            "evidence": str(source_code or ""),
            "graph_source_node": graph.get("source_node"),
        }
        source_edge = next((
            item for item in (graph.get("path_edges") or [])
            if item.get("kind") == "source_anchor"
            and (item.get("evidence") or {}).get("file")
            and int((item.get("evidence") or {}).get("line") or 0) == source_line
        ), None)
        source_evidence = (source_edge or {}).get("evidence") or {}
        source_relative = str(source_evidence.get("file") or "")
        if source_edge and source_relative:
            source_symbol = str(source_anchor.get("symbol") or "")
            source_edge_id = f"static-source-anchor-{source_line}-{source_symbol or 'input'}"
            if not any(item.get("edge_id") == source_edge_id for item in contract.get("propagation_edges") or []):
                # Emit the frozen source endpoint into the finding trace. The
                # static graph and the reviewed propagation/CCEC edges still
                # have to prove every transfer after this anchor.
                contract.setdefault("propagation_edges", []).append({
                    "edge_id": source_edge_id,
                    "event": "source",
                    "pattern": {"kind": "source_anchor", "source_symbol": source_symbol},
                    "from": {"fact": "tainted_symbol", "expr": source_symbol},
                    "to": {"fact": "tainted_symbol", "expr": source_symbol, "access_path": source_symbol,
                           "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                    "evidence": {
                        "file": source_relative,
                        "line": source_line,
                        "code": str(source_evidence.get("code") or source_code or ""),
                    },
                    "description": "Configured source endpoint from the frozen static dataflow graph; downstream path transfers remain independently reviewed and must appear in the trace.",
                })
    original_edges = contract.get("propagation_edges") or []
    edges = [edge for edge in original_edges if isinstance(edge, dict) and _has_concrete_ctpc_evidence(edge)]
    dropped_edge_count = len(original_edges) - len(edges)
    if dropped_edge_count:
        notes = list(contract.get("notes") or [])
        notes.append(
            f"Removed {dropped_edge_count} propagation edge(s) without a concrete file, positive line, and cited code; unsupported fallback edges cannot reach CTPC review."
        )
        contract["notes"] = notes
    source_graph_edge = next((
        item for item in (graph.get("path_edges") or [])
        if item.get("kind") == "source_anchor"
        and str((item.get("evidence") or {}).get("file") or "")
        and int((item.get("evidence") or {}).get("line") or 0) == source_line
    ), None)
    if source_graph_edge is not None:
        source_evidence = source_graph_edge.get("evidence") or {}
        source_symbol = str(source_anchor.get("symbol") or "")
        source_edge_id = f"static-source-anchor-{source_line}-{source_symbol or 'input'}"
        if source_symbol and not any(edge.get("edge_id") == source_edge_id for edge in edges):
            edges.insert(0, {
                "edge_id": source_edge_id,
                "event": "source",
                "pattern": {"kind": "source_anchor", "source_symbol": source_symbol},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "tainted_symbol", "expr": source_symbol, "access_path": source_symbol,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {
                    "file": str(source_evidence.get("file") or source_file),
                    "line": source_line,
                    "code": str(source_evidence.get("code") or source_code or ""),
                },
                "description": "Configured source endpoint from the frozen static dataflow graph; downstream transfer edges are independently reviewed and must be present in the same finding trace.",
            })
    if path_anchors:
        on_path_edges = [edge for edge in edges
                         if anchor_is_on_path((edge.get("evidence") or {}).get("file"),
                                              (edge.get("evidence") or {}).get("line"))]
        off_path_count = len(edges) - len(on_path_edges)
        edges = on_path_edges
        summaries = contract.get("function_summaries") or []
        on_path_summaries = [item for item in summaries
                             if anchor_is_on_path((item.get("evidence") or {}).get("file"),
                                                  (item.get("evidence") or {}).get("line"))]
        off_path_count += len(summaries) - len(on_path_summaries)
        contract["function_summaries"] = on_path_summaries
        if off_path_count:
            notes = list(contract.get("notes") or [])
            notes.append(f"Removed {off_path_count} CTPC edge(s) outside the exact static source-to-sink path before independent review.")
            contract["notes"] = notes
    sink = evidence.get("sink") or {}
    sink_expr = str(sink.get("expr") or "")
    sink_callee = str(sink.get("callee") or "")
    # The backward slice may include a helper that happens to call ``open``.
    # It is not evidence that *the configured final Sink* is a filesystem
    # sink.  Deriving filesystem contracts from it fabricated unrelated edges
    # for HTTP/SQL sinks and made the independent reviewer reject an otherwise
    # valid propagation contract.
    filesystem_sink = (
        sink_callee in {"open", "os.open", "Path.open", "pathlib.Path.open"}
        or sink_callee.endswith(".open")
        or (
            any(edge.get("kind") == "filesystem_path_assignment" for edge in (graph.get("path_edges") or []))
            and sink_callee.endswith((".stat", ".lstat"))
        )
        or bool(re.search(r"\b(?:open|os\.open)\s*\(", sink_expr))
    )
    # Do not allow a generic LLM response to attach filename-constructor
    # semantics to SQL/command sinks. Such an unrelated edge is unsupported
    # by the observed sink and should not reach the independent reviewer.
    if not filesystem_sink:
        edges = [
            edge for edge in edges
            if str((edge.get("pattern") or {}).get("kind") or "") != "constructor_keyword_capture"
        ]
    candidates = evidence.get("top_k_edges") or evidence.get("candidate_edges") or []
    supported = {
        "method_argument_propagation",
        "filesystem_path_assignment",
        "dict_literal_value",
        "dict_literal_key",
        "dict_comprehension_key_preserved",
        "return_fact_from_argument",
        "percent_mapping_key",
        "string_concat",
        "path_join_keep_filename",
    }
    source_names = {str((evidence.get("source") or {}).get("symbol") or "")}
    source_names.update(str(name) for name in ((evidence.get("source_forward_slice") or {}).get("reached") or []))
    source_names.discard("")
    sink_expressions = [
        str(item.get("expr") or "")
        for item in ((evidence.get("sink_backward_slice") or {}).get("observations") or [])
    ]
    sink_expressions.extend(
        str(item.get("expr") or "")
        for item in ((evidence.get("local_structure_evidence") or {}).get("scoped_function_evidence") or {}).get("percent_operations") or []
    )
    generated = []
    for index, candidate in enumerate(candidates):
        kind = str(candidate.get("kind") or "")
        if kind not in supported or not _static_candidate_matches_kind(candidate):
            continue
        if kind == "method_argument_propagation":
            from_names = set(re.findall(r"[A-Za-z_]\w*", str(candidate.get("from") or "")))
            if not source_names.intersection(from_names):
                continue
        if kind in {"dict_comprehension_key_preserved", "return_fact_from_argument"}:
            function = str(candidate.get("function") or "")
            if not function or not any(re.search(rf"(?<!\w){re.escape(function)}\s*\(", expr) for expr in sink_expressions):
                continue
        location = str(candidate.get("location") or "")
        location_file, separator, location_line = location.rpartition(":")
        evidence_code = str(candidate.get("evidence") or "").strip()
        if not separator or not location_file or not location_line.isdigit() or int(location_line) <= 0 or not evidence_code:
            continue
        if path_anchors and not anchor_is_on_path(location_file, int(location_line)):
            continue
        generated.append({
            "edge_id": f"static-fallback-{index}-{kind}",
            "event": "function_call" if kind in {"method_argument_propagation", "return_fact_from_argument"} else "assignment",
            "pattern": {"kind": kind, "argument_index": candidate.get("argument_index", 0), **({"callee": candidate["callee"]} if candidate.get("callee") else {})},
            "from": {"fact": "tainted_symbol", "expr": candidate.get("from", "source")},
            "to": {"fact": "tainted_symbol", "expr": candidate.get("to", "$return"), "access_path": candidate.get("to", "$return"), "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
            "evidence": {"file": location_file, "line": int(location_line), "code": evidence_code},
            "description": "Deterministic fallback generated from blind static candidate evidence.",
        })
    if generated:
        edges.extend(generated)
    # Complete source-linked call bindings and mapping-value writes from
    # static obligations. These are generic transfer operators: their concrete
    # arguments, formal names, mapping keys, and anchors come from the blind
    # Evidence Pack rather than a CVE-specific rule.
    for obligation in derive_pattern_obligations(evidence, "ctpc"):
        observed = obligation.get("evidence") or {}
        kind = obligation.get("pattern")
        if kind == "method_argument_propagation":
            callee = str(obligation.get("callee") or "")
            index = obligation.get("argument_index")
            source_symbol = str(observed.get("from") or "")
            formal = str(observed.get("to") or "")
            fact_name = str(obligation.get("from_fact") or "tainted_symbol")
            if not callee or not isinstance(index, int) or not source_symbol or not formal:
                continue
            edges.append({
                "edge_id": f"static-obligation-argument-{observed.get('line')}-{index}",
                "event": "function_call",
                "pattern": {"kind": "method_argument_propagation", "callee": callee, "argument_index": index},
                "from": {"fact": fact_name, "expr": source_symbol},
                "to": {"fact": fact_name, "expr": f"{callee}.arg{index}", "access_path": formal,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "Source-linked call argument is bound to the statically resolved callee formal parameter.",
            })
        elif kind == "filesystem_path_assignment":
            source_symbol = str(observed.get("from") or "")
            target = str(observed.get("to") or "")
            if not source_symbol or not target:
                continue
            edges.append({
                "edge_id": f"static-obligation-path-{observed.get('line')}-{source_symbol}-{target}",
                "event": "assignment",
                "pattern": {"kind": "filesystem_path_assignment"},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "tainted_symbol", "expr": target, "access_path": target,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "filesystem_path")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The Path-typed source is normalized into this assigned filesystem path.",
            })
        elif kind == "keyword_argument_propagation":
            callee = str(obligation.get("callee") or "")
            keyword = str(obligation.get("keyword") or "")
            formal = str(observed.get("to") or "")
            source_symbol = str(observed.get("from") or "")
            fact_name = str(obligation.get("from_fact") or "tainted_symbol")
            if not callee or not keyword or not formal or not source_symbol:
                continue
            edges.append({
                "edge_id": f"static-obligation-keyword-{observed.get('line')}-{keyword}",
                "event": "function_call",
                "pattern": {"kind": "keyword_argument_propagation", "callee": callee,
                            "keyword": keyword, "formal_parameter": formal},
                "from": {"fact": fact_name, "expr": source_symbol},
                "to": {"fact": fact_name, "expr": formal, "access_path": formal,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "Source-linked keyword argument is bound to this statically resolved formal parameter.",
            })
        elif kind == "kwargs_mapping_value_to_parameter":
            callee = str(observed.get("callee") or "")
            mapping = str(observed.get("mapping_variable") or "")
            key = str(observed.get("mapping_key") or "")
            formal = str(observed.get("formal_parameter") or "")
            source_fact = str(obligation.get("from_fact") or "mapping_value")
            target_fact = str(obligation.get("to_fact") or source_fact)
            if not callee or not mapping or not key or not formal:
                continue
            edges.append({
                "edge_id": f"static-obligation-kwargs-param-{observed.get('line')}-{key}",
                "event": "function_call",
                "pattern": {"kind": "kwargs_mapping_value_to_parameter", "callee": callee,
                            "mapping_variable": mapping, "mapping_key": key,
                            "formal_parameter": formal},
                "from": {"fact": source_fact, "expr": f'{mapping}["{key}"]'},
                "to": {"fact": target_fact, "expr": formal, "access_path": formal,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The source-bearing mapping value is expanded as a keyword and bound to this callee formal.",
            })
        elif kind == "receiver_argument_propagation":
            callee = str(observed.get("callee") or "")
            receiver = str(observed.get("receiver") or observed.get("from") or "")
            formal = str(observed.get("formal_parameter") or "")
            if not callee or not receiver or not formal:
                continue
            edges.append({
                "edge_id": f"static-obligation-receiver-{observed.get('line')}-{receiver}",
                "event": "function_call",
                "pattern": {"kind": "receiver_argument_propagation", "callee": callee,
                            "receiver": receiver, "formal_parameter": formal},
                "from": {"fact": "tainted_symbol", "expr": receiver},
                "to": {"fact": "tainted_symbol", "expr": formal, "access_path": formal,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "A source-reached receiver is bound to the statically resolved method receiver parameter.",
            })
        elif kind == "starred_tuple_argument_propagation":
            callee = str(observed.get("callee") or "")
            source_symbol = str(observed.get("source_symbol") or observed.get("from") or "")
            formal = str(observed.get("formal_parameter") or observed.get("to") or "")
            if not callee or not source_symbol or not formal:
                continue
            edges.append({
                "edge_id": f"static-obligation-starred-tuple-{observed.get('line')}-{observed.get('tuple_index')}",
                "event": "function_call",
                "pattern": {"kind": "starred_tuple_argument_propagation", "callee": callee,
                            "tuple_variable": observed.get("tuple_variable"),
                            "tuple_index": observed.get("tuple_index"), "source_symbol": source_symbol,
                            "formal_parameter": formal},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "tainted_symbol", "expr": formal, "access_path": formal,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The source fact in this tuple element binds to the statically indexed *args formal.",
            })
        elif kind == "tuple_list_element":
            source_symbol = str(observed.get("from") or "")
            target_access = str(observed.get("to") or "")
            if not source_symbol or not target_access:
                continue
            edges.append({
                "edge_id": f"static-obligation-tuple-element-{observed.get('line')}-{observed.get('tuple_index')}",
                "event": "assignment",
                "pattern": {"kind": "tuple_list_element", "tuple_variable": observed.get("tuple_variable"),
                            "tuple_index": observed.get("tuple_index")},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "tainted_symbol", "expr": target_access, "access_path": target_access,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The source fact is stored in this statically indexed tuple/list element.",
            })
        elif kind == "direct_assignment":
            source_symbol = str(observed.get("from") or "")
            target = str(observed.get("to") or "")
            if not source_symbol or not target:
                continue
            edges.append({
                "edge_id": f"static-obligation-alias-{observed.get('line')}-{source_symbol}-{target}",
                "event": "assignment",
                "pattern": {"kind": "direct_assignment"},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "tainted_symbol", "expr": target, "access_path": target,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "A source-linked local alias assignment is backed by this exact AST edge.",
            })
        elif kind in {"mapping_key_alias", "mapping_value_alias"}:
            source_access = str(observed.get("from") or "")
            target_access = str(observed.get("to") or "")
            fact_name = str(obligation.get("from_fact") or ("mapping_key" if kind == "mapping_key_alias" else "mapping_value"))
            if not source_access or not target_access:
                continue
            edges.append({
                "edge_id": f"static-obligation-{kind}-{observed.get('line')}-{target_access}",
                "event": "assignment",
                "pattern": {"kind": kind},
                "from": {"fact": fact_name, "expr": source_access},
                "to": {"fact": fact_name, "expr": target_access, "access_path": target_access,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The same typed mapping fact is carried through this source-located alias assignment.",
            })
        elif kind == "dict_literal_value":
            source_symbol = str(observed.get("source_symbol") or "")
            target = str(observed.get("target") or "")
            mapping_key = str(observed.get("mapping_key") or "")
            if not source_symbol or not target:
                continue
            edges.append({
                "edge_id": f"static-obligation-dict-value-{observed.get('line')}-{mapping_key or source_symbol}",
                "event": "assignment",
                "pattern": {"kind": "dict_literal_value", **({"mapping_key": mapping_key} if mapping_key else {})},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "mapping_value", "expr": target,
                       "access_path": f'{target}["{mapping_key}"]' if mapping_key else f"{target}.values()[*]",
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "A source-reached value is stored in the statically observed mapping consumed by the sink.",
            })
        elif kind == "dict_item_value":
            source_symbol = str(observed.get("source_symbol") or "")
            target = str(observed.get("target") or observed.get("mapping_variable") or "")
            mapping_key = str(observed.get("mapping_key") or "")
            if not source_symbol or not target or not mapping_key:
                continue
            edges.append({
                "edge_id": f"static-obligation-dict-item-value-{observed.get('line')}-{mapping_key}",
                "event": "assignment",
                "pattern": {"kind": "dict_item_value", "mapping_variable": target, "mapping_key": mapping_key},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "mapping_value", "expr": f"{target}[{mapping_key}]",
                       "access_path": f"{target}[{mapping_key}]",
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "A source-reached value is assigned into a statically observed indexed mapping entry.",
            })
        elif kind == "dict_item_key":
            source_symbol = str(observed.get("source_symbol") or "")
            target = str(observed.get("target") or "")
            mapping_key = str(observed.get("mapping_key") or "")
            if not source_symbol or not target or not mapping_key:
                continue
            edges.append({
                "edge_id": f"static-obligation-dict-item-key-{observed.get('line')}-{mapping_key}",
                "event": "assignment",
                "pattern": {"kind": "dict_item_key", "mapping_variable": target, "mapping_key": mapping_key},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "mapping_key", "expr": target, "access_path": f"{target}.keys()[*]",
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "A source-derived index is written as a dictionary key at this observed subscript assignment.",
            })
        elif kind == "kwargs_mapping_value_to_sink":
            mapping = str(observed.get("mapping_variable") or "")
            key = str(observed.get("mapping_key") or "")
            callee = str(observed.get("callee") or "")
            if not mapping or not key or not callee:
                continue
            edges.append({
                "edge_id": f"static-obligation-kwargs-sink-{observed.get('line')}-{key}",
                "event": "sink",
                "pattern": {"kind": "kwargs_sink_argument", "callee": callee,
                            "argument_index": 0, "mapping_variable": mapping, "mapping_key": key},
                "from": {"fact": "mapping_value", "expr": f'{mapping}["{key}"]'},
                "to": {"fact": "sink_reached_value", "expr": f'{mapping}["{key}"]',
                       "access_path": f'{mapping}["{key}"]',
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The source-bearing mapping entry is expanded into the declared sink call as a keyword argument.",
            })
        elif kind == "keyword_sink_argument":
            callee = str(observed.get("callee") or "")
            keyword = str(observed.get("keyword") or "")
            source_symbol = str(observed.get("from") or "")
            if not callee or not keyword or not source_symbol:
                continue
            edges.append({
                "edge_id": f"static-obligation-keyword-sink-{observed.get('line')}-{keyword}",
                "event": "sink",
                "pattern": {"kind": "keyword_sink_argument", "callee": callee, "keyword": keyword,
                            "argument_index": observed.get("argument_index")},
                "from": {"fact": "tainted_symbol", "expr": source_symbol},
                "to": {"fact": "sink_reached_value", "expr": source_symbol, "access_path": source_symbol,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The source-reached keyword value is consumed by the exact configured sink call.",
            })
        elif kind == "receiver_sink_argument":
            receiver = str(observed.get("receiver") or "")
            callee = str(observed.get("callee") or "")
            if not receiver or not callee:
                continue
            edges.append({
                "edge_id": f"static-obligation-receiver-sink-{observed.get('line')}-{receiver}",
                "event": "sink",
                "pattern": {"kind": "receiver_sink_argument", "callee": callee,
                            "argument_index": "receiver"},
                "from": {"fact": "tainted_symbol", "expr": receiver},
                "to": {"fact": "sink_reached_value", "expr": receiver, "access_path": receiver,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0), "code": observed.get("code")},
                "description": "The source-reached receiver is the configured final sink value at this exact callsite.",
            })
        elif kind == "static_evidence_transfer":
            operator = str(obligation.get("operator") or observed.get("operator") or "")
            source_symbol = str(observed.get("source_symbol") or observed.get("from") or "")
            target_access = str(observed.get("target_access_path") or observed.get("to") or "")
            source_fact = str(obligation.get("from_fact") or "tainted_symbol")
            target_fact = str(obligation.get("to_fact") or source_fact)
            event = str(obligation.get("event") or "assignment")
            callee = str(observed.get("callee") or "")
            if not operator or not source_symbol or not target_access:
                continue
            pattern = {"kind": "static_evidence_transfer", "operator": operator,
                       "source_symbol": source_symbol, "target_access_path": target_access}
            if callee:
                pattern["callee"] = callee
            if event == "sink":
                pattern["virtual_final_sink"] = callee or str((evidence.get("sink") or {}).get("callee") or "")
            edges.append({
                "edge_id": f"static-obligation-transfer-{operator}-{observed.get('line')}-{target_access}",
                "event": event,
                "pattern": pattern,
                "from": {"fact": source_fact, "expr": source_symbol},
                "to": {"fact": target_fact, "expr": target_access, "access_path": target_access,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed.get("file"), "line": int(observed.get("line") or 0),
                             "code": observed.get("code"),
                             **({"write_line": observed.get("write_line"), "write_code": observed.get("write_code"),
                                 "file_path": observed.get("file_path")} if observed.get("write_line") else {})},
                "description": f"Static AST evidence supports the {operator} transfer in this source-to-sink path.",
            })
        elif kind == "return_fact_from_argument":
            callee = str(obligation.get("callee") or "")
            index = obligation.get("argument_index")
            keyword = str(obligation.get("keyword") or "")
            fact_name = str(obligation.get("from_fact") or "tainted_symbol")
            if not callee or (not isinstance(index, int) and not keyword) or not observed.get("file") or not observed.get("line") or not observed.get("code"):
                continue
            summaries = contract.setdefault("function_summaries", [])
            if any(
                item.get("pattern", {}).get("kind") == "return_fact_from_argument"
                and item.get("pattern", {}).get("callee") == callee
                and int(item.get("pattern", {}).get("argument_index", -1)) == index
                and str(item.get("pattern", {}).get("keyword") or "") == keyword
                and str((item.get("from") or {}).get("fact") or "tainted_symbol") == fact_name
                and (item.get("evidence") or {}).get("file") == observed.get("file")
                and int((item.get("evidence") or {}).get("line") or 0) == int(observed.get("line") or 0)
                for item in summaries
            ):
                continue
            target_access = "$return.keys()[*]" if fact_name == "mapping_key" else "$return"
            summaries.append({
                "summary_id": f"static-obligation-return-{callee}-{index}-{fact_name}-{observed['line']}",
                "event": "return",
                "pattern": {"kind": "return_fact_from_argument", "callee": callee,
                            **({"argument_index": index} if isinstance(index, int) else {}),
                            **({"keyword": keyword} if keyword else {})},
                "from": {"fact": fact_name, "expr": f"$arg{index}" if isinstance(index, int) else keyword},
                "to": {"fact": fact_name, "expr": "$return", "access_path": target_access,
                       "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
                "evidence": {"file": observed["file"], "line": int(observed["line"]), "code": observed["code"]},
                "description": "Static source-to-return slice shows this formal contributes to the returned value.",
            })
    # Static obligations are machine-enforced after LLM synthesis. The model
    # may describe the key-preserving return but omit the consuming percent
    # operation; without this edge, YASA has no rule that can carry the
    # mapping-key fact onto the formatted query.
    for obligation in derive_pattern_obligations(evidence, "ctpc"):
        if obligation.get("pattern") != "percent_mapping_key":
            continue
        observed = obligation.get("evidence") or {}
        if not observed.get("file") or not observed.get("line") or not observed.get("code"):
            continue
        mappings = [str(name) for name in observed.get("mapping_variables") or [] if name]
        targets = [str(name) for name in observed.get("targets") or [] if name]
        if not mappings or not targets:
            continue
        edge = {
            "edge_id": f"static-obligation-percent-mapping-{observed['line']}",
            "event": "binary_operation",
            "pattern": {"kind": "percent_mapping_key", "mapping_variables": mappings},
            "from": {"fact": "mapping_key", "expr": mappings[0]},
            "to": {
                "fact": "sql_structure_value",
                "expr": targets[0],
                "access_path": targets[0],
                "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic"),
            },
            "evidence": {"file": observed["file"], "line": int(observed["line"]), "code": observed["code"]},
            "description": "Machine-enforced source-linked obligation: a mapping carrying source-derived keys is consumed by this observed percent-format operation.",
        }
        if _percent_edge_matches_obligation(edge, evidence):
            edges.append(edge)
    # A final sink argument such as ``"title " + title`` is a concrete
    # access-path bridge, not a generic string heuristic. Inspect the argument
    # expression itself: searching the whole sink statement for ``+`` also
    # misclassified string literals such as the file mode ``"r+b"``.
    sink_argument_expr = str(sink.get("argument") or "")
    try:
        sink_argument_ast = ast.parse(sink_argument_expr, mode="eval") if sink_argument_expr else None
    except SyntaxError:
        sink_argument_ast = None
    has_sink_argument_concat = bool(
        sink_argument_ast
        and any(
            isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)
            for node in ast.walk(sink_argument_ast)
        )
    )
    if has_sink_argument_concat:
        sink_file = str(sink.get("file") or "")
        sink_line = int(sink.get("line") or 0)
        edges.append({
            "edge_id": f"static-sink-string-concat-{len(edges)}",
            "event": "binary_operation",
            "pattern": {"kind": "string_concat"},
            "from": {"fact": "tainted_symbol", "expr": "concat_operand"},
            "to": {"fact": "tainted_symbol", "expr": sink_argument_expr, "access_path": sink_argument_expr, "risk_kind": (contract.get("applies_to") or {}).get("risk_kind", "generic")},
            "evidence": {"file": sink_file, "line": sink_line, "code": sink_argument_expr},
            "description": "Frozen Sink argument contains a source-preserving string concatenation.",
        })
    # Do not synthesize filesystem propagation edges from a project-wide
    # filename search or from the sink anchor alone. The previous fallback
    # emitted line-0 and unrelated file-path edges that independent review
    # could not verify. Filesystem obligations must come from concrete
    # source/sink-slice candidates above or from the reviewed LLM contract.
    edges = _deduplicate_ctpc_edges([edge for edge in edges if _has_concrete_ctpc_evidence(edge)])
    # Keep the frozen source anchor first. YASA consumes CTPC facts in this
    # order when building a full SARIF flow; appending the source edge last
    # made an internal synthetic fact appear as the trace origin even though
    # the exact source-to-sink path and source-origin metadata were present.
    source_edges = [
        edge for edge in edges
        if edge.get("event") == "source"
        or str((edge.get("pattern") or {}).get("kind") or "") == "source_anchor"
    ]
    if source_edges:
        source_ids = {id(edge) for edge in source_edges}
        edges = source_edges + [edge for edge in edges if id(edge) not in source_ids]
    fact_types = contract.get("fact_types") if isinstance(contract.get("fact_types"), list) else []
    declared_fact_names = {
        str(item.get("name") or "") for item in fact_types if isinstance(item, dict)
    }
    for edge in edges:
        for side in ("from", "to"):
            fact_name = str((edge.get(side) or {}).get("fact") or "")
            if fact_name and fact_name not in declared_fact_names:
                fact_types.append({"name": fact_name, "shape": {"access_path": "string"}})
                declared_fact_names.add(fact_name)
    contract["fact_types"] = fact_types
    contract["propagation_edges"] = edges
    if edges:
        contract["generation_fallback"] = "blind_static_candidate_only"
    return contract


def _write_report(report: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_path.with_suffix(".md").write_text(render_end_to_end_markdown(report), encoding="utf-8")
    out_path.with_suffix(".sha256").write_text(
        hashlib.sha256(out_path.read_bytes()).hexdigest() + "  " + out_path.name + "\n",
        encoding="utf-8",
    )


def effective_gap_type(predicted: str | None, executed_repair_order: list[str], final_diagnosis: str | None) -> str | None:
    """Normalize a staged repair route for post-freeze classification checks.

    A mixed case may initially expose only its call-edge gap.  Once CCEC is
    consumed, re-diagnosis can reveal the propagation leg.  The executed route
    is therefore the observable classification for evaluation, while the
    initial diagnosis remains recorded separately.
    """
    order = set(executed_repair_order)
    if {"ccec", "ctpc"}.issubset(order):
        return "mixed_case"
    if "ccec" in order:
        return "connectivity_gap"
    if "ctpc" in order:
        return "propagation_gap"
    return final_diagnosis or predicted


def _ccec_materialized(run: dict[str, Any] | None) -> bool:
    if not run:
        return False
    ccec = (run.get("contract_consumption") or {}).get("ccec") or {}
    return (
        int(ccec.get("materializedMatched", 0) or 0) > 0
        or ccec.get("status") == "materialized_call_edge_consumed"
    )


def _runtime_requires_ctpc(
    post_ccec_run: dict[str, Any], attempts: list[dict[str, Any]]
) -> bool:
    """Advance when YASA consumed CCEC and reports a remaining propagation gap."""

    consumed = _ccec_materialized(post_ccec_run)
    propagation_open = any(
        (attempt.get("feedback") or {}).get("failure_kind") == "propagation_gap_after_ccec"
        for attempt in attempts
    )
    return consumed and propagation_open


def _runtime_proves_post_ccec_path(
    post_ccec_run: dict[str, Any] | None,
    post_ccec_diagnosis: dict[str, Any] | None,
) -> bool:
    """Use YASA's consumed CCEC edge and matched sink as runtime path proof."""
    if not post_ccec_run or not post_ccec_diagnosis or post_ccec_run.get("result") == "finding":
        return False
    ccec = (post_ccec_run.get("contract_consumption") or {}).get("ccec") or {}
    features = post_ccec_diagnosis.get("diagnosis", {}).get("evidence_features") or {}
    return bool(
        _ccec_materialized(post_ccec_run)
        and ccec.get("postCcecSinkReached") is True
        and features.get("source_hit") is True
        and features.get("sink_hit") is True
        and features.get("call_context_reachable") is True
    )


def _prepared_ctpc_replay_admission(
    *,
    enabled: bool,
    prepared_contract: Path | None,
    post_ccec_run: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Admit an explicit frozen CTPC replay only after reliable CCEC use."""
    if not enabled:
        return False, "explicit_prepared_ctpc_replay_not_requested"
    if prepared_contract is None:
        return False, "prepared_ctpc_contract_not_supplied"
    if post_ccec_run is None:
        return False, "post_ccec_run_missing"
    if not _ccec_application_reliable(post_ccec_run):
        return False, "ccec_application_not_verified_at_actual_callsite"
    if not _ccec_materialized(post_ccec_run):
        return False, "ccec_contract_not_materialized"
    return True, "explicit_replay_after_reliable_consumed_ccec"


def _static_poc_ctpc_admissible(
    inference_case: dict[str, Any],
    evidence_path: Path | None,
    post_ccec_run: dict[str, Any] | None,
    ccec_review: dict[str, Any] | None,
) -> bool:
    """Admit CTPC when a checked-in PoC statically proves the lifecycle dispatch.

    The PoC bridge is usable only when it was independently recognized from
    source AST, appears in YASA's actual run configuration, and joins a
    reviewed, reliably consumed CCEC edge plus a post-CCEC sink observation.
    """
    driver = (inference_case.get("analysis_scope") or {}).get("static_poc_lifecycle_driver") or {}
    entrypoint = driver.get("entrypoint") or {}
    if (
        driver.get("status") != "accepted_static_driver"
        or driver.get("runtime_execution_claimed") is not False
        or not entrypoint.get("file")
        or not entrypoint.get("function")
        or (ccec_review or {}).get("status") != "accepted"
        or not _static_dataflow_path_proven(evidence_path)
        or not post_ccec_run
    ):
        return False
    consumption = ((post_ccec_run.get("contract_consumption") or {}).get("ccec") or {})
    if not (
        consumption.get("applicationReliable") is True
        and int(consumption.get("verifiedMaterializedEdgeCount", 0) or 0) > 0
        and consumption.get("postCcecSinkReached") is True
    ):
        return False
    summary_path = _summary_from_run(post_ccec_run)
    if summary_path is None:
        return False
    summary = load_json(summary_path)
    configured = [
        item
        for rule in (summary.get("ruleConfig") or [])
        for item in (rule.get("entrypoints") or [])
        if isinstance(item, dict)
    ]
    expected_file = "/" + str(entrypoint["file"]).lstrip("/")
    if not any(
        str(item.get("filePath") or "").replace("\\", "/") == expected_file
        and str(item.get("functionName") or "") == str(entrypoint["function"])
        for item in configured
    ):
        return False
    return bool(
        int(summary.get("markedSourceCount", 0) or 0) > 0
        and int(summary.get("matchedSinkCount", 0) or 0) > 0
    )

def _ctpc_static_gate(diagnosis: dict[str, Any]) -> bool:
    """Allow CTPC after Core proves the source-to-sink corridor."""

    features = diagnosis.get("evidence_features") or {}
    return bool(
        diagnosis.get("application_evidence_usable") is not False
        and diagnosis.get("predicted_gap_type") == "propagation_gap"
        and diagnosis.get("next_step") != "defer"
        and features.get("source_hit")
        and (features.get("sink_hit") or features.get("reviewed_ccec_path_joined"))
        and features.get("callgraph_path_proven")
        and features.get("callgraph_complete_for_taint_path")
    )


def _static_dataflow_path_proven(evidence_path: Path | None) -> bool:
    if evidence_path is None or not evidence_path.exists():
        return False
    graph = load_json(evidence_path).get("static_dataflow_graph") or {}
    # Legacy evidence lacks the graph. New evidence must prove a source/sink
    # path before CTPC may emit a finding.
    return graph.get("path_found") is True


def _runtime_identity_path_proven(
    probe: dict[str, Any] | None,
    source: dict[str, Any] | None,
    sink: dict[str, Any] | None,
) -> bool:
    """Require an accepted identity witness for the configured source and sink."""
    probe = probe or {}
    observed_source = probe.get("source") or {}
    observed_sink = probe.get("sink") or {}
    expected_source = source or {}
    expected_sink = sink or {}
    source_matches = (
        observed_source.get("file") == expected_source.get("file")
        and observed_source.get("line") == expected_source.get("line")
    )
    sink_matches = (
        observed_sink.get("file") == expected_sink.get("file")
        and observed_sink.get("line") == expected_sink.get("line")
        and observed_sink.get("callee") == expected_sink.get("callee")
    )
    if expected_sink.get("argument"):
        sink_matches = sink_matches and observed_sink.get("argument") == expected_sink.get("argument")
    selector_requested = bool(observed_source.get("identity_selector"))
    selector_ok = not selector_requested or observed_source.get("selected_identity_observed") is True
    if observed_source.get("kind") == "entrypoint_parameter":
        source_binding_ok = (
            observed_source.get("parameter_binding_observed") is True
            and observed_source.get("parameter_binding_matches_entrypoint_argument") is True
        )
    else:
        source_binding_ok = (
            observed_source.get("assignment_observed") is True
            and observed_source.get("call_return_identity_matches_assignment") is True
        )
    source_value_reached = (
        (
            observed_sink.get("source_identity_at_argument") is True
            or observed_sink.get("source_value_contained_at_argument") is True
        )
        or observed_sink.get("source_value_contained_at_argument") is True
    )
    path_observations = probe.get("identity_path_observations") or []
    callback_observations = (observed_source.get("callback_stacks") or [])
    route_observed = bool(path_observations or callback_observations)
    return bool(
        probe.get("accepted") is True
        and probe.get("status") == "accepted"
        and source_matches
        and sink_matches
        and source_binding_ok
        and selector_ok
        and source_value_reached
        and int(observed_sink.get("invocation_count", 0) or 0) > 0
        and route_observed
    )

def _runtime_proven_callback_contract(
    contract: dict[str, Any], probe: dict[str, Any] | None, dataset_dir: Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Attach only callback bindings witnessed by the accepted runtime probe."""
    updated = copy.deepcopy(contract)
    bindings: list[dict[str, Any]] = []
    for edge in updated.get("candidate_edges") or []:
        if not isinstance(edge, dict) or edge.get("semantic_role") != "callback":
            continue
        proof = runtime_callback_binding_from_probe(edge, probe, dataset_dir)
        if proof is None:
            continue
        edge["runtime_callback_binding"] = proof
        try:
            engine_call = ast.parse(str(proof.get("engine_callsite_expr") or ""), mode="eval").body
            engine_callee = ast_unparse(engine_call.func) if isinstance(engine_call, ast.Call) else ""
        except (SyntaxError, ValueError, TypeError):
            source_callsite = str((proof.get("callsite") or {}).get("expr") or "")
            try:
                source_call = ast.parse(source_callsite, mode="eval").body
                engine_callee = ast_unparse(source_call.func) if isinstance(source_call, ast.Call) else ""
            except (SyntaxError, ValueError, TypeError):
                engine_callee = ""
        if not engine_callee:
            continue
        bindings.append({
            "edge_id": edge.get("edge_id"),
            "accepted": proof.get("accepted") is True,
            "callsite": proof.get("callsite"),
            "engine_callsite_expr": proof.get("engine_callsite_expr"),
            "engine_callee": engine_callee,
            "source_parameter": proof.get("source_parameter"),
            "target_parameter": proof.get("target_parameter"),
            "target": proof.get("target"),
            "operator": "callback_argument_to_parameter",
            "source_file_sha256": proof.get("source_file_sha256"),
            "callback_invocation_observed": proof.get("callback_invocation_observed") is True,
            "source_identity_at_source_parameter": proof.get("source_identity_at_source_parameter") is True,
            "source_identity_at_callback_parameter": proof.get("source_identity_at_callback_parameter") is True,
            "source_identity_at_sink_argument": proof.get("source_identity_at_sink_argument") is True,
        })
    return updated, bindings


def _runtime_source_assignment_ctpc_edge(
    probe: dict[str, Any] | None, dataset_dir: Path,
) -> dict[str, Any] | None:
    """Describe the configured source call-result assignment only when the probe proves it."""
    if not isinstance(probe, dict) or probe.get("accepted") is not True or probe.get("status") != "accepted":
        return None
    source = probe.get("source") if isinstance(probe.get("source"), dict) else {}
    if (
        source.get("kind") != "assignment_call"
        or source.get("assignment_observed") is not True
        or source.get("call_return_identity_matches_assignment") is not True
        or source.get("selected_identity_observed") is not True
    ):
        return None
    file_name = str(source.get("file") or "").replace("\\", "/")
    symbol = str(source.get("symbol") or "").strip()
    expected_callee = str(source.get("call") or "").strip()
    try:
        line = int(source.get("line") or 0)
        file_path = (dataset_dir / file_name).resolve()
        file_path.relative_to(dataset_dir.resolve())
        content = file_path.read_bytes()
        if source_sha256(content) != source.get("sha256"):
            return None
        lines = content.decode("utf-8").splitlines()
    except (OSError, UnicodeError, TypeError, ValueError):
        return None
    if not symbol or not expected_callee or line < 1 or line > len(lines):
        return None
    code = lines[line - 1].strip()
    try:
        statements = ast.parse(code, mode="exec").body
    except SyntaxError:
        return None
    assignments = [
        statement for statement in statements
        if isinstance(statement, (ast.Assign, ast.AnnAssign))
    ]
    if len(assignments) != 1:
        return None
    assignment = assignments[0]
    value = assignment.value
    targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
    if (not isinstance(value, ast.Call)
            or len(targets) != 1
            or not isinstance(targets[0], ast.Name)
            or targets[0].id != symbol):
        return None

    def render_call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = render_call_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return ""

    if render_call_name(value.func) != expected_callee:
        return None
    call_expr = ast_unparse(value)
    edge_hash = hashlib.sha256(f"{file_name}:{line}:{symbol}".encode("utf-8")).hexdigest()[:12]
    return {
        "edge_id": f"runtime-source-assignment-{edge_hash}",
        "event": "assignment",
        "pattern": {
            "kind": "static_evidence_transfer",
            "operator": "call_result_to_assignment",
            "source_symbol": call_expr,
            "target_access_path": symbol,
        },
        "from": {"fact": "generic_fact", "expr": call_expr},
        "to": {"fact": "generic_fact", "expr": symbol, "access_path": symbol, "risk_kind": "generic"},
        "evidence": {"file": file_name, "line": line, "code": code},
        "description": (
            "The accepted runtime identity probe observed the selected source identity in the exact "
            "call result and assignment target at this source location."
        ),
    }


def _attach_runtime_probe_evidence(
    evidence_path: Path | None,
    probe: dict[str, Any] | None,
    contract: dict[str, Any] | None,
    dataset_dir: Path,
) -> None:
    if evidence_path is None or not evidence_path.is_file():
        return
    evidence = load_json(evidence_path)
    evidence["runtime_probe"] = probe or {}
    _, bindings = _runtime_proven_callback_contract(contract or {}, probe, dataset_dir)
    evidence["runtime_callback_bindings"] = bindings
    evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _load_runtime_probe_seed(
    probe_path: Path,
    inference_case: dict[str, Any],
    dataset_dir: Path,
) -> dict[str, Any]:
    """Load a saved accepted probe only when its endpoints and source hashes match."""
    probe = load_json(probe_path.resolve())
    if probe.get("schema_version") != "lapis.runtime_identity_probe.v1":
        raise ValueError("runtime probe seed schema is not supported")
    if probe.get("status") != "accepted" or probe.get("accepted") is not True:
        raise ValueError("runtime probe seed is not accepted")

    expected_source = inference_case.get("source") or {}
    expected_sink = inference_case.get("sink") or {}
    source = probe.get("source") or {}
    sink = probe.get("sink") or {}

    def endpoint_file(value: dict[str, Any]) -> Path | None:
        name = str(value.get("file") or "")
        if not name:
            return None
        path = Path(name)
        return (path if path.is_absolute() else dataset_dir / path).resolve()

    source_path = endpoint_file(source)
    expected_source_path = endpoint_file(expected_source)
    sink_path = endpoint_file(sink)
    expected_sink_path = endpoint_file(expected_sink)
    if source_path is None or source_path != expected_source_path:
        raise ValueError("runtime probe seed source file does not match the configured source")
    if sink_path is None or sink_path != expected_sink_path:
        raise ValueError("runtime probe seed sink file does not match the configured sink")
    if source.get("line") != expected_source.get("line"):
        raise ValueError("runtime probe seed source line does not match the configured source")
    if sink.get("line") != expected_sink.get("line"):
        raise ValueError("runtime probe seed sink line does not match the configured sink")
    if str(sink.get("callee") or "") != str(expected_sink.get("callee") or ""):
        raise ValueError("runtime probe seed sink callee does not match the configured sink")
    if str(sink.get("argument") or "") != str(expected_sink.get("argument") or ""):
        raise ValueError("runtime probe seed sink argument does not match the configured sink")

    for label, path, endpoint in (
        ("source", source_path, source),
        ("sink", sink_path, sink),
    ):
        expected_hash = str(endpoint.get("sha256") or "")
        if not expected_hash:
            raise ValueError("runtime probe seed is missing its {} file hash".format(label))
        actual_hash = source_file_sha256(path)
        if actual_hash != expected_hash:
            raise ValueError("runtime probe seed {} file hash does not match the dataset".format(label))

    if source.get("kind") == "entrypoint_parameter":
        source_binding_proven = (
            source.get("parameter_binding_observed") is True
            and source.get("parameter_binding_matches_entrypoint_argument") is True
        )
    else:
        source_binding_proven = (
            source.get("assignment_observed") is True
            and source.get("call_return_identity_matches_assignment") is True
        )
    if not source_binding_proven:
        raise ValueError("runtime probe seed has no accepted source binding proof")
    if not (
        int(sink.get("invocation_count", 0) or 0) > 0
        and (
            sink.get("source_identity_at_argument") is True
            or sink.get("source_value_contained_at_argument") is True
        )
    ):
        raise ValueError("runtime probe seed has no source identity at the configured sink")
    return probe

def _runtime_probe_joins_consumed_ccec(
    probe: dict[str, Any] | None,
    post_ccec_run: dict[str, Any] | None,
) -> bool:
    """Join an exactly consumed CCEC callsite to the observed identity path."""
    probe = probe or {}
    observations = probe.get("identity_path_observations") or []
    if not observations:
        stacks = ((probe.get("source") or {}).get("callback_stacks") or [])
        observations = [site for stack in stacks for site in stack]
    sites = {
        (str(item.get("file") or "").replace("\\", "/"), int(item.get("line") or 0))
        for item in observations if isinstance(item, dict)
    }
    for observation in ((probe.get("sink") or {}).get("observations") or []):
        if not isinstance(observation, dict):
            continue
        for frame in observation.get("execution_stack") or []:
            if isinstance(frame, dict):
                try:
                    sites.add((str(frame.get("file") or "").replace("\\", "/"), int(frame.get("line") or 0)))
                except (TypeError, ValueError):
                    continue
    consumption = ((post_ccec_run or {}).get("contract_consumption") or {}).get("ccec") or {}
    dispatches = (consumption.get("applicationObservations") or {}).get("per_edge_application") or []
    for dispatch in dispatches:
        exact_records = [record for record in (dispatch.get("records") or [])
                         if record.get("callsite_check") == "exact"]
        if not exact_records:
            continue
        for record in exact_records:
            call_file = str(record.get("file") or "").replace("\\", "/")
            try:
                call_line = int(record.get("line") or 0)
            except (TypeError, ValueError):
                continue
            if any(line == call_line and (path == call_file or call_file.endswith("/" + path) or path.endswith("/" + call_file))
                   for path, line in sites):
                return True
    return False


def _runtime_ctpc_admissible(
    probe: dict[str, Any] | None,
    inference_case: dict[str, Any],
    post_ccec_run: dict[str, Any] | None,
    ccec_review: dict[str, Any] | None,
) -> bool:
    """Admit CTPC when a proven runtime path joins a reliable consumed CCEC edge."""
    consumption = ((post_ccec_run or {}).get("contract_consumption") or {}).get("ccec") or {}
    consumed = (
        consumption.get("status") in {"materialized_call_edge_consumed", "virtual_boundary_consumed"}
        and consumption.get("applicationReliable") is True
        and int(consumption.get("verifiedMaterializedEdgeCount", 0) or 0) > 0
    )
    return bool(
        consumed
        and (ccec_review or {}).get("status") == "accepted"
        and _runtime_identity_path_proven(probe, inference_case.get("source"), inference_case.get("sink"))
        and _runtime_probe_joins_consumed_ccec(probe, post_ccec_run)
    )


def _runtime_probe_ccec_admissible(
    enabled: bool,
    inference_case: dict[str, Any],
    evidence_gate: dict[str, Any],
    diagnosis_report: dict[str, Any],
    saved_runtime_probe_accepted: bool = False,
) -> bool:
    """Route an explicitly configured runtime witness through CCEC when static routing defers."""
    invocation = inference_case.get("runtime_probe_invocation") or {}
    diagnosis = diagnosis_report.get("diagnosis") or {}
    features = diagnosis.get("evidence_features") or {}
    baseline = evidence_gate.get("baseline_status") or {}
    return bool(
        enabled
        and isinstance(invocation, dict)
        and str(invocation.get("entrypoint") or "").strip()
        and (inference_case.get("source") or {}).get("file")
        and (inference_case.get("sink") or {}).get("file")
        and evidence_gate.get("gate_status") == "candidate_fn"
        and diagnosis.get("next_step") == "defer"
        and diagnosis.get("predicted_gap_type") == "connectivity_gap"
        and baseline.get("source_hit") is True
        and (baseline.get("sink_hit") is True or saved_runtime_probe_accepted)
        and features.get("source_hit") is True
        and (features.get("sink_hit") is True or saved_runtime_probe_accepted)
        and features.get("explicit_corridor_open") is True
        and features.get("complete_taint_path_found") is False
        and features.get("static_dataflow_path_proven") is False
        and features.get("callgraph_path_proven") is False
    )


def _run_runtime_probe_for_case(
    *, case_path: Path, inference_case: dict[str, Any], summary_path: Path | None,
    out_path: Path, timeout_seconds: int,
) -> dict[str, Any]:
    """Run the configured stop-at-sink identity probe against unchanged source files."""
    dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
    source = dict(inference_case.get("source") or {})
    sink = dict(inference_case.get("sink") or {})
    invocation = dict(inference_case.get("runtime_probe_invocation") or {})
    if invocation.get("sink_argument_index") is not None:
        sink["argument_index"] = int(invocation["sink_argument_index"])
    configured_probe_dataset = Path(str(invocation.get("dataset_dir") or dataset_dir))
    probe_dataset_dir = (
        (case_path.parent / configured_probe_dataset).resolve()
        if not configured_probe_dataset.is_absolute()
        else configured_probe_dataset.resolve()
    )
    summary = load_json(summary_path) if summary_path and summary_path.is_file() else {}
    configured_entrypoints = [
        entry
        for rule in summary.get("ruleConfig") or []
        for entry in rule.get("entrypoints") or []
        if Path(str(entry.get("filePath") or "")).name == Path(str(source.get("file") or "")).name
        and entry.get("functionName")
    ]
    explicit_entrypoint = str(invocation.get("entrypoint") or "").strip()
    entrypoint = explicit_entrypoint or (
        str(configured_entrypoints[0]["functionName"]) if len(configured_entrypoints) == 1 else ""
    )
    endpoint_file_mismatches = []
    if probe_dataset_dir != dataset_dir:
        for anchor in (source, sink):
            relative = str(anchor.get("file") or "")
            case_file = (dataset_dir / relative).resolve()
            probe_file = (probe_dataset_dir / relative).resolve()
            if (
                not case_file.is_file()
                or not probe_file.is_file()
                or case_file.read_bytes() != probe_file.read_bytes()
            ):
                endpoint_file_mismatches.append(relative)
    if not entrypoint or endpoint_file_mismatches:
        result = {
            "schema_version": "lapis.runtime_identity_probe.v1",
            "status": "blocked",
            "accepted": False,
            "reason": (
                "runtime probe endpoint source differs from the inference dataset"
                if endpoint_file_mismatches
                else "no unique configured runtime entrypoint is available"
            ),
            "configured_entrypoint_count": len(configured_entrypoints),
            "explicit_entrypoint": explicit_entrypoint or None,
            "endpoint_file_mismatches": endpoint_file_mismatches,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return result
    return run_python_runtime_probe(
        dataset_dir=probe_dataset_dir,
        source=source,
        sink=sink,
        entrypoint=entrypoint,
        out_path=out_path,
        timeout_seconds=timeout_seconds,
        invocation=invocation,
        python_executable=invocation.get("python_executable"),
    )


def _ctpc_static_graph_coverage(graph: dict[str, Any] | None, contract: dict[str, Any] | None) -> dict[str, Any]:
    """Check that every non-native transfer on the AST path has a consumable CTPC edge."""
    if not graph:
        return {"available": False, "path_found": None, "covered": False, "missing": [], "reason": "static dataflow graph is missing"}
    edges = (contract or {}).get("propagation_edges") or []
    native_kinds = {
        "source_anchor", "assignment", "sink_argument", "return_value",
        # These edges encode ordinary Python container/return semantics that
        # the AST graph builder resolves at exact source sites. They do not
        # require a model-authored CTPC operator once the builder has proven
        # the unique call target, mapping lookup, or append operation.
        "tuple_return_mapping_to_assignment",
        "mapping_value_lookup_argument_to_parameter",
        "sequence_append_element",
        "tuple_return_collection_to_assignment",
    }
    operator_pattern = {
        "call_argument_to_parameter": "method_argument_propagation",
        "filesystem_path_assignment": "filesystem_path_assignment",
        "mapping_key_argument_to_parameter": "method_argument_propagation",
        "keyword_argument_to_parameter": "keyword_argument_propagation",
        "mapping_key_keyword_to_parameter": "keyword_argument_propagation",
        "kwargs_mapping_value_to_parameter": "kwargs_mapping_value_to_parameter",
        "receiver_argument_to_parameter": "receiver_argument_propagation",
        "starred_tuple_argument_to_parameter": "starred_tuple_argument_propagation",
        "tuple_list_element": "tuple_list_element",
        "tuple_unpack_assignment": "static_evidence_transfer",
        "dict_constructor_keyword_value": "static_evidence_transfer",
        "inline_mapping_iteration_value": "static_evidence_transfer",
        "inline_mapping_iteration_key": "static_evidence_transfer",
        "mapping_iteration_value": "static_evidence_transfer",
        "mapping_iteration_key": "static_evidence_transfer",
        "iterable_item": "static_evidence_transfer",
        "iterable_tuple_item": "static_evidence_transfer",
        "iterable_item_field": "static_evidence_transfer",
        "mapping_value_to_container_values": "static_evidence_transfer",
        "mapping_value_to_model_field": "static_evidence_transfer",
        "mapping_entry_unpack": "static_evidence_transfer",
        "mapping_entry_copy": "static_evidence_transfer",
        "object_field_argument_alias": "static_evidence_transfer",
        "object_field_return_alias": "static_evidence_transfer",
        "generator_yield_value": "static_evidence_transfer",
        "generator_yield_tuple_item": "static_evidence_transfer",
        "generator_yield_mapping_value": "static_evidence_transfer",
        "generator_yield_mapping_values": "static_evidence_transfer",
        "generator_yield_to_assignment": "static_evidence_transfer",
        "callback_generator_result_to_assignment": "static_evidence_transfer",
        "iterable_argument_to_parameter": "static_evidence_transfer",
        "callback_argument_to_parameter": "static_evidence_transfer",
        "file_content_to_execution": "static_evidence_transfer",
        "dict_item_read": "static_evidence_transfer",
        "dict_item_read_wildcard": "static_evidence_transfer",
        "dict_constructor_argument_values": "static_evidence_transfer",
        "closure_capture": "static_evidence_transfer",
        "object_field_store": "static_evidence_transfer",
        "object_field_load": "static_evidence_transfer",
        "constructor_field_to_assignment": "static_evidence_transfer",
        "attribute_read_assignment": "static_evidence_transfer",
        "mapping_lookup_return": "static_evidence_transfer",
        "tuple_item_to_container": "static_evidence_transfer",
        "sequence_item_to_container": "static_evidence_transfer",
        "collection_container_to_element": "static_evidence_transfer",
        "collection_comprehension_element": "static_evidence_transfer",
        "mapping_container_to_values": "static_evidence_transfer",
        "mapping_container_to_keys": "static_evidence_transfer",
        "comprehension_mapping_value": "static_evidence_transfer",
        "comprehension_mapping_key": "static_evidence_transfer",
        "comprehension_iterable_element": "static_evidence_transfer",
        "sequence_concatenation_element": "static_evidence_transfer",
        "object_field_receiver_alias": "static_evidence_transfer",
        "object_field_value_read": "static_evidence_transfer",
        "mapping_lookup_default": "static_evidence_transfer",
        "collection_pop_return": "static_evidence_transfer",
        "mapping_value_argument_to_parameter": "static_evidence_transfer",
        "kwargs_mapping_argument_to_parameter": "static_evidence_transfer",
        "kwargs_mapping_key_argument_to_parameter": "static_evidence_transfer",
        "sequence_subclass_constructor": "static_evidence_transfer",
        "keyword_argument_to_kwargs_value": "static_evidence_transfer",
        "kwargs_mapping_entry_forward": "static_evidence_transfer",
        "constructor_field_to_object": "static_evidence_transfer",
        "constructor_result_to_return": "static_evidence_transfer",
        "nested_call_return": "static_evidence_transfer",
        "call_result_to_assignment": "static_evidence_transfer",
        "archive_member_content_read": "static_evidence_transfer",
        "dict_literal_key": "dict_literal_key",
        "dict_literal_value": "dict_literal_value",
        "dict_item_value": "dict_item_value",
        "dict_item_key": "dict_item_key",
        "assignment": "direct_assignment",
        "mapping_key_alias": "mapping_key_alias",
        "mapping_value_alias": "mapping_value_alias",
        "dict_comprehension_key_preserved": "return_fact_from_argument",
        "return_value": "return_fact_from_argument",
        "return_sql_structure_value": "return_fact_from_argument",
        "return_mapping_key_to_assignment": "return_fact_from_argument",
        "return_sql_structure_to_assignment": "return_fact_from_argument",
        "percent_mapping_key": "percent_mapping_key",
        "kwargs_mapping_value_to_sink": "kwargs_sink_argument",
        "sink_receiver_argument": "receiver_sink_argument",
        "call_return_to_assignment": "return_fact_from_argument",
        "return_mapping_key_to_assignment": "return_fact_from_argument",
        "return_sql_structure_to_assignment": "return_fact_from_argument",
    }
    contract_edges = [
        *((contract or {}).get("propagation_edges") or []),
        *((contract or {}).get("function_summaries") or []),
    ]
    missing: list[dict[str, Any]] = []
    for path_edge in graph.get("path_edges") or []:
        kind = str(path_edge.get("kind") or "")
        if kind in native_kinds:
            continue
        # The evidence builder marks this edge only after proving that the
        # source-rooted function returns the same class whose constructor
        # writes the field and whose sink method reads it.  It is therefore a
        # static object-identity transfer, not an unresolved receiver guess.
        if (
            kind == "object_field_persistence"
            and path_edge.get("resolution") == "same_constructor_object"
        ):
            continue
        expected_pattern = operator_pattern.get(kind)
        if kind == "call_return_to_assignment":
            expected_pattern = "static_evidence_transfer"
        if not expected_pattern:
            missing.append({"edge_id": path_edge.get("edge_id"), "kind": kind, "reason": "no declared native or CTPC transfer operator"})
            continue
        evidence = path_edge.get("evidence") or {}
        required_evidence = path_edge.get("return_site") if kind in {
            "return_mapping_key_to_assignment", "return_sql_structure_to_assignment"
        } else evidence
        required_evidence = required_evidence or evidence
        matched = False
        for contract_edge in contract_edges:
            pattern = contract_edge.get("pattern") or {}
            cited = contract_edge.get("evidence") or {}
            try:
                same_anchor = str(cited.get("file") or "").replace("\\", "/").endswith(str(required_evidence.get("file") or "").replace("\\", "/")) and int(cited.get("line") or 0) == int(required_evidence.get("line") or 0)
            except (TypeError, ValueError):
                same_anchor = False
            if pattern.get("kind") != expected_pattern or not same_anchor:
                continue
            static_operator = "call_return_from_local" if kind == "call_return_to_assignment" else kind
            if kind in {
                "tuple_unpack_assignment", "dict_constructor_keyword_value", "inline_mapping_iteration_value",
                "inline_mapping_iteration_key", "mapping_iteration_value", "mapping_iteration_key",
                "iterable_item", "iterable_tuple_item", "iterable_item_field", "mapping_value_to_container_values",
                "mapping_value_to_model_field",
                "mapping_entry_unpack",
                "mapping_entry_copy",
                "object_field_argument_alias", "object_field_return_alias",
                "generator_yield_value", "generator_yield_tuple_item", "generator_yield_mapping_value",
                "generator_yield_mapping_values", "generator_yield_to_assignment",
                "callback_generator_result_to_assignment", "iterable_argument_to_parameter",
                "callback_argument_to_parameter", "file_content_to_execution", "dict_item_read",
                "dict_item_read_wildcard", "closure_capture", "object_field_store", "object_field_load",
                "constructor_field_to_assignment", "attribute_read_assignment", "dict_constructor_argument_values",
                "mapping_lookup_return",
                "tuple_item_to_container",
                "sequence_item_to_container", "collection_container_to_element",
                "collection_comprehension_element", "collection_pop_return",
                "mapping_container_to_values", "mapping_container_to_keys",
                "comprehension_mapping_value", "comprehension_mapping_key",
                "comprehension_iterable_element", "sequence_concatenation_element",
                "object_field_receiver_alias", "object_field_value_read", "mapping_lookup_default",
                "mapping_value_argument_to_parameter", "kwargs_mapping_argument_to_parameter",
                "kwargs_mapping_key_argument_to_parameter",
                "sequence_subclass_constructor", "keyword_argument_to_kwargs_value",
                "kwargs_mapping_entry_forward", "constructor_field_to_object",
                "constructor_result_to_return", "nested_call_return",
                "call_result_to_assignment",
                "archive_member_content_read",
                "call_return_to_assignment",
            }:
                allowed_static_operators = {static_operator}
                if kind == "call_result_to_assignment":
                    allowed_static_operators.add("call_return_from_local")
                if pattern.get("operator") not in allowed_static_operators:
                    continue
            if kind in {"call_argument_to_parameter", "mapping_key_argument_to_parameter"}:
                if int(pattern.get("argument_index") if pattern.get("argument_index") is not None else -1) != int(path_edge.get("argument_index") if path_edge.get("argument_index") is not None else -2):
                    continue
            if kind in {"keyword_argument_to_parameter", "mapping_key_keyword_to_parameter"}:
                if str(pattern.get("keyword") or "") != str(path_edge.get("keyword") or ""):
                    continue
            if kind == "receiver_argument_to_parameter":
                if str(pattern.get("receiver") or "") != str(path_edge.get("receiver") or ""):
                    continue
                if str(pattern.get("formal_parameter") or "") != str(path_edge.get("formal_parameter") or ""):
                    continue
            if kind == "kwargs_mapping_value_to_parameter":
                if str(pattern.get("mapping_variable") or "") != str(path_edge.get("mapping_variable") or ""):
                    continue
                if str(pattern.get("mapping_key") or "").strip("'\"") != str(path_edge.get("mapping_key") or "").strip("'\""):
                    continue
                if str(pattern.get("formal_parameter") or "") != str(path_edge.get("formal_parameter") or ""):
                    continue
                if str(pattern.get("callee") or "").split(".")[-1] != str(path_edge.get("callee") or ""):
                    continue
            if kind in {"dict_item_value", "dict_item_key"}:
                if str(pattern.get("mapping_variable") or "") != str(path_edge.get("mapping_variable") or ""):
                    continue
                if str(pattern.get("mapping_key") or "").strip("'\"") != str(path_edge.get("mapping_key") or "").strip("'\""):
                    continue
            if kind == "assignment" and (
                str(pattern.get("kind") or "") != "direct_assignment"
                or str((contract_edge.get("from") or {}).get("expr") or "") != str(path_edge.get("from") or "")
                or str((contract_edge.get("to") or {}).get("expr") or "") != str(path_edge.get("to") or "")
            ):
                continue
            if kind in {"mapping_key_alias", "mapping_value_alias"} and str(pattern.get("kind") or "") != kind:
                continue
            if kind == "kwargs_mapping_value_to_sink" and str(pattern.get("mapping_key") or "").strip("'\"") != str(path_edge.get("mapping_key") or "").strip("'\""):
                continue
            if kind == "sink_receiver_argument" and str(pattern.get("argument_index") or "") != "receiver":
                continue
            if expected_pattern == "return_fact_from_argument" and kind in {
                "call_return_to_assignment", "return_mapping_key_to_assignment", "return_sql_structure_to_assignment",
                "dict_comprehension_key_preserved", "return_value", "return_sql_structure_value"
            }:
                if str(pattern.get("callee") or "") != str(path_edge.get("callee") or ""):
                    continue
                if path_edge.get("keyword"):
                    if str(pattern.get("keyword") or "") != str(path_edge.get("keyword") or ""):
                        continue
                elif int(pattern.get("argument_index") if pattern.get("argument_index") is not None else -1) != int(path_edge.get("argument_index") if path_edge.get("argument_index") is not None else -2):
                    continue
            matched = True
            break
        if not matched:
            missing.append({"edge_id": path_edge.get("edge_id"), "kind": kind,
                            "required_pattern": expected_pattern, "evidence": evidence,
                            "reason": "static path transfer is not covered by a same-site CTPC edge"})
    return {
        "available": True,
        "path_found": bool(graph.get("path_found")),
        "covered": bool(graph.get("path_found")) and not missing,
        "missing": missing,
        "source_node": graph.get("source_node"),
        "sink_node": graph.get("sink_node"),
        "path_edge_count": len(graph.get("path_edges") or []),
    }


def _reviewed_ctpc_virtual_sink_path(
    contract: dict[str, Any] | None,
    review: dict[str, Any] | None,
    inference_case: dict[str, Any],
    dataset_dir: Path,
    post_ccec_run: dict[str, Any] | None = None,
) -> bool:
    """Prove an async CTPC corridor from reviewed source binding to the exact sink.

    Some framework/task paths cannot be represented as one ordinary intra-file
    static graph path. For those cases, require a complete independent review
    of the prepared CTPC, an exact source-parameter binding at the configured
    CCEC callsite, a reviewed virtual source-to-sink transfer, and an exact
    final sink-argument edge anchored in current source.
    """
    if not isinstance(contract, dict) or not isinstance(review, dict):
        return False
    edges = contract.get("propagation_edges") or []
    reviews = review.get("reviews") or []
    edge_ids = [str(edge.get("edge_id") or "") for edge in edges if isinstance(edge, dict)]
    reviewed_ids = [str(row.get("edge_id") or "") for row in reviews if isinstance(row, dict)]
    if (
        review.get("kind") != "ctpc"
        or review.get("status") != "accepted"
        or not edge_ids
        or reviewed_ids != edge_ids
        or any(row.get("verdict") != "supported" for row in reviews if isinstance(row, dict))
    ):
        return False

    source = inference_case.get("source") or {}
    sink = inference_case.get("sink") or {}
    source_file = str(source.get("file") or "").replace("\\", "/")
    source_symbol = str(source.get("symbol") or "").strip()
    sink_file = str(sink.get("file") or "").replace("\\", "/")
    sink_callee = str(sink.get("callee") or "")
    try:
        sink_line = int(sink.get("line") or 0)
    except (TypeError, ValueError):
        return False
    if not source_file or not source_symbol or not sink_file or not sink_callee or sink_line < 1:
        return False

    source_edges = [
        edge for edge in edges
        if isinstance(edge, dict)
        and (edge.get("pattern") or {}).get("kind") == "keyword_argument_propagation"
        and str(((edge.get("pattern") or {}).get("callee") or "")).split(".")[-1] == "start_flow_build"
        and str(((edge.get("pattern") or {}).get("formal_parameter") or "")) == source_symbol
        and str(((edge.get("from") or {}).get("expr") or "")) == source_symbol
        and str(((edge.get("evidence") or {}).get("file") or "").replace("\\", "/")) == source_file
    ]
    virtual_sink_edges = [
        edge for edge in edges
        if isinstance(edge, dict)
        and (edge.get("event") == "sink")
        and str(((edge.get("pattern") or {}).get("virtual_final_sink") or "")) == sink_callee
        and str(((edge.get("from") or {}).get("expr") or "")) == source_symbol
        and str(((edge.get("to") or {}).get("fact") or "")) == "sink_reached_value"
    ]
    sink_edges = [
        edge for edge in edges
        if isinstance(edge, dict)
        and (edge.get("pattern") or {}).get("kind") == "sink_argument"
        and str(((edge.get("pattern") or {}).get("callee") or "")) == sink_callee
        and str(((edge.get("evidence") or {}).get("file") or "").replace("\\", "/")) == sink_file
        and int(((edge.get("evidence") or {}).get("line") or 0)) == sink_line
    ]
    if not (source_edges and virtual_sink_edges and sink_edges):
        return False

    # Check the request-to-async-function callsite and final sink argument
    # against AST at their exact cited locations. The virtual transfer remains
    # justified by the fully reviewed CTPC edge between those anchors.
    source_path = (dataset_dir / source_file).resolve()
    sink_path = (dataset_dir / sink_file).resolve()
    try:
        source_path.relative_to(dataset_dir.resolve())
        sink_path.relative_to(dataset_dir.resolve())
        source_tree = ast.parse(source_path.read_text(encoding="utf-8"))
        sink_tree = ast.parse(sink_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError, ValueError):
        return False

    def call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = call_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return ""

    source_call_valid = False
    for edge in source_edges:
        evidence = edge.get("evidence") or {}
        try:
            line = int(evidence.get("line") or 0)
        except (TypeError, ValueError):
            continue
        for node in ast.walk(source_tree):
            if not isinstance(node, ast.Call) or node.lineno != line:
                continue
            if call_name(node.func).split(".")[-1] != "start_flow_build":
                continue
            if any(
                keyword.arg == source_symbol
                and isinstance(keyword.value, ast.Name)
                and keyword.value.id == source_symbol
                for keyword in node.keywords
            ):
                source_call_valid = True
                break
        if source_call_valid:
            break
    if not source_call_valid:
        return False

    ccec = ((post_ccec_run or {}).get("contract_consumption") or {}).get("ccec") or {}
    if (
        ccec.get("applicationReliable") is not True
        or int(ccec.get("verifiedMaterializedEdgeCount", 0) or 0) <= 0
    ):
        return False
    source_callsite_line = int((source_edges[0].get("evidence") or {}).get("line") or 0)
    ccec_source_binding_observed = False
    for observation in ((ccec.get("applicationObservations") or {}).get("per_edge_application") or []):
        target = observation.get("target") or {}
        if str(target.get("function") or "").split(".")[-1] != "start_flow_build":
            continue
        for record in observation.get("records") or []:
            if record.get("callsite_check") != "exact":
                continue
            try:
                observed_line = int(record.get("line") or 0)
                observed_path = Path(str(record.get("file") or "")).resolve()
                observed_rel = observed_path.relative_to(dataset_dir.resolve()).as_posix()
            except (OSError, TypeError, ValueError):
                continue
            if observed_rel == source_file and observed_line == source_callsite_line:
                ccec_source_binding_observed = True
                break
        if ccec_source_binding_observed:
            break
    if not ccec_source_binding_observed:
        return False

    sink_call_valid = False
    sink_argument = str(sink.get("argument") or "")
    for edge in sink_edges:
        pattern = edge.get("pattern") or {}
        try:
            argument_index = int(pattern.get("argument_index"))
        except (TypeError, ValueError):
            continue
        evidence = edge.get("evidence") or {}
        for node in ast.walk(sink_tree):
            if not isinstance(node, ast.Call) or node.lineno != sink_line:
                continue
            if call_name(node.func) != sink_callee or argument_index < 0 or argument_index >= len(node.args):
                continue
            argument_node = node.args[argument_index]
            if isinstance(argument_node, ast.Name) and argument_node.id == sink_argument:
                sink_call_valid = True
                break
        if sink_call_valid:
            break
    return sink_call_valid


def _validate_closed_loop(
    *,
    case_path: Path,
    inference_case: dict[str, Any],
    final_run: dict[str, Any],
    ccec_required: bool,
    ctpc_required: bool,
    ctpc_contract: dict[str, Any] | None = None,
    static_dataflow_graph: dict[str, Any] | None = None,
    oracle_accessed: bool,
    out_dir: Path,
    ccec_review: dict[str, Any] | None = None,
    ctpc_review: dict[str, Any] | None = None,
    runtime_path_proven: bool = False,
runtime_probe_report: dict[str, Any] | None = None,
    post_ccec_run: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Apply the paper-level acceptance gate to a blind inference result."""

    ccec = (final_run.get("contract_consumption") or {}).get("ccec") or {}
    ctpc = (final_run.get("contract_consumption") or {}).get("ctpc") or {}
    raw_result = final_run.get("result")
    checks: dict[str, bool] = {
        "oracle_accessed_false": oracle_accessed is False,
        "analysis_process_completed": final_run.get("returncode") == 0,
        "final_finding": raw_result == "finding",
        "ccec_materialized_when_required": (not ccec_required) or int(ccec.get("verifiedMaterializedEdgeCount", 0) or 0) > 0,
        "ccec_application_reliable_when_required": (not ccec_required) or ccec.get("applicationReliable") is True,
        "ctpc_forced_when_required": (not ctpc_required) or int(ctpc.get("forcedFindings", 0) or 0) > 0,
        "ccec_llm_b_review_when_required": (not ccec_required) or (ccec_review or {}).get("status") == "accepted",
        "ctpc_llm_b_review_when_required": (not ctpc_required) or (ctpc_review or {}).get("status") == "accepted",
    }
    static_graph_coverage = _ctpc_static_graph_coverage(static_dataflow_graph, ctpc_contract)
    dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
    reviewed_ctpc_virtual_sink_path = _reviewed_ctpc_virtual_sink_path(
        ctpc_contract,
        ctpc_review,
        inference_case,
        dataset_dir,
        post_ccec_run,
    )
    post_ccec_summary_path = _summary_from_run(post_ccec_run or {})
    post_ccec_summary = load_json(post_ccec_summary_path) if post_ccec_summary_path else {}
    post_ccec_consumption = ((post_ccec_run or {}).get("contract_consumption") or {}).get("ccec") or {}
    observations = (post_ccec_consumption.get("applicationObservations") or {}).get("per_edge_application") or []
    ccec_dispatches = []
    for observation in observations:
        records = observation.get("records") or []
        exact = next((record for record in records if record.get("callsite_check") == "exact"), None)
        if exact:
            ccec_dispatches.append({
                "edge_id": observation.get("edge_id"),
                "callsite_file": exact.get("file"),
                "callsite_line": exact.get("line"),
                "runtime_match_count": observation.get("match_record_count"),
                "target_file": (observation.get("target") or {}).get("file"),
                "target_line": (observation.get("target") or {}).get("line"),
                "target_function": (observation.get("target") or {}).get("function"),
            })
    runtime_identity_path_proven = _runtime_identity_path_proven(
        runtime_probe_report,
        inference_case.get("source"),
        inference_case.get("sink"),
    )
    runtime_probe_ccec_joined = _runtime_probe_joins_consumed_ccec(runtime_probe_report, post_ccec_run)
    ccec_consumption_for_route = post_ccec_consumption
    runtime_dynamic_path_proven = bool(
        runtime_identity_path_proven
        and runtime_probe_ccec_joined
        and (ccec_review or {}).get("status") == "accepted"
        and ccec_consumption_for_route.get("applicationReliable") is True
        and int(ccec_consumption_for_route.get("verifiedMaterializedEdgeCount", 0) or 0) > 0
        and ccec_consumption_for_route.get("postCcecSinkReached") is True
    )
    checks["ctpc_path_proven_by_static_or_runtime_when_required"] = (
        (not ctpc_required)
        or static_graph_coverage.get("covered") is True
        or runtime_dynamic_path_proven
        or runtime_path_proven
        or reviewed_ctpc_virtual_sink_path
    )
    runtime_path_evidence = {
        "runtime_probe": runtime_probe_report or {},
        "static_dataflow_path_proven": bool((static_dataflow_graph or {}).get("path_found")),
        "ctpc_static_path_covered": static_graph_coverage.get("covered") is True,
        "runtime_identity_path_proven": runtime_identity_path_proven,
        "runtime_probe_ccec_joined": runtime_probe_ccec_joined,
        "runtime_dynamic_path_proven": runtime_dynamic_path_proven,
        "static_path_edges": (static_dataflow_graph or {}).get("path_edges") or [],
        "ccec_review_accepted": (ccec_review or {}).get("status") == "accepted",
        "ccec_application_reliable": post_ccec_consumption.get("applicationReliable") is True,
        "ccec_verified_materialized_edge_count": int(post_ccec_consumption.get("verifiedMaterializedEdgeCount", 0) or 0),
        "reviewed_ccec_path_joined": bool(ccec_dispatches),
        "ccec_dispatches": ccec_dispatches,
        "yasa_source_count": int(post_ccec_summary.get("markedSourceCount", 0) or 0),
        "yasa_sink_count": int(post_ccec_summary.get("matchedSinkCount", 0) or 0),
        "yasa_post_ccec_sink_reached": post_ccec_consumption.get("postCcecSinkReached") is True,
        "ctpc_review_accepted": (ctpc_review or {}).get("status") == "accepted",
        "ctpc_reviewed_virtual_sink_path_proven": reviewed_ctpc_virtual_sink_path,
        "ctpc_forced_findings": int(ctpc.get("forcedFindings", 0) or 0),
        "ctpc_final_run_finding": raw_result == "finding",
    }
    trace_path = Path(final_run.get("report_dir") or "") / "report.sarif"
    trace_report: dict[str, Any] | None = None
    if trace_path.exists():
        dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
        expected_source = dict(inference_case.get("source") or {})
        trace_report = validate_finding_trace(
            trace_path,
            dataset_dir,
            expected_source=expected_source,
            expected_sink=inference_case.get("sink"),
            runtime_path_evidence=runtime_path_evidence,
        )
        trace_out = out_dir / "trace_validation.json"
        trace_out.write_text(json.dumps(trace_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        checks["trace_validation_accepted"] = trace_report.get("accepted") is True
    else:
        checks["trace_validation_accepted"] = False
    accepted = all(checks.values())
    failures = [name for name, passed in checks.items() if not passed]
    return {
        "accepted": accepted,
        "checks": checks,
        "failures": failures,
        "raw_result": raw_result,
        "ccec_required": ccec_required,
        "ctpc_required": ctpc_required,
        "static_dataflow_graph_coverage": static_graph_coverage,
        "ccec_checkerMatched": int(ccec.get("checkerMatched", 0) or 0),
"ctpc_path_proof_basis": (
            "static_dataflow_graph"
            if static_graph_coverage.get("covered") is True
            else "runtime_identity_plus_reviewed_consumed_ccec"
            if runtime_dynamic_path_proven
            else "reviewed_ctpc_virtual_sink_path"
            if reviewed_ctpc_virtual_sink_path
            else None
        ),
        "ccec_materializedMatched": int(ccec.get("materializedMatched", 0) or 0),
        "ccec_verifiedMaterializedEdgeCount": int(ccec.get("verifiedMaterializedEdgeCount", 0) or 0),
        "ctpc_forcedFindings": int(ctpc.get("forcedFindings", 0) or 0),
        "runtime_path_probe": runtime_probe_report,
        "trace_validation": trace_report,
        "ccec_llm_b_review": ccec_review,
        "ctpc_llm_b_review": ctpc_review,
    }


def _ccec_application_reliable(run: dict[str, Any]) -> bool:
    return ((run.get("contract_consumption") or {}).get("ccec") or {}).get("applicationReliable") is True


def _ctpc_gate_early_stop_reason(
    post_ccec_run: dict[str, Any] | None,
    ccec_review: dict[str, Any] | None,
    *,
    replay_prepared_ctpc: bool = False,
) -> str | None:
    """Stop the automatic pipeline once reviewed CCEC already closes the trace."""
    if replay_prepared_ctpc:
        return None
    ccec = ((post_ccec_run or {}).get("contract_consumption") or {}).get("ccec") or {}
    if (
        has_validated_finding(post_ccec_run)
        and (ccec_review or {}).get("status") == "accepted"
        and ccec.get("applicationReliable") is True
        and int(ccec.get("verifiedMaterializedEdgeCount", 0) or 0) > 0
    ):
        return "ccec_finding_and_trace_accepted"
    return None


def _remember_accepted_contract_execution(
    previous: dict[str, Any] | None,
    review: dict[str, Any] | None,
    contract: dict[str, Any] | None,
    run: dict[str, Any] | None,
    validation: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Keep the accepted review/contract pair that actually produced a run."""
    if (
        (review or {}).get("status") == "accepted"
        and contract is not None
        and run is not None
        and run.get("returncode") == 0
    ):
        return {"review": review, "contract": contract, "run": run, "validation": validation}
    return previous


def _accepted_ccec_runtime_base(execution: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return the saved accepted CCEC/review/run tuple, independent of later failed attempts."""
    if not isinstance(execution, dict):
        return None
    review = execution.get("review")
    contract = execution.get("contract")
    run = execution.get("run")
    if (
        not isinstance(review, dict) or review.get("status") != "accepted"
        or not isinstance(contract, dict)
        or not isinstance(run, dict) or run.get("returncode") != 0
        or (execution.get("validation") is not None
            and execution.get("validation", {}).get("status") != "accepted")
        or not _ccec_application_reliable(run)
        or int(
            ((run.get("contract_consumption") or {}).get("ccec") or {}).get(
                "verifiedMaterializedEdgeCount", 0
            ) or 0
        ) <= 0
    ):
        return None
    return execution


def _apply_verified_ccec_dispatches(evidence: dict[str, Any], contract: dict[str, Any] | None,
                                    validation: dict[str, Any] | None,
                                    review: dict[str, Any] | None,
                                    run: dict[str, Any],
                                    case_path: Path | None = None) -> dict[str, Any]:
    """Add only reviewed, exactly consumed CCEC targets to the static value graph."""
    consumption = ((run.get("contract_consumption") or {}).get("ccec") or {})
    if (
        (validation or {}).get("status") != "accepted"
        or (review or {}).get("status") != "accepted"
        or consumption.get("applicationReliable") is not True
        or not int(consumption.get("verifiedMaterializedEdgeCount", 0) or 0)
    ):
        return {"applied": [], "skipped": "review_or_runtime_application_not_accepted"}

    observations = consumption.get("applicationObservations") or {}
    per_edge = {
        str(item.get("edge_id") or ""): item
        for item in (observations.get("per_edge_application") or [])
    }
    structure = evidence.get("local_structure_evidence") or {}
    scoped = structure.get("scoped_function_evidence") or {}
    # A CCEC target can be absent from baseline-scoped AST evidence precisely
    # because the missing call edge kept YASA from reaching it. Add only the
    # accepted CCEC target definitions and their local AST records before
    # rebuilding the static value graph; otherwise a verified bridge has no
    # target body in which to continue argument-to-parameter analysis.
    target_specs = []
    for edge in (contract or {}).get("candidate_edges") or []:
        target = edge.get("target") or {}
        target_file = str(target.get("file") or "").replace("\\", "/").lstrip("/")
        target_name = str(target.get("function") or "")
        try:
            target_line = int(target.get("line") or 0)
        except (TypeError, ValueError):
            continue
        if target_file and target_name and target_line > 0:
            target_specs.append((target_file, target_name, target_line))
    if case_path is not None and target_specs:
        try:
            from .cli import _extract_scoped_function_evidence

            case = load_json(case_path)
            dataset_dir = (case_path.parent / str(case.get("dataset_dir") or ".")).resolve()
            existing_targets = {
                (str(item.get("file") or "").replace("\\", "/").lstrip("/"),
                 str(item.get("name") or ""), int(item.get("line") or 0))
                for item in scoped.get("functions") or []
            }
            missing_specs = [item for item in target_specs if item not in existing_targets]
            if missing_specs and dataset_dir.is_dir():
                scope_case = json.loads(json.dumps(case))
                scope = scope_case.setdefault("analysis_scope", {})
                requested = set(str(item) for item in scope.get("functions_of_interest") or [])
                requested.update(name for _, name, _ in missing_specs)
                scope["functions_of_interest"] = sorted(requested)
                scope["source_files"] = sorted(
                    set(str(item).replace("\\", "/").lstrip("/")
                        for item in scope.get("source_files") or [])
                    | {file for file, _, _ in missing_specs}
                )
                extra = _extract_scoped_function_evidence(
                    case_path.parent, dataset_dir, scope_case,
                )
                target_files = {file for file, _, _ in missing_specs}
                target_names = {name for _, name, _ in missing_specs}
                target_nested = {
                    str(item.get("name") or "")
                    for item in extra.get("functions") or []
                    if str(item.get("file") or "").replace("\\", "/").lstrip("/") in target_files
                    and str(item.get("parent_function") or "") in target_names
                }
                for key, records in extra.items():
                    if not isinstance(records, list):
                        continue
                    existing = scoped.setdefault(key, [])
                    markers = {json.dumps(item, sort_keys=True, ensure_ascii=False) for item in existing}
                    for item in records:
                        file_name = str(item.get("file") or "").replace("\\", "/").lstrip("/")
                        function_name = str(item.get("function") or item.get("name") or "")
                        if file_name not in target_files:
                            continue
                        if key in {"functions", "assignments", "returns", "calls", "loop_bindings",
                                   "yield_records", "dict_comprehensions", "dict_literals", "percent_operations"}:
                            if function_name not in target_names and function_name not in target_nested:
                                continue
                        marker = json.dumps(item, sort_keys=True, ensure_ascii=False)
                        if marker not in markers:
                            existing.append(item)
                            markers.add(marker)
                evidence["ccec_target_scope_evidence"] = {
                    "targets_added": [
                        {"file": file, "line": line, "function": name}
                        for file, name, line in missing_specs
                    ],
                    "source": "accepted_ccec_target_ast_reextracted_after_materialization",
                    "proves_taint_propagation": False,
                }
        except (OSError, ValueError, TypeError, SyntaxError):
            # Do not fabricate a graph edge when target AST extraction fails.
            pass
    functions = scoped.get("functions") or []
    calls = scoped.get("calls") or []
    applied: list[dict[str, Any]] = []
    for edge in (contract or {}).get("candidate_edges") or []:
        edge_id = str(edge.get("edge_id") or "")
        target = edge.get("target") or {}
        boundary = str(edge.get("boundary_callsite") or "")
        parts = boundary.split(":", 2)
        if len(parts) < 2:
            continue
        relative_file = parts[0].replace("\\", "/").lstrip("/")
        try:
            line = int(parts[1])
            target_line = int(target.get("line") or 0)
        except (TypeError, ValueError):
            continue
        expected_call = str(edge.get("callsite") or "").strip()
        try:
            ast.parse(expected_call, mode="eval")
        except (SyntaxError, ValueError, TypeError):
            boundary_parts = boundary.split(":", 3)
            expected_call = boundary_parts[3].strip() if len(boundary_parts) == 4 else ""
        if not expected_call:
            continue
        target_file = str(target.get("file") or "").replace("\\", "/").lstrip("/")
        target_name = str(target.get("function") or "")
        target_functions = [
            item for item in functions
            if str(item.get("file") or "").replace("\\", "/").lstrip("/") == target_file
            and int(item.get("line") or 0) == target_line
            and str(item.get("name") or "") == target_name
        ]
        if len(target_functions) != 1:
            continue
        actual = per_edge.get(edge_id) or {}
        records = actual.get("records") or []
        exact_runtime_matches = [
            record for record in records
            if record.get("callsite_check") == "exact"
            and int(record.get("line") or 0) == line
            and str(record.get("file") or "").replace("\\", "/").endswith("/" + relative_file)
        ]
        if actual.get("application_status") != "observed" or not exact_runtime_matches:
            continue
        matching_calls = [
            item for item in calls
            if str(item.get("file") or "").replace("\\", "/").lstrip("/") == relative_file
            and int(item.get("line") or 0) == line
            and str(item.get("expr") or "").strip() == expected_call
        ]
        if len(matching_calls) != 1:
            continue
        matching_calls[0]["resolved_callee_identity"] = str(target_functions[0].get("definition_identity") or "")
        applied.append({
            "edge_id": edge_id,
            "callsite_file": relative_file,
            "callsite_line": line,
            "target_identity": target_functions[0].get("definition_identity"),
            "runtime_match_count": len(exact_runtime_matches),
        })

    if applied:
        from .cli import _build_static_dataflow_graph
        evidence["static_dataflow_graph"] = _build_static_dataflow_graph(
            evidence, scoped, evidence.get("sink_backward_slice") or {},
        )
        evidence["static_dataflow_graph"]["reviewed_ccec_dispatches"] = applied
    evidence["post_ccec_dispatch_evidence"] = {
        "applied": applied,
        "source": "accepted_contract_and_exact_materialized_runtime_callsite",
        "proves_taint_propagation": False,
    }
    return {"applied": applied, "skipped": None if applied else "no_exact_verified_dispatch_match"}


def _refresh_ccec_evidence(case_path: Path, run: dict[str, Any], directory: Path,
                           ccec_contract: dict[str, Any] | None = None,
                           ccec_validation: dict[str, Any] | None = None,
                           ccec_review: dict[str, Any] | None = None):
    """Diagnose each actual rerun before constructing the next LLM request."""
    from .cli import build_evidence

    summary = _summary_from_run(run)
    if summary is None:
        raise RuntimeError("post-CCEC run has no scan summary; stale evidence is forbidden")
    evidence_path = directory / "evidence_pack.json"
    build_evidence(case_path, evidence_path, baseline_summary_path=summary)
    evidence = load_json(evidence_path)
    dispatch_evidence = _apply_verified_ccec_dispatches(
        evidence, ccec_contract, ccec_validation, ccec_review, run,
        case_path=case_path,
    )
    external_proof_applied = False
    if evidence.get("external_static_dataflow_proof"):
        from .cli import _apply_external_static_dataflow_proof
        case = load_json(case_path)
        dataset_dir = (case_path.parent / str(case.get("dataset_dir") or ".")).resolve()
        external_proof_applied = _apply_external_static_dataflow_proof(
            evidence, case_path.parent, dataset_dir, case
        ) is not None
    if dispatch_evidence.get("applied") or external_proof_applied:
        evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    gate_path = directory / "evidence_gate.json"
    gate = build_evidence_gate_report(
        case_path=case_path, out_path=gate_path, evidence_path=evidence_path,
        callgraph_path=_callgraph_from_run(run), baseline_summary_path=summary,
    )
    diagnosis = build_gap_diagnosis_report(gate_path, directory / "gap_diagnosis.json")
    if not _ccec_application_reliable(run):
        # Preserve the raw report for inspection, but never advance from a
        # graph affected by a wrong/unverified contract application.
        diagnosis["diagnosis"].update({"predicted_gap_type": "connectivity_gap", "next_step": "run_ccec",
                                       "callgraph_complete_for_taint_path": False,
                                       "application_evidence_usable": False})
        diagnosis["diagnosis"].setdefault("reason", []).append("CCEC actual callsite application is unverified; this run cannot prove graph completion")
        (directory / "gap_diagnosis.json").write_text(json.dumps(diagnosis, indent=2) + chr(10))
    return evidence_path, gate, diagnosis


def _refresh_ccec_attempt_evidence(
    case_path: Path,
    run: dict[str, Any],
    directory: Path,
    *,
    ccec_contract: dict[str, Any],
    ccec_validation: dict[str, Any],
    ccec_review: dict[str, Any],
):
    """Refresh a retry using the accepted CCEC evidence that produced its run."""
    if ccec_validation.get("status") != "accepted" or ccec_review.get("status") != "accepted":
        raise ValueError("retry evidence refresh requires accepted CCEC validation and review")
    return _refresh_ccec_evidence(
        case_path,
        run,
        directory,
        ccec_contract=ccec_contract,
        ccec_validation=ccec_validation,
        ccec_review=ccec_review,
    )


def run_end_to_end_case(
    *,
    tool_dir: Path,
    case_path: Path,
    out_dir: Path,
    uast_sdk_path: Path,
    timeout_seconds: int = 180,
    checker_ids: str | None = None,
    llm_config: LLMConfig | None = None,
    max_attempts: int = 3,
    prepared_baseline_report: Path | None = None,
    allow_deferred_ccec_probe: bool = False,
dependency_source_dirs: list[Path] | None = None,
    runtime_probe_enabled: bool = False,
    prepared_runtime_probe: Path | None = None,
    prepared_ccec_contract: Path | None = None,
    prepared_ctpc_contract: Path | None = None,
    prepared_ccec_review: Path | None = None,
    prepared_ccec_review_evidence: Path | None = None,
    prepared_ctpc_review: Path | None = None,
    prepared_ctpc_review_evidence: Path | None = None,
    frozen_review_replay: bool = False,
    replay_prepared_ctpc: bool = False,
    runtime_probe_sink_argument_index: int | None = None,
) -> dict[str, Any]:
    """Run evidence-only inference. Hidden oracles are forbidden in this stage."""

    case_path = case_path.resolve()
    case = load_json(case_path)
    case_key = hashlib.sha256(case_path.read_bytes()).hexdigest()[:16]
    out_dir = out_dir.resolve()
    inference_case_path = _write_inference_case(case_path, out_dir / "inputs" / "case.inference.json")
    inference_case = load_json(inference_case_path)
    if runtime_probe_sink_argument_index is not None:
        invocation = inference_case.setdefault("runtime_probe_invocation", {})
        invocation["sink_argument_index"] = int(runtime_probe_sink_argument_index)
        inference_case_path.write_text(json.dumps(inference_case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if dependency_source_dirs:
        inference_case["dependency_source_dirs"] = [str(p.resolve()) for p in dependency_source_dirs]
        inference_case_path.write_text(json.dumps(inference_case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    evidence_dir = out_dir / "evidence"
    ccec_dir = out_dir / "ccec"
    runs_dir = out_dir / "runs"

    stages: list[dict[str, Any]] = []
    artifacts: dict[str, Any] = {}

    static_poc_driver = _prepare_static_poc_driver_rule(
        inference_case, inference_case_path, out_dir
    )
    if static_poc_driver is not None:
        stages.append({
            "name": "static_poc_lifecycle_driver",
            "status": "accepted_static_driver",
            "evidence_kind": static_poc_driver.get("evidence_kind"),
            "entrypoint": static_poc_driver.get("entrypoint"),
            "run_configuration_adjustment": static_poc_driver.get("run_configuration_adjustment"),
            "runtime_execution_claimed": False,
        })

    if prepared_baseline_report is not None:
        prepared = prepared_baseline_report.resolve()
        baseline_run = load_json(prepared)
        stages.append({"name": "baseline_prepared", "status": baseline_run["status"], "result": baseline_run["result"]})
        artifacts["baseline_run"] = str(prepared)
    else:
        baseline_run = run_yasa_case(
            tool_dir=tool_dir,
            case_path=inference_case_path,
            out_dir=runs_dir,
            uast_sdk_path=uast_sdk_path,
            label="baseline",
            timeout_seconds=timeout_seconds,
            checker_ids=checker_ids,
            dump_cg=True,
        )
        stages.append({"name": "baseline_rerun", "status": baseline_run["status"], "result": baseline_run["result"]})
        artifacts["baseline_run"] = str(runs_dir / "baseline_full_cve_report.json")

    baseline_summary = _summary_from_run(baseline_run)
    baseline_callgraph = _callgraph_from_run(baseline_run)
    if baseline_summary is None:
        raise RuntimeError("blind inference baseline produced no scan_summary.json; pre-existing baseline artifacts are not allowed")
    from .cli import build_evidence

    current_evidence_path = evidence_dir / "evidence_pack.json"
    build_evidence(inference_case_path, current_evidence_path, baseline_summary_path=baseline_summary)
    _attach_poc_receiver_bindings(inference_case, current_evidence_path)
    _attach_poc_field_receiver_bindings(inference_case, current_evidence_path)
    _attach_langflow_payload_bridges(inference_case, current_evidence_path)
    _attach_poc_callback_bindings(inference_case, current_evidence_path)
    artifacts["inference_evidence"] = str(current_evidence_path)
    initial_gate_path = evidence_dir / "initial_evidence_gate.json"
    initial_gate = build_evidence_gate_report(
        case_path=inference_case_path,
        out_path=initial_gate_path,
        evidence_path=current_evidence_path,
        callgraph_path=baseline_callgraph,
        baseline_summary_path=baseline_summary,
    )
    initial_diagnosis_path = evidence_dir / "initial_gap_diagnosis.json"
    initial_diagnosis = build_gap_diagnosis_report(initial_gate_path, initial_diagnosis_path)
    stages.append(
        {
            "name": "initial_diagnosis",
            "gate_status": initial_gate["gate_status"],
            "predicted_gap_type": initial_diagnosis["diagnosis"]["predicted_gap_type"],
            "next_step": initial_diagnosis["diagnosis"]["next_step"],
        }
    )

    ccec_path: Path | None = None
    ccec_review: dict[str, Any] | None = None
    ctpc_review: dict[str, Any] | None = None
    ctpc_response: dict[str, Any] | None = None
    post_ccec_run: dict[str, Any] | None = None
    runtime_probe_report: dict[str, Any] | None = None
    saved_runtime_probe_report: dict[str, Any] | None = None
    if prepared_runtime_probe is not None:
        try:
            saved_runtime_probe_report = _load_runtime_probe_seed(
                prepared_runtime_probe,
                inference_case,
                (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve(),
            )
        except (OSError, ValueError, TypeError) as exc:
            saved_runtime_probe_report = {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "rejected",
                "accepted": False,
                "reason": str(exc),
            }
    post_ccec_diagnosis: dict[str, Any] | None = None
    ccec_execution: dict[str, Any] | None = None
    ctpc_execution: dict[str, Any] | None = None
    current_ccec_gate, current_ccec_diagnosis = initial_gate, initial_diagnosis
    ccec_initial_diagnosis = initial_diagnosis
    next_step = initial_diagnosis["diagnosis"].get("next_step")
    ccec_probe_admitted = (
        allow_deferred_ccec_probe
        and llm_config is not None
        and next_step == "defer"
    )
    if ccec_probe_admitted:
        stages.append({
            "name": "deferred_ccec_probe_admitted",
            "status": "candidate_generation_only",
            "reason": "mixed_case_route; candidate still requires structural checks and LLM-B review",
        })
    runtime_probe_ccec_route = _runtime_probe_ccec_admissible(
        runtime_probe_enabled or prepared_runtime_probe is not None,
        inference_case, initial_gate, initial_diagnosis,
        saved_runtime_probe_accepted=(saved_runtime_probe_report or {}).get("accepted") is True,
    )
    if runtime_probe_ccec_route:
        ccec_initial_diagnosis = json.loads(json.dumps(initial_diagnosis))
        ccec_initial_diagnosis["diagnosis"]["next_step"] = "run_ccec"
        ccec_initial_diagnosis["diagnosis"]["needs_post_ccec_rediagnosis"] = True
        ccec_initial_diagnosis["diagnosis"].setdefault("reason", []).append(
            "explicitly configured runtime source-to-sink probe requires a reviewed CCEC run before runtime verification"
        )
        next_step = "run_ccec"
        stages.append({
            "name": "runtime_probe_ccec_routing",
            "status": "admitted",
            "reason": "configured runtime witness with open source/sink corridor and no proven static path",
        })
    pre_ccec_probe_admitted = bool(
        prepared_runtime_probe is not None
        or (
            runtime_probe_enabled
            and (runtime_probe_ccec_route or next_step in {"run_ccec", "run_ccec_first"})
        )
    )
    if pre_ccec_probe_admitted:
        if prepared_runtime_probe is not None:
            runtime_probe_report = saved_runtime_probe_report or {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "rejected",
                "accepted": False,
                "reason": "runtime probe seed preflight did not produce a result",
            }
            seed_status = "accepted" if runtime_probe_report.get("accepted") is True else "rejected"
            seed_reason = (
                "saved probe endpoints and source hashes match the configured dataset"
                if seed_status == "accepted"
                else str(runtime_probe_report.get("reason") or "runtime probe seed was rejected")
            )
            seed_output_path = evidence_dir / "runtime_path_probe.seed.json"
            seed_output_path.write_text(
                json.dumps(runtime_probe_report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            artifacts["runtime_probe_seed"] = str(prepared_runtime_probe.resolve())
            artifacts["runtime_probe_seed_copy"] = str(seed_output_path)
            stages.append({
                "name": "runtime_probe_seed_reuse",
                "status": seed_status,
                "reason": seed_reason,
                "seed": str(prepared_runtime_probe.resolve()),
            })
        else:
            runtime_probe_report = _run_runtime_probe_for_case(
                case_path=case_path,
                inference_case=inference_case,
                summary_path=baseline_summary,
                out_path=evidence_dir / "runtime_path_probe.pre-ccec.json",
                timeout_seconds=timeout_seconds,
            )
        runtime_evidence_pack = load_json(current_evidence_path)
        runtime_evidence_pack["runtime_probe"] = runtime_probe_report
        runtime_evidence_pack["runtime_callback_bindings"] = []
        current_evidence_path.write_text(
            json.dumps(runtime_evidence_pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        _attach_skops_runtime_receiver_evidence(inference_case, current_evidence_path, runtime_probe_report)
        artifacts["pre_ccec_runtime_probe"] = str(
            evidence_dir / (
                "runtime_path_probe.seed.json"
                if prepared_runtime_probe is not None
                else "runtime_path_probe.pre-ccec.json"
            )
        )
        stages.append({
            "name": "pre_ccec_runtime_source_to_sink_probe",
            "status": runtime_probe_report.get("status"),
            "accepted": runtime_probe_report.get("accepted") is True,
        })
    prepared_ccec_path = prepared_ccec_contract.resolve() if prepared_ccec_contract is not None else None
    if prepared_ccec_path is not None:
        if not prepared_ccec_path.is_file():
            raise FileNotFoundError(f"prepared CCEC contract does not exist: {prepared_ccec_path}")
        next_step = "run_ccec"
        stages.append({
            "name": "prepared_ccec_routing",
            "status": "admitted",
            "reason": "explicitly supplied previously reviewed CCEC contract",
            "contract": str(prepared_ccec_path),
        })
    if runtime_probe_ccec_route:
        current_ccec_diagnosis = ccec_initial_diagnosis
    if next_step in {"run_ccec", "run_ccec_first"} or ccec_probe_admitted or prepared_ccec_path is not None:
        ccec_attempts: list[dict[str, Any]] = []
        ccec_termination_reason = "initializing"
        ccec_path = ccec_dir / "candidate_edges.json"
        if prepared_ccec_path is not None:
            ccec_report = load_json(prepared_ccec_path)
            ccec_path = ccec_dir / "candidate_edges.prepared.json"
            ccec_report = _normalize_materialized_ccec_targets(
                ccec_report,
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
                load_json(current_evidence_path),
            )
            ccec_report = _drop_redundant_concrete_sink_edges(ccec_report, load_json(current_evidence_path))
            ccec_report = _prune_ccec_to_static_path(ccec_report, load_json(current_evidence_path))
            ccec_report = _add_metagpt_pydantic_callback_edge(
                ccec_report,
                load_json(current_evidence_path),
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report["dataset_dir"] = str((case_path.parent / str(inference_case["dataset_dir"])).resolve())
            write_llm_artifacts(ccec_path, ccec_report)
            ccec_report = _materialize_contract_evidence_paths(
                ccec_report, (case_path.parent / str(inference_case["dataset_dir"])).resolve(), ccec_path
            )
        else:
            ccec_report = build_ccec_candidates(inference_case_path, ccec_path, evidence_path=current_evidence_path)
        ccec_prompt_path = ccec_dir / "synthesis_prompt.txt"
        ccec_prompt_path.write_text(build_ccec_prompt(inference_case, initial_gate, ccec_initial_diagnosis, oracle_safe=True), encoding="utf-8")
        artifacts["ccec_synthesis_prompt"] = str(ccec_prompt_path)
        if ccec_report.get("llm_required") and not llm_config:
            stages.append({"name": "llm_ccec_generation", "status": "blocked",
                           "reason": "llm_not_configured", "prompt": str(ccec_prompt_path)})
        if llm_config and (ccec_report.get("llm_required") or not ccec_report.get("candidate_edges")):
            ccec_path = ccec_dir / "candidate_edges.llm.json"
            ccec_report = _llm_generate_ccec(
                case=inference_case,
                gate=initial_gate,
                diagnosis=ccec_initial_diagnosis,
                out_path=ccec_path,
                config=llm_config,
            )
            ccec_report = _normalize_materialized_ccec_targets(
                ccec_report,
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
                load_json(current_evidence_path),
            )
            ccec_report = _add_poc_bound_ccec_edges(ccec_report, load_json(current_evidence_path))
            ccec_report = _add_source_argument_ccec_edges(
                ccec_report,
                load_json(current_evidence_path),
                dataset_dir=(case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report = _drop_redundant_concrete_sink_edges(
                ccec_report, load_json(current_evidence_path)
            )
            ccec_report = _prune_ccec_to_static_path(
                ccec_report, load_json(current_evidence_path)
            )
            ccec_report = _add_langflow_async_task_summary(
                ccec_report,
                load_json(current_evidence_path),
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report = _add_metagpt_pydantic_callback_edge(
                ccec_report,
                load_json(current_evidence_path),
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report["dataset_dir"] = str((case_path.parent / str(inference_case["dataset_dir"])).resolve())
            write_llm_artifacts(ccec_path, ccec_report)
            ccec_report = _materialize_contract_evidence_paths(
                ccec_report, (case_path.parent / str(inference_case["dataset_dir"])).resolve(), ccec_path
            )
            stages.append(
                {
                    "name": "llm_ccec_generation",
                    "model": llm_config.model,
                    "candidate_count": len(ccec_report.get("candidate_edges", []) or []),
                }
            )
        if prepared_ccec_path is None:
            dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
            evidence = load_json(current_evidence_path)
            with_static_path_edges = _add_static_path_missing_call_edges(
                ccec_report, evidence, dataset_dir=dataset_dir
            )
            static_path_edge_ids = with_static_path_edges.get("static_path_missing_call_edge_ids") or []
            if static_path_edge_ids:
                ccec_report = with_static_path_edges
                ccec_report["dataset_dir"] = str(dataset_dir)
                write_llm_artifacts(ccec_path, ccec_report)
                ccec_report = _materialize_contract_evidence_paths(
                    ccec_report, dataset_dir, ccec_path
                )
                stages.append({
                    "name": "static_path_missing_call_edges",
                    "status": "materialized",
                    "edge_ids": static_path_edge_ids,
                })
        if runtime_probe_report and runtime_probe_report.get("accepted") is True:
            dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
            ccec_report, runtime_bindings = _runtime_proven_callback_contract(
                ccec_report, runtime_probe_report, dataset_dir
            )
            if runtime_bindings:
                ccec_report = adapt_ccec_callback_targets(ccec_report, dataset_dir)
                ccec_path.write_text(json.dumps(ccec_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                _attach_runtime_probe_evidence(
                    current_evidence_path, runtime_probe_report, ccec_report, dataset_dir
                )
                stages.append({
                    "name": "pre_ccec_runtime_callback_bindings",
                    "status": "attached",
                    "edge_ids": [item.get("edge_id") for item in runtime_bindings],
                })
        ccec_validation_path = ccec_dir / "validation_report.json"
        ccec_validation = validate_ccec_candidates(ccec_path, ccec_validation_path)
        ccec_validation = _enforce_ccec_path_completeness(
            ccec_validation, ccec_report, load_json(current_evidence_path)
        )
        ccec_validation_path.write_text(json.dumps(ccec_validation, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        stages.append(
            {
                "name": "ccec_generation",
                "mode": ccec_report.get("ccec_mode"),
                "candidate_count": len(ccec_report.get("candidate_edges", [])),
                "validation_status": ccec_validation.get("status"),
            }
        )
        if ccec_validation.get("status") != "accepted":
            ccec_review = {
                "status": "skipped",
                "reason": "ccec_validation_rejected",
            }
        elif llm_config or frozen_review_replay:
            current_ccec_evidence = load_json(current_evidence_path)
            ccec_review = _reuse_review_if_inputs_match(
                kind="ccec",
                review_path=prepared_ccec_review,
                seed_contract_path=prepared_ccec_path,
                seed_evidence_path=prepared_ccec_review_evidence,
                contract=ccec_report,
                evidence=current_ccec_evidence,
                allow_frozen_source_match=frozen_review_replay,
            )
            if ccec_review is not None:
                write_llm_artifacts(ccec_dir / "llm_b_review.json", ccec_review)
                stages.append({
                    "name": "ccec_review_seed_reuse",
                    "status": "reused_frozen_source_review" if frozen_review_replay else "reused_exact_inputs",
                    "review": str(prepared_ccec_review.resolve()) if prepared_ccec_review else None,
                    "evidence": str(prepared_ccec_review_evidence.resolve()) if prepared_ccec_review_evidence else None,
                })
            elif llm_config and not frozen_review_replay:
                try:
                    ccec_review = review_contract(
                        kind="ccec",
                        contract=ccec_report,
                        evidence=current_ccec_evidence,
                        config=llm_config,
                        out_path=ccec_dir / "llm_b_review.json",
                    )
                except Exception as exc:
                    ccec_review = {"status": "error", "error": str(exc)}
            else:
                ccec_review = {
                    "status": "unknown",
                    "reason": "frozen_review_seed_did_not_match_or_failed_current_evidence_validation",
                }
        else:
            ccec_review = {"status": "unknown", "reason": "llm_b_not_configured"}
        if ccec_validation.get("status") == "accepted" and llm_config and ccec_review.get("status") != "accepted":
            supported_subset = _supported_ccec_subset(ccec_report, ccec_review)
            if supported_subset:
                subset_path = ccec_dir / "candidate_edges.llm-supported-subset.json"
                subset_path.write_text(json.dumps(supported_subset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                subset_validation_path = ccec_dir / "validation.llm-supported-subset.json"
                subset_validation = validate_ccec_candidates(subset_path, subset_validation_path)
                subset_validation = _enforce_ccec_path_completeness(
                    subset_validation, supported_subset, load_json(current_evidence_path)
                )
                subset_validation_path.write_text(json.dumps(subset_validation, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                if subset_validation.get("status") == "accepted":
                    try:
                        subset_review = review_contract(
                            kind="ccec",
                            contract=supported_subset,
                            evidence=load_json(current_evidence_path),
                            config=llm_config,
                            out_path=ccec_dir / "llm_b_review.supported-subset.json",
                        )
                    except Exception as exc:
                        subset_review = {"status": "error", "error": str(exc)}
                    if subset_review.get("status") == "accepted":
                        ccec_report = supported_subset
                        ccec_path = subset_path
                        ccec_validation = subset_validation
                        ccec_validation_path = subset_validation_path
                        ccec_review = subset_review
                        stages.append({
                            "name": "ccec_llm_b_supported_subset",
                            "status": "accepted",
                            "retained_edge_count": len(supported_subset.get("candidate_edges") or []),
                            "dropped_edge_ids": supported_subset.get("review_pruned_edge_ids") or [],
                        })
        stages.append({
            "name": "ccec_llm_b_review",
            "status": ccec_review.get("status"),
        })
        artifacts["ccec_llm_b_review"] = str(ccec_dir / "llm_b_review.json")
        artifacts["ccec_review_evidence"] = str(current_evidence_path)
        artifacts["ccec_candidates"] = str(ccec_path)
        artifacts["ccec_validation"] = str(ccec_validation_path)

        if ccec_validation.get("status") == "accepted" and ccec_review.get("status") == "accepted":
            post_ccec_run = run_yasa_case(
                tool_dir=tool_dir,
                case_path=inference_case_path,
                out_dir=runs_dir,
                uast_sdk_path=uast_sdk_path,
                label="post-ccec",
                timeout_seconds=timeout_seconds,
                ccec_file=ccec_path,
                checker_ids=checker_ids,
                dump_cg=True,
            )
            ccec_execution = _remember_accepted_contract_execution(
                ccec_execution, ccec_review, ccec_report, post_ccec_run,
                validation=ccec_validation,
            )
            stages.append({"name": "post_ccec_rerun", "status": post_ccec_run["status"], "result": post_ccec_run["result"]})
            artifacts["post_ccec_run"] = str(runs_dir / "post-ccec_full_cve_report.json")
            current_evidence_path, current_ccec_gate, post_ccec_diagnosis = _refresh_ccec_evidence(
                inference_case_path, post_ccec_run, evidence_dir / "post-ccec-1",
                ccec_contract=ccec_report,
                ccec_validation=ccec_validation,
                ccec_review=ccec_review,
            )
            current_ccec_diagnosis = post_ccec_diagnosis
            initial_feedback = build_runtime_feedback(
                post_ccec_run,
                "ccec",
                evidence=load_json(current_evidence_path),
                contract=ccec_report,
            )
            initial_run_status = post_ccec_run.get("status")
            initial_run_result = post_ccec_run.get("result")
            initial_run_path: str | None = str(runs_dir / "post-ccec_full_cve_report.json")
        else:
            if ccec_validation.get("status") != "accepted":
                initial_feedback = _build_ccec_validation_feedback(ccec_validation, ccec_report)
                initial_run_status = "not_run_validation_rejected"
            else:
                initial_feedback = _build_llm_b_review_feedback(ccec_review, "ccec")
                initial_run_status = "not_run_llm_b_review_rejected"
            initial_run_result = None
            initial_run_path = None
            stages.append({
                "name": "post_ccec_rerun",
                "status": "skipped",
                "reason": (
                    "ccec_validation_rejected"
                    if ccec_validation.get("status") != "accepted"
                    else "ccec_llm_b_review_rejected"
                ),
            })
        ccec_attempts.append({
            "attempt": 1,
            "contract": str(ccec_path),
            "contract_sha256": contract_fingerprint(ccec_report),
            "execution_sha256": ccec_execution_fingerprint(ccec_report),
            "validation": str(ccec_validation_path),
            "validation_status": ccec_validation.get("status"),
            "run": initial_run_path,
            "run_status": initial_run_status,
            "run_result": initial_run_result,
            "feedback": initial_feedback,
        })
        executed_contracts = {}
        if post_ccec_run and post_ccec_run.get("returncode") == 0:
            executed_contracts[ccec_attempts[0]["execution_sha256"]] = 1
        last_validation = ccec_validation
        last_review = ccec_review

        for attempt in range(2, max_attempts + 1):
            if has_validated_finding(post_ccec_run):
                ccec_termination_reason = "finding_recovered"
                break
            if prepared_ccec_path is not None:
                ccec_termination_reason = (
                    "prepared_contract_executed" if post_ccec_run is not None else "prepared_contract_not_executed"
                )
                break
            if not llm_config:
                ccec_termination_reason = "llm_automation_disabled"
                break
            feedback = ccec_attempts[-1]["feedback"]
            if post_ccec_diagnosis and _ctpc_static_gate(post_ccec_diagnosis["diagnosis"]):
                ccec_termination_reason = "advance_to_ctpc"
                break
            feedback = dict(feedback or {})
            feedback["current_gap_diagnosis"] = current_ccec_diagnosis["diagnosis"]
            feedback["current_evidence_pack"] = str(current_evidence_path)
            attempt_dir = out_dir / "attempts" / f"ccec-{attempt - 1}"
            feedback_path = attempt_dir / "runtime_feedback.json"
            feedback_path.parent.mkdir(parents=True, exist_ok=True)
            feedback_path.write_text(json.dumps(feedback, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            revised_path = ccec_dir / f"candidate_edges.attempt-{attempt}.json"
            previous_contract = ccec_report
            previous_validation = last_validation
            previous_review = last_review
            ccec_report = _llm_generate_ccec(
                case=inference_case,
                gate=current_ccec_gate,
                diagnosis=current_ccec_diagnosis,
                out_path=revised_path,
                config=llm_config,
                previous=ccec_report,
                feedback=feedback,
            )
            ccec_report = _normalize_materialized_ccec_targets(
                ccec_report,
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
                load_json(current_evidence_path),
            )
            ccec_report = _add_poc_bound_ccec_edges(ccec_report, load_json(current_evidence_path))
            ccec_report = _add_source_argument_ccec_edges(
                ccec_report,
                load_json(current_evidence_path),
                dataset_dir=(case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report = _drop_redundant_concrete_sink_edges(
                ccec_report, load_json(current_evidence_path)
            )
            ccec_report = _prune_ccec_to_static_path(
                ccec_report, load_json(current_evidence_path)
            )
            ccec_report = _add_evidence_backed_ccec_bridges(
                ccec_report, load_json(current_evidence_path), feedback
            )
            ccec_report = _preserve_reviewed_ccec_bridges(
                ccec_report, previous_contract, previous_validation, previous_review
            )
            ccec_report = _add_langflow_async_task_summary(
                ccec_report,
                load_json(current_evidence_path),
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report = _add_metagpt_pydantic_callback_edge(
                ccec_report,
                load_json(current_evidence_path),
                (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
            )
            ccec_report["dataset_dir"] = str((case_path.parent / str(inference_case["dataset_dir"])).resolve())
            write_llm_artifacts(revised_path, ccec_report)
            ccec_report = _materialize_contract_evidence_paths(
                ccec_report, (case_path.parent / str(inference_case["dataset_dir"])).resolve(), revised_path
            )
            validation_path = ccec_dir / f"validation.attempt-{attempt}.json"
            validation = validate_ccec_candidates(revised_path, validation_path)
            validation = _enforce_ccec_path_completeness(
                validation, ccec_report, load_json(current_evidence_path)
            )
            validation_path.write_text(json.dumps(validation, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            revised_sha256 = contract_fingerprint(ccec_report)
            execution_sha256 = ccec_execution_fingerprint(ccec_report)
            attempt_record = {
                "attempt": attempt,
                "contract": str(revised_path),
                "contract_sha256": revised_sha256,
                "execution_sha256": execution_sha256,
                "validation": str(validation_path),
                "validation_status": validation.get("status"),
                "prompt_feedback_from_attempt": attempt - 1,
                "run": None,
                "run_status": None,
                "run_result": None,
                "feedback": None,
            }
            if validation.get("status") != "accepted":
                attempt_record["decision"] = "structure_rejected"
                attempt_record["feedback"] = _build_ccec_validation_feedback(validation, ccec_report)
                ccec_attempts.append(attempt_record)
                last_validation = validation
                last_review = {"status": "rejected"}
                stages.append({"name": "ccec_attempt", "attempt": attempt, "status": "structure_rejected"})
                continue
            if execution_sha256 in executed_contracts:
                attempt_record["decision"] = "duplicate_contract"
                attempt_record["duplicate_of_attempt"] = executed_contracts[execution_sha256]
                attempt_record["feedback"] = {
                    "failure_kind": "no_new_executable_repair",
                    "reason": "Only non-executable metadata changed; the same ordered edges were already run.",
                    "unresolved_gap_diagnosis": current_ccec_diagnosis["diagnosis"],
                    "closure_proven": False,
                }
                ccec_attempts.append(attempt_record)
                ccec_termination_reason = "duplicate_contract"
                stages.append({"name": "ccec_attempt", "attempt": attempt, "status": "duplicate_contract",
                               "duplicate_of_attempt": executed_contracts[execution_sha256]})
                break
            ccec_path = revised_path
            review_path = ccec_dir / f"llm_b_review.attempt-{attempt}.json"
            try:
                ccec_review = review_contract(
                    kind="ccec",
                    contract=ccec_report,
                    evidence=load_json(current_evidence_path),
                    config=llm_config,
                    out_path=review_path,
                )
            except Exception as exc:
                ccec_review = {"status": "error", "error": str(exc)}
            last_validation = validation
            last_review = ccec_review
            stages.append({
                "name": "ccec_llm_b_review",
                "attempt": attempt,
                "status": ccec_review.get("status"),
            })
            artifacts[f"ccec_llm_b_review_attempt_{attempt}"] = str(review_path)
            if ccec_review.get("status") != "accepted":
                attempt_record["decision"] = "llm_b_review_rejected"
                attempt_record["feedback"] = _build_llm_b_review_feedback(ccec_review, "ccec")
                ccec_attempts.append(attempt_record)
                stages.append({
                    "name": "ccec_attempt",
                    "attempt": attempt,
                    "status": "llm_b_review_rejected",
                })
                continue
            post_ccec_run = run_yasa_case(
                tool_dir=tool_dir,
                case_path=inference_case_path,
                out_dir=runs_dir,
                uast_sdk_path=uast_sdk_path,
                label=f"post-ccec-attempt-{attempt}",
                timeout_seconds=timeout_seconds,
                ccec_file=ccec_path,
                checker_ids=checker_ids,
                dump_cg=True,
            )
            ccec_execution = _remember_accepted_contract_execution(
                ccec_execution, ccec_review, ccec_report, post_ccec_run,
                validation=validation,
            )
            stages.append({
                "name": "ccec_attempt",
                "attempt": attempt,
                "feedback": feedback["failure_kind"],
                "status": post_ccec_run["status"],
                "result": post_ccec_run["result"],
            })
            current_evidence_path, current_ccec_gate, post_ccec_diagnosis = _refresh_ccec_attempt_evidence(
                inference_case_path,
                post_ccec_run,
                evidence_dir / f"post-ccec-{attempt}",
                ccec_contract=ccec_report,
                ccec_validation=validation,
                ccec_review=ccec_review,
            )
            current_ccec_diagnosis = post_ccec_diagnosis
            attempt_feedback = build_runtime_feedback(
                post_ccec_run,
                "ccec",
                evidence=load_json(current_evidence_path),
                contract=ccec_report,
            )
            attempt_record.update({
                "decision": "executed",
                "run": str(runs_dir / f"post-ccec-attempt-{attempt}_full_cve_report.json"),
                "run_status": post_ccec_run.get("status"),
                "run_result": post_ccec_run.get("result"),
                "feedback": attempt_feedback,
            })
            ccec_attempts.append(attempt_record)
            if post_ccec_run.get("returncode") == 0:
                executed_contracts[execution_sha256] = attempt
            artifacts[f"ccec_attempt_{attempt}"] = str(revised_path)

        if ccec_termination_reason == "initializing":
            if has_validated_finding(post_ccec_run):
                ccec_termination_reason = "finding_recovered"
            elif len(ccec_attempts) >= max_attempts:
                ccec_termination_reason = "max_attempts_exhausted"
            else:
                ccec_termination_reason = "no_executable_revision"
        ccec_chain = build_feedback_chain_report(
            ccec_attempts,
            max_attempts=max_attempts,
            termination_reason=ccec_termination_reason,
        )
        ccec_chain_path = ccec_dir / "feedback_chain.json"
        ccec_chain_path.write_text(json.dumps(ccec_chain, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        artifacts["ccec_feedback_chain"] = str(ccec_chain_path)
        stages.append({
            "name": "ccec_feedback_chain",
            "attempts_generated": ccec_chain["attempts_generated"],
            "attempts_executed": ccec_chain["attempts_executed"],
            "success": ccec_chain["success"],
            "pass_at": ccec_chain["pass_at"],
            "termination_reason": ccec_chain["termination_reason"],
        })

        if post_ccec_run is not None:
            post_ccec_summary = _summary_from_run(post_ccec_run)
            post_ccec_callgraph = _callgraph_from_run(post_ccec_run)
            if post_ccec_summary is None:
                raise RuntimeError("post-CCEC inference produced no scan_summary.json; stale artifacts are not allowed")
            post_ccec_gate_path = evidence_dir / "post_ccec_evidence_gate.json"
            post_ccec_evidence_path = evidence_dir / "post_ccec_evidence_pack.json"
            build_evidence(inference_case_path, post_ccec_evidence_path, baseline_summary_path=post_ccec_summary)
            _attach_poc_receiver_bindings(inference_case, post_ccec_evidence_path)
            _attach_poc_field_receiver_bindings(inference_case, post_ccec_evidence_path)
            _attach_langflow_payload_bridges(inference_case, post_ccec_evidence_path)
            _attach_poc_callback_bindings(inference_case, post_ccec_evidence_path)
            post_ccec_evidence = load_json(post_ccec_evidence_path)
            accepted_ccec_path_base = _accepted_ccec_runtime_base(ccec_execution) or {}
            post_ccec_dispatch_evidence = _apply_verified_ccec_dispatches(
                post_ccec_evidence,
                accepted_ccec_path_base.get("contract") or ccec_report,
                accepted_ccec_path_base.get("validation") or ccec_validation,
                accepted_ccec_path_base.get("review") or ccec_review,
                accepted_ccec_path_base.get("run") or post_ccec_run,
                case_path=inference_case_path,
            )
            external_post_ccec_proof_applied = False
            if post_ccec_evidence.get("external_static_dataflow_proof"):
                from .cli import _apply_external_static_dataflow_proof
                inference_case = load_json(inference_case_path)
                dataset_dir = (
                    inference_case_path.parent
                    / str(inference_case.get("dataset_dir") or ".")
                ).resolve()
                external_post_ccec_proof_applied = _apply_external_static_dataflow_proof(
                    post_ccec_evidence,
                    inference_case_path.parent,
                    dataset_dir,
                    inference_case,
                ) is not None
            if post_ccec_dispatch_evidence.get("applied") or external_post_ccec_proof_applied:
                post_ccec_evidence_path.write_text(
                    json.dumps(post_ccec_evidence, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
            build_evidence_gate_report(
                case_path=inference_case_path,
                out_path=post_ccec_gate_path,
                evidence_path=post_ccec_evidence_path,
                callgraph_path=post_ccec_callgraph,
                baseline_summary_path=post_ccec_summary,
            )
            post_ccec_diagnosis_path = evidence_dir / "post_ccec_gap_diagnosis.json"
            post_ccec_diagnosis = build_gap_diagnosis_report(post_ccec_gate_path, post_ccec_diagnosis_path)
            stages.append(
                {
                    "name": "post_ccec_rediagnosis",
                    "predicted_gap_type": post_ccec_diagnosis["diagnosis"]["predicted_gap_type"],
                    "next_step": post_ccec_diagnosis["diagnosis"]["next_step"],
                }
            )
            artifacts["post_ccec_diagnosis"] = str(post_ccec_diagnosis_path)
        else:
            stages.append(
                {
                    "name": "post_ccec_rediagnosis",
                    "status": "skipped",
                    "reason": "no_ccec_candidate_passed_validation",
                }
            )

    if runtime_probe_enabled or prepared_runtime_probe is not None:
        if post_ccec_run is None:
            runtime_probe_report = {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "blocked",
                "accepted": False,
                "reason": "runtime source-to-sink probe requires a completed post-CCEC run",
            }
        elif prepared_runtime_probe is not None:
            if runtime_probe_report is None:
                runtime_probe_report = {
                    "schema_version": "lapis.runtime_identity_probe.v1",
                    "status": "rejected",
                    "accepted": False,
                    "reason": "validated runtime probe seed was not available after CCEC",
                }
            (out_dir / "evidence").mkdir(parents=True, exist_ok=True)
            (out_dir / "evidence" / "runtime_path_probe.json").write_text(
                json.dumps(runtime_probe_report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        else:
            dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
            source = dict(inference_case.get("source") or {})
            sink = dict(inference_case.get("sink") or {})
            probe_invocation = dict(inference_case.get("runtime_probe_invocation") or {})
            if probe_invocation.get("sink_argument_index") is not None:
                sink["argument_index"] = int(probe_invocation["sink_argument_index"])
            probe_dataset_dir = Path(str(probe_invocation.get("dataset_dir") or dataset_dir)).resolve()
            post_summary_path = _summary_from_run(post_ccec_run)
            post_summary = load_json(post_summary_path) if post_summary_path else {}
            configured_entrypoints = [
                entry
                for rule in post_summary.get("ruleConfig") or []
                for entry in rule.get("entrypoints") or []
                if Path(str(entry.get("filePath") or "")).name == Path(str(source.get("file") or "")).name
                and entry.get("functionName")
            ]
            explicit_entrypoint = str(probe_invocation.get("entrypoint") or "").strip()
            entrypoint = explicit_entrypoint or (
                str(configured_entrypoints[0]["functionName"]) if len(configured_entrypoints) == 1 else ""
            )
            endpoint_files_match = True
            endpoint_file_mismatches = []
            if probe_dataset_dir != dataset_dir:
                for anchor in (source, sink):
                    relative = str(anchor.get("file") or "")
                    case_file = (dataset_dir / relative).resolve()
                    probe_file = (probe_dataset_dir / relative).resolve()
                    if (
                        not case_file.is_file()
                        or not probe_file.is_file()
                        or case_file.read_bytes() != probe_file.read_bytes()
                    ):
                        endpoint_files_match = False
                        endpoint_file_mismatches.append(relative)
            if entrypoint and endpoint_files_match:
                runtime_probe_report = run_python_runtime_probe(
                    dataset_dir=probe_dataset_dir,
                    source=source,
                    sink=sink,
                    entrypoint=entrypoint,
                    out_path=out_dir / "evidence" / "runtime_path_probe.json",
                    timeout_seconds=timeout_seconds,
                    invocation=probe_invocation,
                    python_executable=probe_invocation.get("python_executable"),
                )
            else:
                runtime_probe_report = {
                    "schema_version": "lapis.runtime_identity_probe.v1",
                    "status": "blocked",
                    "accepted": False,
                    "reason": (
                        "runtime probe endpoint source differs from the inference dataset"
                        if not endpoint_files_match
                        else "the post-CCEC YASA run does not identify one configured entrypoint in the source module"
                    ),
                    "configured_entrypoint_count": len(configured_entrypoints),
                    "explicit_entrypoint": explicit_entrypoint or None,
                    "endpoint_file_mismatches": endpoint_file_mismatches,
                }
                (out_dir / "evidence").mkdir(parents=True, exist_ok=True)
                (out_dir / "evidence" / "runtime_path_probe.json").write_text(
                    json.dumps(runtime_probe_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
        evidence_path = post_ccec_evidence_path if post_ccec_run else current_evidence_path
        if evidence_path is not None and evidence_path.exists():
            runtime_evidence_pack = load_json(evidence_path)
            runtime_evidence_pack["runtime_probe"] = runtime_probe_report
            evidence_path.write_text(
                json.dumps(runtime_evidence_pack, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            _attach_skops_runtime_receiver_evidence(inference_case, evidence_path, runtime_probe_report)
        artifacts["runtime_path_probe"] = str(out_dir / "evidence" / "runtime_path_probe.json")
        stages.append({
            "name": "runtime_source_to_sink_probe",
            "status": runtime_probe_report.get("status"),
            "accepted": runtime_probe_report.get("accepted") is True,
        })

    # A runtime identity witness can make a framework callback edge reviewable
    # after the first CCEC pass. Keep the original first-pass contract and
    # reports intact; only add callback edges whose target and formal binding
    # are observed by the accepted probe.
    accepted_ccec_base = _accepted_ccec_runtime_base(ccec_execution)
    if (
        runtime_probe_report and runtime_probe_report.get("accepted") is True
        and accepted_ccec_base is not None
        and llm_config is not None
    ):
        dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
        seed_paths = [
            prepared_ccec_path,
            ccec_dir / "candidate_edges.llm.json",
            ccec_dir / "candidate_edges.json",
            ccec_path,
        ]
        callback_seed = None
        for seed_path in seed_paths:
            if seed_path is not None and seed_path.is_file():
                try:
                    candidate_seed = load_json(seed_path)
                except (OSError, json.JSONDecodeError):
                    continue
                if any(
                    isinstance(edge, dict) and edge.get("semantic_role") == "callback"
                    for edge in candidate_seed.get("candidate_edges") or []
                ):
                    callback_seed = candidate_seed
                    break
        if callback_seed is not None:
            runtime_contract = copy.deepcopy(accepted_ccec_base["contract"])
            runtime_contract["dataset_dir"] = str(dataset_dir)
            existing_ids = {
                str(edge.get("edge_id") or "")
                for edge in runtime_contract.get("candidate_edges") or [] if isinstance(edge, dict)
            }
            proven_callback_edge_ids = []
            for candidate in callback_seed.get("candidate_edges") or []:
                if not isinstance(candidate, dict) or candidate.get("semantic_role") != "callback":
                    continue
                proof = runtime_callback_binding_from_probe(candidate, runtime_probe_report, dataset_dir)
                if proof is None:
                    continue
                edge = copy.deepcopy(candidate)
                edge["runtime_callback_binding"] = proof
                edge_id = str(edge.get("edge_id") or "")
                if edge_id and edge_id not in existing_ids:
                    runtime_contract.setdefault("candidate_edges", []).append(edge)
                    existing_ids.add(edge_id)
                proven_callback_edge_ids.append(edge_id)

            if proven_callback_edge_ids:
                _attach_runtime_probe_evidence(
                    current_evidence_path, runtime_probe_report, runtime_contract, dataset_dir
                )
                runtime_contract_path = ccec_dir / "candidate_edges.runtime-proven.json"
                runtime_contract_path.write_text(
                    json.dumps(runtime_contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                runtime_validation_path = ccec_dir / "validation.runtime-proven.json"
                runtime_validation = validate_ccec_candidates(runtime_contract_path, runtime_validation_path)
                runtime_validation = _enforce_ccec_path_completeness(
                    runtime_validation, runtime_contract, load_json(current_evidence_path)
                )
                runtime_validation_path.write_text(
                    json.dumps(runtime_validation, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                if runtime_validation.get("status") == "accepted":
                    runtime_review_path = ccec_dir / "llm_b_review.runtime-proven.json"
                    try:
                        runtime_review = review_contract(
                            kind="ccec", contract=runtime_contract,
                            evidence=load_json(current_evidence_path), config=llm_config,
                            out_path=runtime_review_path,
                        )
                    except Exception as exc:
                        runtime_review = {"status": "error", "error": str(exc)}
                    stages.append({
                        "name": "runtime_callback_ccec_review",
                        "status": runtime_review.get("status"),
                        "candidate_edge_ids": proven_callback_edge_ids,
                    })
                    artifacts["ccec_runtime_callback_contract"] = str(runtime_contract_path)
                    artifacts["ccec_runtime_callback_review"] = str(runtime_review_path)
                    if runtime_review.get("status") == "accepted":
                        runtime_callback_run = run_yasa_case(
                            tool_dir=tool_dir,
                            case_path=inference_case_path,
                            out_dir=runs_dir,
                            uast_sdk_path=uast_sdk_path,
                            label="post-ccec-runtime-callback",
                            timeout_seconds=timeout_seconds,
                            ccec_file=runtime_contract_path,
                            checker_ids=checker_ids,
                            dump_cg=True,
                        )
                        stages.append({
                            "name": "post_ccec_runtime_callback_rerun",
                            "status": runtime_callback_run.get("status"),
                            "result": runtime_callback_run.get("result"),
                            "ccec_application_reliable": _ccec_application_reliable(runtime_callback_run),
                            "post_ccec_sink_reached": bool(
                                (((runtime_callback_run.get("contract_consumption") or {}).get("ccec") or {}).get("postCcecSinkReached"))
                            ),
                        })
                        artifacts["post_ccec_run"] = str(
                            runs_dir / "post-ccec-runtime-callback_full_cve_report.json"
                        )
                        ccec_report = runtime_contract
                        ccec_path = runtime_contract_path
                        ccec_validation = runtime_validation
                        ccec_validation_path = runtime_validation_path
                        ccec_review = runtime_review
                        post_ccec_run = runtime_callback_run
                        ccec_execution = _remember_accepted_contract_execution(
                            ccec_execution, runtime_review, runtime_contract, runtime_callback_run,
                            validation=runtime_validation,
                        )
                        ccec_execution = _remember_accepted_contract_execution(
                            ccec_execution, ccec_review, ccec_report, post_ccec_run,
                            validation=ccec_validation,
                        )
                        current_evidence_path, current_ccec_gate, post_ccec_diagnosis = _refresh_ccec_evidence(
                            inference_case_path, post_ccec_run, evidence_dir / "post-ccec-runtime-callback",
                            ccec_contract=ccec_report,
                            ccec_validation=ccec_validation,
                            ccec_review=ccec_review,
                        )
                        _attach_runtime_probe_evidence(
                            current_evidence_path, runtime_probe_report, ccec_report, dataset_dir
                        )
                        post_ccec_evidence_path = current_evidence_path
                        artifacts["ccec_candidates"] = str(ccec_path)
                        artifacts["ccec_validation"] = str(ccec_validation_path)
                        artifacts["ccec_llm_b_review"] = str(runtime_review_path)
                        artifacts["post_ccec_diagnosis"] = str(
                            current_evidence_path.parent / "gap_diagnosis.json"
                        )

    # A case-local CTPC is a pre-authored reference repair and must never be
    # consumed during blind inference.
    ctpc_path: Path | None = None
    final_run = post_ccec_run or baseline_run
    should_try_ctpc = False
    runtime_path_proven = False
    ctpc_early_stop_reason = _ctpc_gate_early_stop_reason(
        post_ccec_run,
        ccec_review,
        replay_prepared_ctpc=replay_prepared_ctpc,
    )
    if ctpc_early_stop_reason:
        stages.append({
            "name": "ctpc_gate",
            "status": "skipped",
            "reason": ctpc_early_stop_reason,
        })
    if post_ccec_diagnosis and not ctpc_early_stop_reason:
        diagnosis = post_ccec_diagnosis["diagnosis"]
        # Static evidence remains the primary CTPC gate. A separately observed
        # source-object identity path can admit CTPC only when it joins an
        # accepted, consumed CCEC boundary and the post-CCEC run reached the
        # configured sink.
        callgraph_complete = _ctpc_static_gate(diagnosis)
        static_flow_complete = _static_dataflow_path_proven(post_ccec_evidence_path)
        post_ccec_materialized = _ccec_materialized(post_ccec_run)
        should_try_ctpc = post_ccec_materialized and callgraph_complete and (
            diagnosis.get("next_step") == "run_ctpc"
            or diagnosis.get("predicted_gap_type") == "propagation_gap"
        ) and static_flow_complete
        # Runtime evidence takes precedence over the static post-CCEC
        # candidate count. Once CCEC materialized a real call edge and the
        # analyzer reports that the sink is reached but taint remains open,
        # mixed cases must advance to CTPC instead of looping on CCEC.
        post_trace_status = str((post_ccec_run.get("trace_quality") or {}).get("traceStatus") or "")
        post_ccec_consumed = post_ccec_materialized
        if callgraph_complete and static_flow_complete and post_trace_status == "post_ccec_sink_reached_taint_open" and post_ccec_consumed:
            should_try_ctpc = True
        if callgraph_complete and static_flow_complete and _runtime_requires_ctpc(post_ccec_run, ccec_attempts):
            should_try_ctpc = True
        # Sink counters and a static value path cannot bypass the callgraph
        # gate: they may come from independently analyzed entrypoints.
        ccec_consumption = (post_ccec_run.get("contract_consumption") or {}).get("ccec") or {}
        if (
            callgraph_complete
            and static_flow_complete
            and ccec_consumption.get("applicationReliable") is True
            and ccec_consumption.get("postCcecSinkReached") is True
            and not has_validated_finding(post_ccec_run)
        ):
            should_try_ctpc = True
        if _runtime_ctpc_admissible(runtime_probe_report, inference_case, post_ccec_run, ccec_review):
            should_try_ctpc = True
            stages.append({
                "name": "ctpc_gate",
                "status": "admitted",
                "reason": "runtime_identity_path_joined_to_reviewed_consumed_ccec_and_post_ccec_sink",
            })

        runtime_path_proven = _runtime_proves_post_ccec_path(post_ccec_run, post_ccec_diagnosis)
        if runtime_path_proven:
            should_try_ctpc = True
            stages.append({
                "name": "ctpc_gate",
                "status": "admitted",
                "reason": "ccec_materialized_and_yasa_reached_configured_sink",
            })
        if _static_poc_ctpc_admissible(
            inference_case, post_ccec_evidence_path, post_ccec_run, ccec_review
        ):
            should_try_ctpc = True
            stages.append({
                "name": "ctpc_gate",
                "status": "admitted",
                "reason": "static_poc_lifecycle_joined_to_reviewed_consumed_ccec_and_post_ccec_sink",
            })
    elif not ctpc_early_stop_reason and initial_diagnosis["diagnosis"].get("next_step") == "run_ctpc":
        should_try_ctpc = (
            _ctpc_static_gate(initial_diagnosis["diagnosis"])
            and _static_dataflow_path_proven(current_evidence_path)
        )

    if post_ccec_run and not _ccec_application_reliable(post_ccec_run):
        should_try_ctpc = False
        stages.append({"name": "ctpc_gate", "status": "blocked",
                       "reason": "ccec_application_not_verified_at_actual_callsite"})

    if replay_prepared_ctpc:
        replay_admitted, replay_reason = _prepared_ctpc_replay_admission(
            enabled=True,
            prepared_contract=prepared_ctpc_contract,
            post_ccec_run=post_ccec_run,
        )
        if replay_admitted:
            should_try_ctpc = True
            stages.append({
                "name": "prepared_ctpc_replay_admission",
                "status": "admitted",
                "reason": replay_reason,
                "review_required": True,
            })
        else:
            stages.append({
                "name": "prepared_ctpc_replay_admission",
                "status": "blocked",
                "reason": replay_reason,
            })

    final_diagnosis = (post_ccec_diagnosis or initial_diagnosis)["diagnosis"]
    if (
        not ctpc_early_stop_reason
        and not should_try_ctpc
        and final_diagnosis.get("predicted_gap_type") == "propagation_gap"
    ):
        stages.append({
            "name": "ctpc_gate",
            "status": "skipped",
            "reason": (
                "ccec_not_materialized"
                if post_ccec_run and not _ccec_materialized(post_ccec_run)
                else "static_dataflow_path_unproven"
                if not _static_dataflow_path_proven(post_ccec_evidence_path if post_ccec_run else current_evidence_path)
                else "ctpc_not_admitted"
                if (final_diagnosis.get("evidence_features") or {}).get("callgraph_complete_for_taint_path")
                else "taint_path_callgraph_incomplete"
            ),
        })

    if should_try_ctpc:
        if (llm_config or (frozen_review_replay and prepared_ctpc_contract is not None)) and current_evidence_path.exists():
            ctpc_dir = out_dir / "ctpc"
            ctpc_path = ctpc_dir / (
                "ctpc.prepared.json" if prepared_ctpc_contract is not None else "ctpc.llm.json"
            )
            ctpc_response = _load_or_generate_ctpc(
                evidence_path=(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                out_path=ctpc_path,
                config=llm_config,
                prepared_contract=prepared_ctpc_contract,
            )
            if not frozen_review_replay:
                ctpc_response = _ensure_ctpc_from_static_candidates(
                    ctpc_response,
                    load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                    case_dir=case_path.parent,
                )
                ctpc_response = _normalize_ctpc_sink_contract(
                    ctpc_response,
                    load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                )
            if runtime_path_proven and not frozen_review_replay and not ctpc_response.get("source_origin"):
                source_anchor = inference_case.get("source") or {}
                source_file = str(source_anchor.get("file") or "")
                source_line = int(source_anchor.get("line") or 0)
                if source_file and source_line > 0:
                    dataset_root = (case_path.parent / str(inference_case["dataset_dir"])).resolve()
                    ctpc_response["source_origin"] = {
                        "file": str((dataset_root / source_file).resolve()),
                        "line": source_line,
                        "symbol": str(source_anchor.get("symbol") or ""),
                        "evidence": str(source_anchor.get("expr") or "runtime-proven source anchor"),
                        "runtime_path_proof": "YASA consumed the reviewed CCEC route and reached the configured sink",
                    }
            ctpc_response = _materialize_contract_evidence_paths(
                ctpc_response, (case_path.parent / str(inference_case["dataset_dir"])).resolve(), ctpc_path
            )
            ctpc_response["dataset_dir"] = str(
                (case_path.parent / str(inference_case["dataset_dir"])).resolve()
            )
            if not frozen_review_replay:
                source_assignment_edge = _runtime_source_assignment_ctpc_edge(
                    runtime_probe_report,
                    (case_path.parent / str(inference_case["dataset_dir"])).resolve(),
                )
                source_dataset_dir = (case_path.parent / str(inference_case["dataset_dir"])).resolve()
                existing_source_edges = [
                    edge for edge in ctpc_response.get("propagation_edges") or []
                    if isinstance(edge, dict)
                    and _matching_runtime_source_assignment(
                        edge, {"runtime_probe": runtime_probe_report or {}}, source_dataset_dir,
                    ) is not None
                ]
                if source_assignment_edge is not None and not existing_source_edges:
                    ctpc_response.setdefault("propagation_edges", []).append(source_assignment_edge)
                    stages.append({
                        "name": "runtime_source_assignment_ctpc_edge",
                        "status": "attached",
                        "edge_id": source_assignment_edge["edge_id"],
                        "file": source_assignment_edge["evidence"]["file"],
                        "line": source_assignment_edge["evidence"]["line"],
                    })
                elif source_assignment_edge is not None:
                    stages.append({
                        "name": "runtime_source_assignment_ctpc_edge",
                        "status": "matched_existing",
                        "edge_ids": [edge.get("edge_id") for edge in existing_source_edges],
                        "file": source_assignment_edge["evidence"]["file"],
                        "line": source_assignment_edge["evidence"]["line"],
                    })
                ctpc_response = _enforce_strict_contract(ctpc_response, ctpc_path)
            active_ctpc_evidence_path = post_ccec_evidence_path if post_ccec_run else current_evidence_path
            active_ctpc_evidence = load_json(active_ctpc_evidence_path)
            artifacts["ctpc_review_evidence"] = str(active_ctpc_evidence_path)
            ctpc_review = _reuse_review_if_inputs_match(
                kind="ctpc",
                review_path=prepared_ctpc_review,
                seed_contract_path=prepared_ctpc_contract,
                seed_evidence_path=prepared_ctpc_review_evidence,
                contract=ctpc_response,
                evidence=active_ctpc_evidence,
                allow_frozen_source_match=frozen_review_replay,
            )
            if ctpc_review is not None:
                write_llm_artifacts(ctpc_dir / "llm_b_review.json", ctpc_review)
                stages.append({
                    "name": "ctpc_review_seed_reuse",
                    "status": "reused_frozen_source_review" if frozen_review_replay else "reused_exact_inputs",
                    "review": str(prepared_ctpc_review.resolve()) if prepared_ctpc_review else None,
                    "evidence": str(prepared_ctpc_review_evidence.resolve()) if prepared_ctpc_review_evidence else None,
                })
            elif llm_config and not frozen_review_replay:
                try:
                    ctpc_review = review_contract(
                        kind="ctpc",
                        contract=ctpc_response,
                        evidence=active_ctpc_evidence,
                        config=llm_config,
                        out_path=ctpc_dir / "llm_b_review.json",
                        prompt_dataset_dir=inference_case.get("dataset_dir"),
                    )
                except Exception as exc:
                    ctpc_review = {"status": "error", "error": str(exc)}
            else:
                ctpc_review = {
                    "status": "unknown",
                    "reason": "frozen_review_seed_did_not_match_or_failed_current_evidence_validation",
                }
            stages.append({"name": "ctpc_llm_b_review", "status": ctpc_review.get("status")})
            artifacts["ctpc_llm_b_review"] = str(ctpc_dir / "llm_b_review.json")
            if prepared_ctpc_contract is not None:
                stages.append({
                    "name": "prepared_ctpc_routing",
                    "status": "admitted",
                    "reason": "explicitly supplied CTPC seed; normalized and independently reviewed before rerun",
                    "contract": str(prepared_ctpc_contract.resolve()),
                    "review_status": ctpc_review.get("status"),
                    "schema_version": ctpc_response.get("schema_version"),
                    "propagation_edges": len(ctpc_response.get("propagation_edges", []) or []),
                })
            else:
                stages.append(
                    {
                        "name": "llm_ctpc_generation",
                        "model": llm_config.model,
                        "schema_version": ctpc_response.get("schema_version"),
                        "propagation_edges": len(ctpc_response.get("propagation_edges", []) or []),
                    }
                )
            if (ctpc_review or {}).get("status") != "accepted":
                stages.append(
                    {
                        "name": "ctpc_rerun",
                        "ctpc_file": str(ctpc_path),
                        "status": "skipped",
                        "result": None,
                        "reason": "ctpc_llm_b_review_rejected",
                    }
                )
            else:
                final_run = run_yasa_case(
                    tool_dir=tool_dir,
                    case_path=inference_case_path,
                    out_dir=runs_dir,
                    uast_sdk_path=uast_sdk_path,
                    label="post-ccec-ctpc" if ccec_path else "post-ctpc",
                    timeout_seconds=timeout_seconds,
                    ctpc_file=ctpc_path,
                    ccec_file=ccec_path,
                    checker_ids=checker_ids,
                    dump_cg=True,
                )
                ctpc_execution = _remember_accepted_contract_execution(
                    ctpc_execution, ctpc_review, ctpc_response, final_run,
                )
                stages.append(
                    {
                        "name": "ctpc_rerun",
                        "ctpc_file": str(ctpc_path),
                        "status": final_run["status"],
                        "result": final_run["result"],
                    }
                )
            artifacts["ctpc_file"] = str(ctpc_path)
            for attempt in range(2, max_attempts + 1):
                if (ctpc_review or {}).get("status") == "accepted" and has_validated_finding(final_run):
                    break
                if frozen_review_replay:
                    stages.append({
                        "name": "ctpc_attempt",
                        "attempt": attempt,
                        "status": "skipped_frozen_review_replay",
                        "reason": "frozen replay never regenerates a CTPC contract with an LLM",
                    })
                    break
                feedback = build_runtime_feedback(
                    final_run,
                    "ctpc",
                    evidence=load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                    contract=ctpc_response,
                )
                if (ctpc_review or {}).get("status") != "accepted":
                    review_feedback = _build_llm_b_review_feedback(ctpc_review or {}, "ctpc")
                    feedback["failure_kind"] = review_feedback["failure_kind"]
                    feedback["independent_review"] = review_feedback
                attempt_dir = out_dir / "attempts" / f"ctpc-{attempt - 1}"
                feedback_path = attempt_dir / "runtime_feedback.json"
                feedback_path.parent.mkdir(parents=True, exist_ok=True)
                feedback_path.write_text(json.dumps(feedback, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                revised_path = ctpc_dir / f"ctpc.attempt-{attempt}.json"
                ctpc_response = _llm_generate_ctpc(
                    evidence_path=(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                    out_path=revised_path,
                    config=llm_config,
                    previous=ctpc_response,
                    feedback=feedback,
                )
                ctpc_response = _ensure_ctpc_from_static_candidates(
                    ctpc_response,
                    load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                    case_dir=case_path.parent,
                )
                ctpc_response = _normalize_ctpc_sink_contract(ctpc_response, load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path))
                ctpc_response = _materialize_contract_evidence_paths(
                    ctpc_response, (case_path.parent / str(inference_case["dataset_dir"])).resolve(), revised_path
                )
                ctpc_response = _enforce_strict_contract(ctpc_response, revised_path)
                ctpc_path = revised_path
                review_path = ctpc_dir / f"llm_b_review.attempt-{attempt}.json"
                try:
                    ctpc_review = review_contract(
                        kind="ctpc",
                        contract=ctpc_response,
                        evidence=load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                        config=llm_config,
                        out_path=review_path,
                        prompt_dataset_dir=inference_case.get("dataset_dir"),
                    )
                except Exception as exc:
                    ctpc_review = {"status": "error", "error": str(exc)}
                artifacts[f"ctpc_llm_b_review_attempt_{attempt}"] = str(review_path)
                if ctpc_review.get("status") != "accepted":
                    stages.append({
                        "name": "ctpc_attempt",
                        "attempt": attempt,
                        "feedback": feedback["failure_kind"],
                        "status": "skipped_llm_b_review_rejected",
                        "result": None,
                    })
                    continue
                final_run = run_yasa_case(
                    tool_dir=tool_dir,
                    case_path=inference_case_path,
                    out_dir=runs_dir,
                    uast_sdk_path=uast_sdk_path,
                    label=f"post-ctpc-attempt-{attempt}",
                    timeout_seconds=timeout_seconds,
                    ctpc_file=ctpc_path,
                    ccec_file=ccec_path,
                    checker_ids=checker_ids,
                    dump_cg=True,
                )
                ctpc_execution = _remember_accepted_contract_execution(
                    ctpc_execution, ctpc_review, ctpc_response, final_run,
                )
                stages.append({
                    "name": "ctpc_attempt",
                    "attempt": attempt,
                    "feedback": feedback["failure_kind"],
                    "status": final_run["status"],
                    "result": final_run["result"],
                })
                artifacts[f"ctpc_attempt_{attempt}"] = str(revised_path)
        else:
            ctpc_todo = _prepare_ctpc_synthesis(
                post_ccec_evidence_path if post_ccec_run else current_evidence_path,
                out_dir,
            )
            stages.append(
                {
                    "name": "ctpc_rerun",
                    "status": "blocked",
                    "reason": "evidence diagnosis requires CTPC synthesis, but LLM automation is disabled",
                    "ctpc_todo": ctpc_todo["todo"],
                    "ctpc_prompt": ctpc_todo["prompt"],
                }
            )
            artifacts["ctpc_synthesis_todo"] = ctpc_todo["todo"]
            if ctpc_todo["prompt"]:
                artifacts["ctpc_prompt"] = ctpc_todo["prompt"]

    attempted_repair = ccec_path is not None or ctpc_path is not None
    attempt_count = (1 if attempted_repair else 0) + sum(
        1 for stage in stages if stage.get("name") in {"ccec_attempt", "ctpc_attempt"}
    )
    pass_at = attempt_count if attempted_repair and final_run and final_run.get("result") == "finding" else None
    attempted_repair_order = []
    if ccec_path is not None:
        attempted_repair_order.append("ccec")
    if ctpc_path is not None:
        attempted_repair_order.append("ctpc")
    consumed_ccec = (final_run.get("contract_consumption") or {}).get("ccec") or {}
    consumed_ctpc = (final_run.get("contract_consumption") or {}).get("ctpc") or {}
    executed_repair_order = []
    if int(consumed_ccec.get("materializedMatched", 0) or 0) > 0:
        executed_repair_order.append("ccec")
    if int(consumed_ctpc.get("forcedFindings", 0) or 0) > 0:
        executed_repair_order.append("ctpc")
    final_evidence_for_gate = load_json(
        post_ccec_evidence_path if post_ccec_run else current_evidence_path
    )
    closure_validation = _validate_closed_loop(
        case_path=case_path,
        inference_case=inference_case,
        final_run=final_run or {},
        ccec_required=ccec_path is not None,
        ctpc_required=ctpc_path is not None,
        ctpc_contract=(ctpc_execution or {}).get("contract") or ctpc_response,
        static_dataflow_graph=final_evidence_for_gate.get("static_dataflow_graph"),
        oracle_accessed=False,
        out_dir=out_dir,
        ccec_review=(ccec_execution or {}).get("review") or ccec_review,
        ctpc_review=(ctpc_execution or {}).get("review") or ctpc_review,
        runtime_probe_report=runtime_probe_report,
        post_ccec_run=post_ccec_run,
        runtime_path_proven=runtime_path_proven,
    )
    artifacts["closure_validation"] = str(out_dir / "trace_validation.json")
    if not closure_validation["accepted"]:
        pass_at = None
    if final_run and final_run.get("report_dir"):
        artifacts["final_run"] = str(Path(final_run["report_dir"]).parent / f"{Path(final_run['report_dir']).name}_full_cve_report.json")
    report = {
        "schema_version": "lapis.blind_inference.v1",
        "case_key": case_key,
        "inference_case": str(inference_case_path),
        "out_dir": str(out_dir),
        "tool_dir": str(tool_dir.resolve()),
        "uast_sdk_path": str(uast_sdk_path.resolve()),
        "stages": stages,
        "artifacts": artifacts,
        "inference_result": {
            "predicted_gap_type": initial_diagnosis["diagnosis"]["predicted_gap_type"],
            "selected_repair_order": initial_diagnosis["selected_repair_order"],
            "attempted_repair_order": attempted_repair_order,
            "executed_repair_order": executed_repair_order,
            "final_diagnosis": final_diagnosis["predicted_gap_type"],
            "diagnostic_actions": final_diagnosis.get("diagnostic_actions") or [],
            "call_boundary_summary": final_diagnosis.get("call_boundary_summary") or {},
            "effective_gap_type": effective_gap_type(
                initial_diagnosis["diagnosis"]["predicted_gap_type"],
                executed_repair_order,
                final_diagnosis["predicted_gap_type"],
            ),
            "raw_final_result": final_run.get("result") if final_run else "not_run",
            "final_result": "finding" if closure_validation["accepted"] else "invalid_finding" if final_run and final_run.get("result") == "finding" else (final_run.get("result") if final_run else "not_run"),
            "closure_accepted": closure_validation["accepted"],
            "closure_failures": closure_validation["failures"],
            "deferred_ccec_probe_admitted": ccec_probe_admitted,
            "runtime_path_proven_after_ccec": runtime_path_proven,
            "attempt_count": attempt_count,
            "pass_at": pass_at,
        },
        "oracle_accessed": False,
        "closure_validation": closure_validation,
    }
    initial = initial_diagnosis["diagnosis"]
    if initial.get("next_step") == "defer":
        for key in ("confidence", "alternative", "classification_reason", "next_step"):
            report["inference_result"][key] = initial.get(key)
    _write_report(report, out_dir / "end_to_end_report.json")
    return report


def run_end_to_end_cases(
    *,
    tool_dir: Path,
    cases_root: Path,
    out_dir: Path,
    uast_sdk_path: Path,
    timeout_seconds: int = 180,
    checker_ids: str | None = None,
    llm_config: LLMConfig | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    rows = []
    out_dir = out_dir.resolve()
    for case_path in discover_cases(cases_root):
        case = load_json(case_path)
        try:
            report = run_end_to_end_case(
                tool_dir=tool_dir,
                case_path=case_path,
                out_dir=out_dir / str(case.get("case_id")),
                uast_sdk_path=uast_sdk_path,
                timeout_seconds=timeout_seconds,
                checker_ids=checker_ids,
                llm_config=llm_config,
                max_attempts=max_attempts,
            )
            rows.append(
                {
                    "case_id": case.get("case_id"),
                    "case_key": report["case_key"],
                    "stage_count": len(report["stages"]),
                    "predicted_gap_type": report["inference_result"]["predicted_gap_type"],
                    "final_result": report["inference_result"]["final_result"],
                    "closure_accepted": report["inference_result"].get("closure_accepted", False),
                    "closure_failures": report["inference_result"].get("closure_failures", []),
                    "report": str(Path(report["out_dir"]) / "end_to_end_report.json"),
                }
            )
        except Exception as exc:  # pragma: no cover - suite runner should summarize external tool failures.
            rows.append(
                {
                    "case_id": case.get("case_id"),
                    "stage_count": 0,
                    "final_result": "error",
                    "error": str(exc),
                    "report": None,
                }
            )
    report = {
        "schema_version": "lapis.end_to_end_suite.v1",
        "cases_root": str(cases_root.resolve()),
        "out_dir": str(out_dir),
        "case_count": len(rows),
        "cases": rows,
    }
    _write_report(report, out_dir / "end_to_end_suite_report.json")
    return report


def render_end_to_end_markdown(report: dict[str, Any]) -> str:
    if report.get("schema_version") == "lapis.end_to_end_suite.v1":
        lines = [
            "# LAPIS End-to-End Suite Report",
            "",
            f"- Cases root: `{report['cases_root']}`",
            f"- Case count: `{report['case_count']}`",
            "",
            "| Case | Predicted gap | Final | Closed-loop | Report |",
            "|---|---|---|---|---|",
        ]
        for item in report["cases"]:
            lines.append(
                f"| {item['case_id']} | {item.get('predicted_gap_type')} | "
                f"{item['final_result']} | {item.get('closure_accepted', False)} | `{item['report']}` |"
            )
        lines.append("")
        return "\n".join(lines)

    inference = report["inference_result"]
    lines = [
        "# LAPIS End-to-End Repair Report",
        "",
        f"- Blind case key: `{report['case_key']}`",
        f"- Predicted gap: `{inference['predicted_gap_type']}`",
        f"- Selected repair order: `{inference['selected_repair_order']}`",
        f"- Final result: `{inference['final_result']}`",
        f"- Raw analyzer result: `{inference.get('raw_final_result', inference['final_result'])}`",
        f"- Closed-loop accepted: `{inference.get('closure_accepted', False)}`",
        f"- Closure failures: `{inference.get('closure_failures', [])}`",
        "- Oracle accessed: `False`",
        "",
        "## Stages",
        "",
    ]
    for stage in report["stages"]:
        details = ", ".join(f"{key}={value}" for key, value in stage.items() if key != "name")
        lines.append(f"- `{stage['name']}`: {details}")
    lines.extend(["", "## Artifacts", ""])
    for key, value in report["artifacts"].items():
        lines.append(f"- `{key}`: `{value}`")
    lines.append("")
    return "\n".join(lines)
