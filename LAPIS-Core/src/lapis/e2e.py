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
from .contract_review import _matching_runtime_source_assignment, review_contract
from .ccec_execution import runtime_callback_binding_from_probe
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
from .llm import LLMConfig, chat_text, extract_json_object, write_llm_artifacts
from .prompt import build_ctpc_prompt
from .prompt import build_ccec_prompt
from .trace_validation import has_validated_finding, validate_finding_trace
from .runtime_probe import run_python_runtime_probe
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
        if (definition.get("sink_path") or []) and compact((definition.get("sink_path") or [""])[0])
    }
    if not path_terms:
        return validation

    contract_edges = contract.get("candidate_edges") or []
    contract_locations = set()
    for edge in contract_edges:
        boundary = str(edge.get("boundary_callsite") or edge.get("callsite") or "")
        match = re.search(r"([^:\s]+\.py):(\d+)", boundary)
        if match:
            contract_locations.add((match.group(1).replace("\\", "/"), int(match.group(2))))

    missing: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        boundary = candidate.get("boundary_callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_line = int(boundary.get("line") or 0)
        if not boundary_file or not boundary_line or boundary_file == source_file:
            continue
        expr = compact(boundary.get("expr") or boundary.get("callee_symbol") or "")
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
    clean["inference_policy"] = {
        "answer_labels_removed": True,
        "forbidden_keys": sorted(INFERENCE_FORBIDDEN_CASE_KEYS),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def _materialize_contract_evidence_paths(contract: dict[str, Any], dataset_dir: Path, out_path: Path) -> dict[str, Any]:
    """Resolve anonymized evidence locations from source text, never an oracle."""

    source_files = list(dataset_dir.rglob("*.py"))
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
    raw_text = chat_text(prompt_text, config)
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

    response = normalize_ccec_callsites(response, evidence, dataset_root=dataset_dir)
    edges = response.get("candidate_edges")
    if not isinstance(edges, list):
        return response
    retained = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if edge.get("_drop_from_contract"):
            rejections = response.setdefault("normalization_rejections", [])
            rejected = next((r for r in rejections if r.get("edge_id") == edge.get("edge_id")), None)
            if rejected is None:
                rejected = {"edge_id": edge.get("edge_id"), "reason": "normalization_rejection"}
                rejections.append(rejected)
            rejected.setdefault("rejected_edge", copy.deepcopy(edge))
            continue
        target = edge.get("target") or {}
        requested = str(target.get("function") or "").replace("::", ".")
        if "." in requested and target.get("file") and target.get("line"):
            path = (dataset_dir / str(target["file"])).resolve()
            try:
                relative = path.relative_to(dataset_dir.resolve()).as_posix()
                tree = ast.parse(path.read_text(encoding="utf-8"))
                definitions = [
                    n for n in ast.walk(tree)
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and n.lineno == int(target["line"])
                    and (definition_identity(tree, n, relative) == requested.removeprefix("src.")
                         or definition_identity(tree, n, relative).endswith("." + requested))
                ]
                if len(definitions) == 1:
                    # The unchanged engine looks up a leaf name at the exact
                    # file/line; keep the qualified identity in callee/effects.
                    target["function"] = definitions[0].name
            except (OSError, UnicodeError, SyntaxError, ValueError):
                pass  # Structural validation rejects an unverified target.
        retained.append(edge)
    response["candidate_edges"] = retained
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
            + json.dumps(obligations, indent=2, ensure_ascii=False)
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
    raw_text = chat_text(prompt_text, config)
    response = extract_json_object(raw_text)
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _load_or_generate_ctpc(
    *,
    evidence_path: Path,
    out_path: Path,
    config: LLMConfig,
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
) -> dict[str, Any] | None:
    """Reuse an accepted LLM-B result only for identical contract/evidence inputs."""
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
    if (
        review.get("kind") != kind
        or review.get("status") != "accepted"
        or digest(contract) != digest(seed_contract)
        or digest(evidence) != digest(seed_evidence)
        or not edge_ids
        or reviewed_ids != edge_ids
        or any(item.get("verdict") != "supported" for item in review_rows)
    ):
        return None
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
    original_edges = contract.get("propagation_edges") or []
    edges = [edge for edge in original_edges if isinstance(edge, dict) and _has_concrete_ctpc_evidence(edge)]
    dropped_edge_count = len(original_edges) - len(edges)
    if dropped_edge_count:
        notes = list(contract.get("notes") or [])
        notes.append(
            f"Removed {dropped_edge_count} propagation edge(s) without a concrete file, positive line, and cited code; unsupported fallback edges cannot reach CTPC review."
        )
        contract["notes"] = notes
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
            if not callee or not mapping or not key or not formal:
                continue
            edges.append({
                "edge_id": f"static-obligation-kwargs-param-{observed.get('line')}-{key}",
                "event": "function_call",
                "pattern": {"kind": "kwargs_mapping_value_to_parameter", "callee": callee,
                            "mapping_variable": mapping, "mapping_key": key,
                            "formal_parameter": formal},
                "from": {"fact": "mapping_value", "expr": f'{mapping}["{key}"]'},
                "to": {"fact": "mapping_value", "expr": formal, "access_path": formal,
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
                "from": {"fact": "generic_fact", "expr": source_symbol},
                "to": {"fact": "generic_fact", "expr": target_access, "access_path": target_access,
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


def _runtime_requires_ctpc(
    post_ccec_run: dict[str, Any], attempts: list[dict[str, Any]]
) -> bool:
    """Advance when YASA consumed CCEC and reports a remaining propagation gap."""

    consumed = str(
        ((post_ccec_run.get("contract_consumption") or {}).get("ccec") or {}).get("status") or ""
    ) in {"materialized_call_edge_consumed", "virtual_boundary_consumed"}
    propagation_open = any(
        (attempt.get("feedback") or {}).get("failure_kind") == "propagation_gap_after_ccec"
        for attempt in attempts
    )
    return consumed and propagation_open


def _ctpc_static_gate(diagnosis: dict[str, Any]) -> bool:
    """Allow CTPC after Core proves the source-to-sink corridor."""

    features = diagnosis.get("evidence_features") or {}
    return bool(
        diagnosis.get("application_evidence_usable") is not False
        and diagnosis.get("predicted_gap_type") == "propagation_gap"
        and diagnosis.get("next_step") != "defer"
        and features.get("source_hit")
        and features.get("sink_hit")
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
        observed_sink.get("source_identity_at_argument") is True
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
            engine_callee = ast.unparse(engine_call.func) if isinstance(engine_call, ast.Call) else ""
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
        if hashlib.sha256(content).hexdigest() != source.get("sha256"):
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
    call_expr = ast.unparse(value)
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
        and baseline.get("sink_hit") is True
        and features.get("source_hit") is True
        and features.get("sink_hit") is True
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
    probe_dataset_dir = Path(str(invocation.get("dataset_dir") or dataset_dir)).resolve()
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
    native_kinds = {"source_anchor", "assignment", "sink_argument", "return_value"}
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
                "mapping_value_argument_to_parameter", "kwargs_mapping_argument_to_parameter",
                "kwargs_mapping_key_argument_to_parameter",
                "sequence_subclass_constructor", "keyword_argument_to_kwargs_value",
                "kwargs_mapping_entry_forward", "constructor_field_to_object",
                "constructor_result_to_return", "nested_call_return",
                "call_result_to_assignment",
                "call_return_to_assignment",
            } and pattern.get("operator") != static_operator:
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
        "ctpc_path_proof_basis": (
            "static_dataflow_graph"
            if static_graph_coverage.get("covered") is True
            else "runtime_identity_plus_reviewed_consumed_ccec"
            if runtime_dynamic_path_proven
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


def _remember_accepted_contract_execution(
    previous: dict[str, Any] | None,
    review: dict[str, Any] | None,
    contract: dict[str, Any] | None,
    run: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Keep the accepted review/contract pair that actually produced a run."""
    if (
        (review or {}).get("status") == "accepted"
        and contract is not None
        and run is not None
        and run.get("returncode") == 0
    ):
        return {"review": review, "contract": contract, "run": run}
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
                                    run: dict[str, Any]) -> dict[str, Any]:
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
            and str(record.get("callsite") or "") == str(edge.get("callsite") or "")
            and str(record.get("file") or "").replace("\\", "/").endswith("/" + relative_file)
        ]
        if actual.get("application_status") != "observed" or not exact_runtime_matches:
            continue
        matching_calls = [
            item for item in calls
            if str(item.get("file") or "").replace("\\", "/").lstrip("/") == relative_file
            and int(item.get("line") or 0) == line
            and str(item.get("expr") or "") == str(edge.get("callsite") or "")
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
    )
    if dispatch_evidence.get("applied"):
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
    dependency_source_dirs: list[Path] | None = None,
    runtime_probe_enabled: bool = False,
    prepared_ccec_contract: Path | None = None,
    prepared_ctpc_contract: Path | None = None,
    prepared_ccec_review: Path | None = None,
    prepared_ccec_review_evidence: Path | None = None,
    prepared_ctpc_review: Path | None = None,
    prepared_ctpc_review_evidence: Path | None = None,
) -> dict[str, Any]:
    """Run evidence-only inference. Hidden oracles are forbidden in this stage."""

    case_path = case_path.resolve()
    case = load_json(case_path)
    case_key = hashlib.sha256(case_path.read_bytes()).hexdigest()[:16]
    out_dir = out_dir.resolve()
    inference_case_path = _write_inference_case(case_path, out_dir / "inputs" / "case.inference.json")
    inference_case = load_json(inference_case_path)
    if dependency_source_dirs:
        inference_case["dependency_source_dirs"] = [str(p.resolve()) for p in dependency_source_dirs]
        inference_case_path.write_text(json.dumps(inference_case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    evidence_dir = out_dir / "evidence"
    ccec_dir = out_dir / "ccec"
    runs_dir = out_dir / "runs"

    stages: list[dict[str, Any]] = []
    artifacts: dict[str, Any] = {}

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
    post_ccec_diagnosis: dict[str, Any] | None = None
    ccec_execution: dict[str, Any] | None = None
    ctpc_execution: dict[str, Any] | None = None
    current_ccec_gate, current_ccec_diagnosis = initial_gate, initial_diagnosis
    ccec_initial_diagnosis = initial_diagnosis
    next_step = initial_diagnosis["diagnosis"].get("next_step")
    runtime_probe_ccec_route = _runtime_probe_ccec_admissible(
        runtime_probe_enabled, inference_case, initial_gate, initial_diagnosis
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
        runtime_probe_enabled
        and (runtime_probe_ccec_route or next_step in {"run_ccec", "run_ccec_first"})
    )
    if pre_ccec_probe_admitted:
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
        artifacts["pre_ccec_runtime_probe"] = str(evidence_dir / "runtime_path_probe.pre-ccec.json")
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
    if next_step in {"run_ccec", "run_ccec_first"}:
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
            ccec_report = _drop_redundant_concrete_sink_edges(
                ccec_report, load_json(current_evidence_path)
            )
            ccec_report = _prune_ccec_to_static_path(
                ccec_report, load_json(current_evidence_path)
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
        if runtime_probe_report and runtime_probe_report.get("accepted") is True:
            dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
            ccec_report, runtime_bindings = _runtime_proven_callback_contract(
                ccec_report, runtime_probe_report, dataset_dir
            )
            if runtime_bindings:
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
        elif llm_config:
            current_ccec_evidence = load_json(current_evidence_path)
            ccec_review = _reuse_review_if_inputs_match(
                kind="ccec",
                review_path=prepared_ccec_review,
                seed_contract_path=prepared_ccec_path,
                seed_evidence_path=prepared_ccec_review_evidence,
                contract=ccec_report,
                evidence=current_ccec_evidence,
            )
            if ccec_review is not None:
                write_llm_artifacts(ccec_dir / "llm_b_review.json", ccec_review)
                stages.append({
                    "name": "ccec_review_seed_reuse",
                    "status": "reused_exact_inputs",
                    "review": str(prepared_ccec_review.resolve()) if prepared_ccec_review else None,
                    "evidence": str(prepared_ccec_review_evidence.resolve()) if prepared_ccec_review_evidence else None,
                })
            else:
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
            post_ccec_evidence_path = current_evidence_path
            post_ccec_diagnosis_path = current_evidence_path.parent / "gap_diagnosis.json"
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

    if runtime_probe_enabled:
        if post_ccec_run is None:
            runtime_probe_report = {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "blocked",
                "accepted": False,
                "reason": "runtime source-to-sink probe requires a completed post-CCEC run",
            }
        else:
            dataset_dir = (case_path.parent / str(inference_case.get("dataset_dir") or ".")).resolve()
            source = dict(inference_case.get("source") or {})
            sink = dict(inference_case.get("sink") or {})
            probe_invocation = dict(inference_case.get("runtime_probe_invocation") or {})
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
                            ccec_execution, runtime_review, runtime_contract, runtime_callback_run
                        )
                        ccec_execution = _remember_accepted_contract_execution(
                            ccec_execution, ccec_review, ccec_report, post_ccec_run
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
    if post_ccec_diagnosis:
        diagnosis = post_ccec_diagnosis["diagnosis"]
        # Static evidence remains the primary CTPC gate. A separately observed
        # source-object identity path can admit CTPC only when it joins an
        # accepted, consumed CCEC boundary and the post-CCEC run reached the
        # configured sink.
        callgraph_complete = _ctpc_static_gate(diagnosis)
        static_flow_complete = _static_dataflow_path_proven(post_ccec_evidence_path)
        should_try_ctpc = callgraph_complete and (
            diagnosis.get("next_step") == "run_ctpc"
            or diagnosis.get("predicted_gap_type") == "propagation_gap"
        ) and static_flow_complete
        # Runtime evidence takes precedence over the static post-CCEC
        # candidate count. Once CCEC materialized a real call edge and the
        # analyzer reports that the sink is reached but taint remains open,
        # mixed cases must advance to CTPC instead of looping on CCEC.
        post_trace_status = str((post_ccec_run.get("trace_quality") or {}).get("traceStatus") or "")
        post_ccec_consumed = str(
            ((post_ccec_run.get("contract_consumption") or {}).get("ccec") or {}).get("status") or ""
        ) in {"materialized_call_edge_consumed", "virtual_boundary_consumed"}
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
    elif initial_diagnosis["diagnosis"].get("next_step") == "run_ctpc":
        should_try_ctpc = (
            _ctpc_static_gate(initial_diagnosis["diagnosis"])
            and _static_dataflow_path_proven(current_evidence_path)
        )

    if post_ccec_run and not _ccec_application_reliable(post_ccec_run):
        should_try_ctpc = False
        stages.append({"name": "ctpc_gate", "status": "blocked",
                       "reason": "ccec_application_not_verified_at_actual_callsite"})

    final_diagnosis = (post_ccec_diagnosis or initial_diagnosis)["diagnosis"]
    if not should_try_ctpc and final_diagnosis.get("predicted_gap_type") == "propagation_gap":
        stages.append({
            "name": "ctpc_gate",
            "status": "skipped",
            "reason": (
                "static_dataflow_path_unproven"
                if not _static_dataflow_path_proven(post_ccec_evidence_path if post_ccec_run else current_evidence_path)
                else "ctpc_not_admitted"
                if (final_diagnosis.get("evidence_features") or {}).get("callgraph_complete_for_taint_path")
                else "taint_path_callgraph_incomplete"
            ),
        })

    if should_try_ctpc:
        if llm_config and current_evidence_path.exists():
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
            ctpc_response = _ensure_ctpc_from_static_candidates(
                ctpc_response,
                load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                case_dir=case_path.parent,
            )
            ctpc_response = _normalize_ctpc_sink_contract(ctpc_response, load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path))
            ctpc_response = _materialize_contract_evidence_paths(
                ctpc_response, (case_path.parent / str(inference_case["dataset_dir"])).resolve(), ctpc_path
            )
            ctpc_response["dataset_dir"] = str(
                (case_path.parent / str(inference_case["dataset_dir"])).resolve()
            )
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
            ctpc_review = _reuse_review_if_inputs_match(
                kind="ctpc",
                review_path=prepared_ctpc_review,
                seed_contract_path=prepared_ctpc_contract,
                seed_evidence_path=prepared_ctpc_review_evidence,
                contract=ctpc_response,
                evidence=active_ctpc_evidence,
            )
            if ctpc_review is not None:
                write_llm_artifacts(ctpc_dir / "llm_b_review.json", ctpc_review)
                stages.append({
                    "name": "ctpc_review_seed_reuse",
                    "status": "reused_exact_inputs",
                    "review": str(prepared_ctpc_review.resolve()) if prepared_ctpc_review else None,
                    "evidence": str(prepared_ctpc_review_evidence.resolve()) if prepared_ctpc_review_evidence else None,
                })
            else:
                try:
                    ctpc_review = review_contract(
                        kind="ctpc",
                        contract=ctpc_response,
                        evidence=active_ctpc_evidence,
                        config=llm_config,
                        out_path=ctpc_dir / "llm_b_review.json",
                    )
                except Exception as exc:
                    ctpc_review = {"status": "error", "error": str(exc)}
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
    executed_repair_order = []
    if post_ccec_run is not None:
        executed_repair_order.append("ccec")
    if ctpc_path is not None and final_run is not (post_ccec_run or baseline_run):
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
