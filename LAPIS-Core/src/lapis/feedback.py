"""Generic runtime feedback for oracle-blind CCEC/CTPC repair loops."""

from __future__ import annotations

import ast
import json
import hashlib
import re
from pathlib import Path
from typing import Any


def contract_fingerprint(contract: dict[str, Any]) -> str:
    """Return a stable digest for duplicate detection and experiment auditing."""

    payload = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_feedback_chain_report(
    attempts: list[dict[str, Any]],
    *,
    max_attempts: int,
    termination_reason: str,
) -> dict[str, Any]:
    """Summarize a frozen, oracle-blind repair feedback chain."""

    executed = [item for item in attempts if item.get("run_result") is not None]
    accepted = [item for item in attempts if item.get("validation_status") == "accepted"]
    return {
        "schema_version": "lapis.feedback_chain.v1",
        "repair_kind": "ccec",
        "oracle_accessed": False,
        "max_attempts": max_attempts,
        "attempts_generated": len(attempts),
        "attempts_executed": len(executed),
        "contracts_accepted": len(accepted),
        "success": any(item.get("run_result") == "finding" for item in executed),
        "pass_at": next(
            (item.get("attempt") for item in executed if item.get("run_result") == "finding"),
            None,
        ),
        "termination_reason": termination_reason,
        "attempts": attempts,
    }


def _jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def _source_related_filename_keyword(evidence: dict[str, Any]) -> dict[str, Any] | None:
    """Return a concrete constructor keyword observation only when it carries Source."""

    source = evidence.get("source") or {}
    forward = evidence.get("source_forward_slice") or {}
    source_names = {str(source.get("symbol") or "")}
    source_names.update(str(name) for name in (forward.get("reached") or []))
    source_names.discard("")
    calls = ((evidence.get("local_structure_evidence") or {}).get("scoped_function_evidence") or {}).get("calls") or []
    for item in calls:
        if not isinstance(item, dict):
            continue
        code = str(item.get("expr") or "")
        if not code:
            continue
        try:
            tree = ast.parse(code, mode="eval")
        except SyntaxError:
            try:
                tree = ast.parse(code)
            except SyntaxError:
                continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for keyword in node.keywords:
                if keyword.arg not in {"file_name", "filename"}:
                    continue
                names = {child.id for child in ast.walk(keyword.value) if isinstance(child, ast.Name)}
                if source_names.intersection(names):
                    return {
                        "file": item.get("file"),
                        "line": item.get("line"),
                        "code": code,
                        "keyword": keyword.arg,
                    }
    return None


def derive_pattern_obligations(evidence: dict[str, Any], repair_kind: str) -> list[dict[str, Any]]:
    """Derive pattern obligations from generic static structures, not an oracle."""

    if repair_kind == "ccec":
        candidates = (evidence.get("local_structure_evidence") or {}).get("connectivity_candidates") or []
        return [{"pattern": "guarded_call_edge", "evidence_kind": item.get("kind")} for item in candidates[:5]]

    structure = evidence.get("local_structure_evidence") or {}
    scoped = structure.get("scoped_function_evidence") or {}
    obligations: list[dict[str, Any]] = []
    top_kinds = {str(edge.get("kind")) for edge in evidence.get("top_k_edges") or [] if edge.get("kind")}
    if "dict_literal_key" in top_kinds or structure.get("dict_literals"):
        obligations.append({"pattern": "dict_literal_key", "reason": "tainted expression occurs as a dictionary key"})
    dict_comprehensions = scoped.get("dict_comprehensions") or []
    if dict_comprehensions:
        obligations.append({"pattern": "dict_comprehension_key_preserved", "reason": "a dict comprehension preserves mapping keys"})
    for item in dict_comprehensions:
        if "$return" in (item.get("targets") or []):
            obligations.append({
                "pattern": "return_fact_from_argument",
                "callee": item.get("function"),
                "reason": "the key-preserving dict comprehension is returned from a function",
            })
    # Project-wide scoped operations can include unrelated string formatting.
    # When endpoint anchors exist, retain only operations in the frozen source
    # or sink file/function. Legacy evidence packs without anchors may use the
    # prior dict-comprehension co-evidence fallback.
    source, sink = evidence.get("source") or {}, evidence.get("sink") or {}
    has_endpoint_scope = bool(source.get("file") or sink.get("file"))
    percent_ops = scoped.get("percent_operations") or []
    relevant_percent = [
        item for item in percent_ops
        if (item.get("file") in {source.get("file"), sink.get("file")})
        or (item.get("function") in {source.get("function"), sink.get("function")})
    ]
    if "percent_mapping_key" in top_kinds or relevant_percent or (not has_endpoint_scope and percent_ops and dict_comprehensions):
        source_names = {str(source.get("symbol") or "")}
        source_names.update(str(name) for name in ((evidence.get("source_forward_slice") or {}).get("reached") or []))
        source_names.discard("")
        source_mapping_vars = {
            str(item.get("lhs") or "")
            for item in (structure.get("dict_literals") or [])
            if source_names.intersection(str(key) for key in (item.get("keys") or []))
        }
        operation = relevant_percent[0] if relevant_percent else next(
            (item for item in percent_ops if item.get("kind") == "percent_mapping_key"),
            None,
        )
        if operation:
            expression = str(operation.get("expr") or "")
            mapping_vars = sorted(
                name for name in source_mapping_vars
                if name and re.search(rf"\b{re.escape(name)}\b", expression)
            )
            obligations.append({
                "pattern": "percent_mapping_key",
                "reason": "source-derived mapping key is consumed by this observed percent-format operation",
                "evidence": {
                    "file": operation.get("file"),
                    "line": operation.get("line"),
                    "code": expression,
                    "targets": operation.get("targets") or [],
                    "mapping_variables": mapping_vars,
                },
            })
        else:
            obligations.append({"pattern": "percent_mapping_key", "reason": "mapping-based percent formatting occurs on the dependency slice"})
    # Filesystem sinks need the complete access-path bridge, even when the
    # source-side slice is opaque to the lightweight AST extractor.  These
    # obligations are derived from the declared sink and backward slice only;
    # they are not benchmark answers.
    sink = evidence.get("sink") or {}
    sink_expr = str(sink.get("expr") or "")
    backward = evidence.get("sink_backward_slice") or {}
    observations = backward.get("observations") or []
    if "open(" in sink_expr or any("open(" in str(item.get("expr") or "") for item in observations):
        obligations.append({"pattern": "filesystem_path_assignment", "reason": "sink backward slice assigns the filesystem path"})
        obligations.append({"pattern": "filesystem_sink_argument", "reason": "declared sink consumes the filesystem path argument"})
    constructor_capture = _source_related_filename_keyword(evidence)
    if constructor_capture:
        obligations.append({
            "pattern": "constructor_keyword_capture",
            "reason": "source-derived filename is passed through the observed filename constructor keyword",
            "evidence": constructor_capture,
        })
    # Preserve order and uniqueness.
    seen: set[str] = set()
    return [item for item in obligations if not (item["pattern"] in seen or seen.add(item["pattern"]))]


def build_runtime_feedback(
    run_report: dict[str, Any],
    repair_kind: str,
    *,
    evidence: dict[str, Any] | None = None,
    contract: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize analyzer diagnostics without consulting benchmark answers."""

    report_dir = Path(run_report.get("report_dir") or ".")
    consumption = (run_report.get("contract_consumption") or {}).get(repair_kind) or {}
    result = run_report.get("result")
    if repair_kind == "ccec":
        diagnostics = _jsonl(report_dir / "lapis-ccec-diagnostics.jsonl")
        materialized = _jsonl(report_dir / "lapis-ccec-materialized-diagnostics.jsonl")
        # The full-CVE report is authoritative. Diagnostic actions such as
        # "skip" or "reject" are observations, not materialized call edges.
        checker_matched = int(consumption.get("checkerMatched", 0) or 0)
        materialized_matched = int(consumption.get("materializedMatched", 0) or 0)
        diagnostic_matches = [row for row in diagnostics + materialized if row.get("matched") is True]
        matched_count = max(checker_matched + materialized_matched, len(diagnostic_matches))
        contract_materialized = matched_count > 0
        # A complete emitted finding is authoritative evidence that the
        # source-to-sink frontier closed, even if an older analyzer omits the
        # auxiliary postCcecSinkReached telemetry bit.
        frontier_advanced = result == "finding" or bool(consumption.get("postCcecSinkReached"))
        if result == "finding":
            failure_kind = "complete_trace"
        elif not contract_materialized:
            failure_kind = "runtime_not_materialized"
        elif not frontier_advanced:
            failure_kind = "frontier_not_advanced"
        else:
            failure_kind = "propagation_gap_after_ccec"
        result_payload = {
            "schema_version": "lapis.runtime_feedback.v1",
            "repair_kind": repair_kind,
            "result": result,
            "failure_kind": failure_kind,
            "contract_materialized": contract_materialized,
            "frontier_advanced": frontier_advanced,
            "matched_count": matched_count,
            "diagnostic_count": len(diagnostics) + len(materialized),
            "failed_boundaries": [
                {"file": row.get("file"), "line": row.get("line"), "reason": row.get("reason")}
                for row in diagnostics
                if row.get("matched") is False
            ][:20],
            "analyzer_consumption": consumption,
        }
        if evidence is not None:
            result_payload["static_obligations"] = derive_pattern_obligations(evidence, repair_kind)
            structure = evidence.get("local_structure_evidence") or {}
            candidates = structure.get("connectivity_candidates") or (structure.get("items") or {}).get("connectivity_candidates") or []
            source_file = str((evidence.get("source") or {}).get("file") or "")
            contract_callsites = {
                str(edge.get("boundary_callsite") or edge.get("callsite") or "")
                for edge in (contract or {}).get("candidate_edges", []) or []
            }
            missing_source_candidates = []
            for candidate in candidates:
                boundary = candidate.get("boundary_callsite") or {}
                boundary_file = str(boundary.get("file") or "")
                boundary_key = f"{boundary_file}:{boundary.get('line')}"
                if source_file and boundary_file != source_file:
                    continue
                if any(boundary_key in callsite for callsite in contract_callsites):
                    continue
                missing_source_candidates.append({
                    "boundary_callsite": boundary,
                    "suggested_materialized_edges": (candidate.get("suggested_materialized_edges") or [])[:3],
                    "sink_reaching_definitions": (candidate.get("sink_reaching_definitions") or [])[:2],
                })
                if len(missing_source_candidates) >= 8:
                    break
            if missing_source_candidates:
                result_payload["unmaterialized_source_candidates"] = missing_source_candidates
            # A source-rooted candidate can expose the next helper call in its
            # sink_path even when that helper is in another module.  Feed that
            # bridge back explicitly; otherwise the model may repeatedly pick
            # unrelated same-name helpers and leave the taint frontier short
            # of the real sink path.
            source_path_terms = {
                str(term)
                for candidate in candidates
                if (candidate.get("boundary_callsite") or {}).get("file") == source_file
                for definition in (candidate.get("sink_reaching_definitions") or [])
                for term in (definition.get("sink_path") or [])
            }
            bridge_candidates = []
            for candidate in candidates:
                boundary = candidate.get("boundary_callsite") or {}
                if boundary.get("file") == source_file:
                    continue
                expressions = {
                    str(boundary.get("expr") or ""),
                    str(boundary.get("callee_symbol") or ""),
                }
                compact_terms = ["".join(str(term).split()) for term in source_path_terms]
                if not any(
                    expression and (
                        "".join(expression.split()) in term
                        or term in "".join(expression.split())
                    )
                    for expression in expressions
                    for term in compact_terms
                ):
                    continue
                bridge_candidates.append({
                    "boundary_callsite": boundary,
                    "suggested_materialized_edges": (candidate.get("suggested_materialized_edges") or [])[:3],
                    "sink_reaching_definitions": (candidate.get("sink_reaching_definitions") or [])[:2],
                })
            bridge_candidates.sort(
                key=lambda item: (
                    0 if any(
                        "".join(str((item.get("boundary_callsite") or {}).get(key) or "").split()) == "".join(str(term).split())
                        for key in ("expr", "callee_symbol")
                        for term in source_path_terms
                    ) else 1,
                    str((item.get("boundary_callsite") or {}).get("file") or ""),
                    int((item.get("boundary_callsite") or {}).get("line") or 0),
                )
            )
            bridge_candidates = bridge_candidates[:4]
            if bridge_candidates:
                result_payload["unmaterialized_bridge_candidates"] = bridge_candidates
        return result_payload

    diagnostics = _jsonl(report_dir / "lapis-ctpc-diagnostics.jsonl")
    forced = [row for row in diagnostics if row.get("action") == "force"]
    suppressed = [row for row in diagnostics if row.get("action") == "suppress"]
    fact_names: set[str] = set()
    for row in diagnostics:
        facts = row.get("facts") or {}
        for scope in (facts, facts.get("global") or {}):
            for key, values in scope.items():
                if isinstance(values, list) and values:
                    fact_names.add(key)
    if result == "finding":
        failure_kind = "complete_trace"
    elif suppressed:
        failure_kind = "intermediate_fact_gap"
    else:
        failure_kind = "runtime_not_materialized"
    result_payload = {
        "schema_version": "lapis.runtime_feedback.v1",
        "repair_kind": repair_kind,
        "result": result,
        "failure_kind": failure_kind,
        "contract_materialized": bool(forced or suppressed or fact_names),
        "forced_count": len(forced),
        "suppressed_count": len(suppressed),
        "observed_fact_families": sorted(fact_names),
        "sink_reasons": sorted({str(row.get("reason")) for row in suppressed if row.get("reason")}),
        "analyzer_consumption": consumption,
    }
    if evidence is not None:
        obligations = derive_pattern_obligations(evidence, repair_kind)
        present = {
            str(edge.get("pattern", {}).get("kind"))
            for edge in (contract or {}).get("propagation_edges", [])
            if edge.get("pattern", {}).get("kind")
        }
        present.update(
            str(summary.get("pattern", {}).get("kind"))
            for summary in (contract or {}).get("function_summaries", [])
            if summary.get("pattern", {}).get("kind")
        )
        result_payload["static_obligations"] = obligations
        result_payload["contract_patterns_present"] = sorted(present)
        result_payload["contract_patterns_missing"] = [
            item["pattern"] for item in obligations if item["pattern"] not in present
        ]
    return result_payload


def build_revision_prompt(base_prompt: str, previous: dict[str, Any], feedback: dict[str, Any]) -> str:
    """Append bounded analyzer feedback; hidden-oracle material is never accepted."""

    return (
        base_prompt
        + "\n\nPrevious generated contract:\n```json\n"
        + json.dumps(previous, indent=2, ensure_ascii=False)
        + "\n```\n\nRuntime feedback from the analyzer:\n```json\n"
        + json.dumps(feedback, indent=2, ensure_ascii=False)
        + "\n```\n\nRevision rules:\n"
        + "- Preserve an edge only when runtime evidence shows that it materialized, is supported by static evidence, and advanced the source-to-sink frontier.\n"
        + "- Remove or revise boundaries/patterns that did not materialize.\n"
        + "- When `unmaterialized_source_candidates` is present, add the evidence-backed source-rooted boundary edges it lists; do not keep only a downstream helper edge.\n"
        + "- When `unmaterialized_bridge_candidates` is present, add the listed immediate helper boundary from the source candidate's sink_path before adding downstream same-name helpers.\n"
        + "- If a structural rejection names target/effect consistency, make `callee`, `target`, and every add_call_edge effect `to` identical before returning the replacement.\n"
        + "- Repair only the first runtime-supported gap; do not add a direct or virtual source-to-sink shortcut.\n"
        + "- Do not use benchmark labels, expected results, hidden oracles, or pre-authored contracts.\n"
        + "- Return one complete replacement JSON object in the original schema.\n"
    )
