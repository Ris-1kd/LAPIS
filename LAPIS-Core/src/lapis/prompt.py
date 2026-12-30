"""Prompt construction for LAPIS synthesis steps."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any


def _relative_prompt_paths(value: Any, root: Path, field: str = "") -> Any:
    """Project known location metadata only, leaving source text and run files intact."""
    if isinstance(value, list):
        return [_relative_prompt_paths(item, root, "[]") for item in value]
    if not isinstance(value, dict):
        return value

    result = {key: _relative_prompt_paths(item, root, key) for key, item in value.items()}
    if field == "loc":
        key = "sourcefile"
    elif field in {"source", "sink"} and "matches_anchor" in value:
        key = "path"
    elif field in {"", "ccec", "ctpc"} and value.get("dataset_dir") == str(root):
        key = "dataset_dir"
    else:
        return result

    path = value.get(key)
    if isinstance(path, str):
        try:
            relative = Path(path).relative_to(root)
        except ValueError:
            return result
        if ".." not in relative.parts:
            result[key] = relative.as_posix()
    return result


def prompt_json(
    value: Any, *, indent: int | None = 2, dataset_dir: Path | str | None = None,
) -> str:
    """Sort JSON object keys only. Lists retain their original order and multiplicity."""
    if isinstance(dataset_dir, (str, Path)):
        root = Path(dataset_dir)
        if root.is_absolute():
            value = _relative_prompt_paths(value, root)
    return json.dumps(value, indent=indent, ensure_ascii=False, sort_keys=True)


def _compact_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    runtime_probe = evidence.get("runtime_probe")
    if isinstance(runtime_probe, dict):
        path_observations = runtime_probe.get("identity_path_observations") or []
        def observation_paths(item: Any) -> list[str]:
            if not isinstance(item, dict):
                return []
            locals_map = item.get("locals") or {}
            return [
                str(path)
                for values in locals_map.values()
                if isinstance(values, list)
                for path in values
                if isinstance(path, str)
            ]

        def path_tokens(paths: list[str]) -> set[str]:
            return {
                token.lower()
                for path in paths
                for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+", path)
            }

        sink = runtime_probe.get("sink") or {}
        sink_file = str(sink.get("file") or "").replace("\\", "/")
        sink_line = int(sink.get("line") or 0)
        sink_paths = [
            str(path)
            for observation in sink.get("observations") or []
            if isinstance(observation, dict)
            for path in observation.get("identity_paths") or []
            if isinstance(path, str)
        ]
        sink_paths.extend(
            path
            for item in path_observations
            if isinstance(item, dict)
            and str(item.get("file") or "").replace("\\", "/") == sink_file
            and int(item.get("line") or 0) == sink_line
            for path in observation_paths(item)
        )
        sink_tokens = path_tokens(sink_paths)
        transform_keys = {
            (str(item.get("file") or "").replace("\\", "/"), int(item.get("line") or 0))
            for item in runtime_probe.get("identity_transforms") or []
            if isinstance(item, dict)
        }
        scored: list[tuple[int, int, dict[str, Any]]] = []
        path_groups: dict[tuple[str, str], list[tuple[int, int, dict[str, Any]]]] = {}
        mandatory: list[tuple[int, dict[str, Any]]] = []
        for index, item in enumerate(path_observations):
            if not isinstance(item, dict):
                continue
            file_name = str(item.get("file") or "").replace("\\", "/")
            line = int(item.get("line") or 0)
            location = (file_name, line)
            overlap = len(path_tokens(observation_paths(item)) & sink_tokens)
            if overlap >= 2:
                scored.append((overlap, index, item))
                group = (file_name, str(item.get("function") or ""))
                path_groups.setdefault(group, []).append((overlap, index, item))
            if location == (sink_file, sink_line) or location in transform_keys:
                mandatory.append((index, item))

        source = runtime_probe.get("source") or {}
        source_file = str(source.get("file") or "").replace("\\", "/")
        source_line = int(source.get("line") or 0)
        source_handoff = [
            (index, item)
            for index, item in enumerate(path_observations)
            if isinstance(item, dict)
            and str(item.get("file") or "").replace("\\", "/") == source_file
            and source_line < int(item.get("line") or 0) <= source_line + 3
            and len(path_tokens(observation_paths(item)) & sink_tokens) >= 1
        ]
        mandatory.extend(source_handoff[:2])

        construct_groups: dict[tuple[str, str], list[tuple[int, int, dict[str, Any]]]] = {}
        for index, item in enumerate(path_observations):
            if isinstance(item, dict) and str(item.get("function") or "").lower() == "construct":
                group = (str(item.get("file") or "").replace("\\", "/"), str(item.get("function") or ""))
                construct_groups.setdefault(group, []).append((0, index, item))

        selected: dict[tuple[str, int, str, str], tuple[int, dict[str, Any]]] = {}

        def remember(index: int, item: dict[str, Any]) -> None:
            key = (
                str(item.get("file") or ""),
                int(item.get("line") or 0),
                str(item.get("function") or ""),
                json.dumps(item.get("locals") or {}, sort_keys=True, ensure_ascii=False),
            )
            selected.setdefault(key, (index, item))

        for index, item in mandatory:
            remember(index, item)
        # Keep up to two strongest observations per function so the model can
        # see both a cross-function handoff and the immediately following
        # assignment. Repeated calls to unrelated constructors no longer
        # crowd out a later, path-matching site.
        for group_items in list(path_groups.values()) + list(construct_groups.values()):
            chosen_lines: set[int] = set()
            for _, index, item in sorted(group_items, key=lambda entry: (-entry[0], -entry[1])):
                line = int(item.get("line") or 0)
                if line in chosen_lines:
                    continue
                remember(index, item)
                chosen_lines.add(line)
                if len(chosen_lines) >= 2:
                    break
        # A location-only cap used to retain early, unrelated _construct calls
        # and drop the later constructor/assignment sites on the observed path.
        # Rank by overlap with the sink object's observed access path, then
        # restore execution order so the model sees the transfer sequence.
        for _, index, item in sorted(scored, key=lambda entry: (-entry[0], abs(entry[1] - len(path_observations)), entry[1])):
            remember(index, item)
            if len(selected) >= 32:
                break
        important_observations = [item for _, item in sorted(selected.values(), key=lambda pair: pair[0])][:32]
        selected_site_tokens: dict[tuple[str, int], set[str]] = {}
        selected_site_order: dict[tuple[str, int], int] = {}
        for index, item in enumerate(important_observations):
            site = (str(item.get("file") or "").replace("\\", "/"), int(item.get("line") or 0))
            selected_site_tokens.setdefault(site, set()).update(path_tokens(observation_paths(item)))
            selected_site_tokens[site].update(str(name).lower() for name in (item.get("locals") or {}))
            selected_site_order.setdefault(site, index)

        source_anchor = evidence.get("source") or {}
        source_site = (str(source_anchor.get("file") or "").replace("\\", "/"), int(source_anchor.get("line") or 0))
        sink_anchor = evidence.get("sink") or {}
        sink_site = (str(sink_anchor.get("file") or "").replace("\\", "/"), int(sink_anchor.get("line") or 0))
        anchor_sites = {source_site, sink_site}
        runtime_aligned_dataflow_candidates: list[dict[str, Any]] = []
        static_graph = evidence.get("static_dataflow_graph") or {}
        for candidate in static_graph.get("candidate_edges") or []:
            if not isinstance(candidate, dict):
                continue
            cited = candidate.get("evidence") or {}
            site = (str(cited.get("file") or "").replace("\\", "/"), int(cited.get("line") or 0))
            if site not in selected_site_tokens and site not in anchor_sites:
                continue
            endpoint_text = [str(candidate.get("from") or ""), str(candidate.get("to") or "")]
            edge_tokens = path_tokens(endpoint_text)
            observed_tokens = selected_site_tokens.get(site, set())
            if site not in anchor_sites and not edge_tokens.intersection(observed_tokens):
                continue
            runtime_aligned_dataflow_candidates.append(
                {
                    key: candidate.get(key)
                    for key in ("kind", "from", "to", "evidence", "return_site")
                    if key in candidate
                }
            )
        runtime_aligned_dataflow_candidates.sort(
            key=lambda edge: (
                selected_site_order.get(
                    (str((edge.get("evidence") or {}).get("file") or "").replace("\\", "/"),
                     int((edge.get("evidence") or {}).get("line") or 0)),
                    -1,
                ),
                str((edge.get("evidence") or {}).get("file") or ""),
                int((edge.get("evidence") or {}).get("line") or 0),
                str(edge.get("kind") or ""),
            )
        )
        runtime_aligned_dataflow_candidates = runtime_aligned_dataflow_candidates[:48]
        runtime_probe = {
            key: runtime_probe.get(key)
            for key in (
                "status", "accepted", "probe_kind", "entrypoint", "source", "sink",
                "identity_transforms", "entrypoint_arguments", "result_type", "stopped_at_sink",
                "sink_call_prevented", "limitation",
            )
            if key in runtime_probe
        }
        runtime_probe["identity_path_observations"] = important_observations

    compact = {
        "baseline_status": evidence["baseline_status"],
        "source": evidence["source"],
        "sink": evidence["sink"],
        "source_forward_slice": evidence["source_forward_slice"],
        "sink_backward_slice": evidence["sink_backward_slice"],
        "local_structure_evidence": evidence["local_structure_evidence"],
        "local_convergence": evidence["local_convergence"],
        "top_k_edges": evidence["top_k_edges"],
        "runtime_probe": runtime_probe,
        "runtime_callback_bindings": evidence.get("runtime_callback_bindings") or [],
        "runtime_aligned_dataflow_candidates": runtime_aligned_dataflow_candidates if isinstance(evidence.get("runtime_probe"), dict) else [],
    }

    def sanitize(value: Any, *, list_limit: int = 12) -> Any:
        if isinstance(value, dict):
            return {
                key: sanitize(item, list_limit=32 if key == "identity_path_observations" else 48 if key == "runtime_aligned_dataflow_candidates" else 12)
                for key, item in value.items()
                if key not in {"path", "case_id", "project", "vulnerability"}
            }
        if isinstance(value, list):
            # Keep prompts bounded after project-wide blind extraction. Ranking
            # has already placed the strongest obligations in top_k_edges.
            return [sanitize(item) for item in value[:list_limit]]
        if isinstance(value, str):
            return re.sub(r"(?i)cve[-_]\d{4}[-_]\d+", "blind_case", value)
        return value

    return sanitize(compact)


def build_ctpc_prompt(evidence: dict[str, Any]) -> str:
    """Build a deterministic prompt for CTPC synthesis only."""

    evidence_json = prompt_json(_compact_evidence(evidence))

    return f"""You are synthesizing a Conditional Taint Propagation Contract (CTPC).

Use only the Evidence Pack below. Do not invent source functions, sink functions,
variables, files, or edges that are not supported by the evidence.

Goal:
- Explain the missing access-path propagation.
- Synthesize a CTPC that propagates only under the structural guards supported
  by the evidence.
- Do not generate validation programs in this step. Validation sample generation
  is handled by a separate module.
- Use only CTPC pattern kinds implemented by the analyzer:
  - propagation_edges[].pattern.kind: dict_literal_key, dict_comprehension_key_preserved, percent_mapping_key,
    direct_assignment, constructor_keyword_capture, path_join_keep_filename,
    filesystem_path_assignment, filesystem_sink_argument, sink_argument,
    method_argument_propagation, receiver_argument_propagation,
    keyword_argument_propagation,
    static_evidence_transfer
  - function_summaries[].pattern.kind: return_fact_from_argument
  - kill_conditions[].pattern.kind: membership_rejection_guard, missing_mapping_key_fact
- Use the analyzer's canonical fact names when a pattern crosses handler families:
  tainted_symbol, mapping_key, and sql_structure_value. In particular,
  return_fact_from_argument must use from.fact=mapping_key when returning a
  key-preserving mapping so the percent-mapping consumer can resolve it.
- A key-preserving dict comprehension in a return statement requires both the
  structural dict_comprehension_key_preserved obligation and a
  return_fact_from_argument function summary for the observed callee/argument.
- Do not invent generic pattern kinds such as dict_literal, percent_mapping,
  return_variable, call_assignment, db_execute, arbitrary_callback, or object_graph_magic.
- Model ordinary variable assignment/return/sink reachability with the existing
  analyzer. Use a `direct_assignment` edge only when the Evidence Pack shows
  that this exact assignment is a missing access-path or object-field transfer.
  Do not turn ordinary assignments into a case-specific chain of aliases.
- When an accepted runtime identity probe reports the configured source identity
  at the configured sink argument, treat its ordered `identity_path_observations`
  as dynamic evidence for the value-binding route. The probe's identity selector
  marks a value found inside the source object; it does not taint every field,
  metadata value, or operator selected from the object that contains it. Match
  each edge to the observed access-path suffix as it changes roots across
  `schema`, `state`, node fields, locals, and the sink argument. Use exact
  observed source, call, field-assignment, and sink sites to describe the
  missing transfers in source-to-sink order. Include the source-side
  argument/constructor boundary, each relevant object-field transfer, local
  assignment, and sink boundary when present; do not collapse them to a
  sink-only edge.
- For runtime identity paths, a bare container or receiver edge such as
  `state -> loaded_tree` or `self -> op` does not prove that a nested marker
  value flowed. Keep the observed field suffix on the source and destination,
  and use the exact assignment that moves that field. Do not infer propagation
  through a different field used for dispatch or metadata (for example,
  `self.class_name`) when the observed marker is under a child/attrs field.
  Exclude traversal or audit branches that observe the same object but do not
  continue to the configured sink argument.
- If the runtime observations show a nested path under a constructor parameter
  and then under a node field, include that exact field assignment even when
  `runtime_aligned_dataflow_candidates` has no candidate for its line. The
  runtime path plus the cited source line can support a `direct_assignment`;
  absence from the static candidate list is not evidence that the transfer is
  absent. Conversely, a candidate that shares only a root name such as `self`
  or `state` is not enough to include it.
- Use `runtime_aligned_dataflow_candidates` as the exact source-code and
  endpoint evidence for those transfers. Map a candidate to a supported CTPC
  pattern only when its event and value semantics match. A source or sink anchor
  is not a callsite: cite the candidate's actual call/assignment line and code.
- For a return boundary, use an analyzer-supported return summary only when the
  argument-to-return relation is proven. Do not emit `direct_assignment` on a
  `return` event, and do not invent an object-field or callback pattern.
- `method_argument_propagation` is a `function_call` event. Include the exact
  `callee`, `argument_index`, and `formal_parameter` supported by the callsite.
  `receiver_argument_propagation` is also a `function_call` event and requires
  exact `pattern.receiver` and `pattern.formal_parameter` fields; do not use
  `argument_index` for this pattern. It is allowed only for an observed method
  call whose receiver carries the identity and whose bound formal is supported
  by the call evidence. A nested field path alone does not justify a generic
  receiver rule; pair it with the exact runtime path and source-code assignment.
- For an assignment such as `target = receiver.method()`, use an
  `assignment` event with `pattern.kind="direct_assignment"`; do not label an
  assignment as `method_argument_propagation`. The exact RHS must be a
  source-derived value on the observed path.
- Preserve the configured source file and line as the fact origin through each
  proposed edge. Do not add a sink-only source shortcut or virtual final sink
  to turn runtime reachability into a finding.
- `static_evidence_transfer` is permitted only for an item in
  `runtime_callback_bindings` whose accepted runtime probe observes the same
  selected source identity in the named caller formal, callback formal, and
  configured sink argument on one execution stack. Emit exactly one
  `function_call` edge with `pattern.operator="callback_argument_to_parameter"`,
  `pattern.callee` equal to the binding's engine callsite callee, and
  `pattern.source_symbol` equal to the observed caller formal. Set `from.expr`
  and `to.expr` to the observed caller and callback formals, and cite the exact
  callback construction file, line, and source code from the binding. This
  edge models the runtime-proven framework argument transfer; it does not
  replace the concrete sink edge or authorize other static transfers.
- One `assignment` `static_evidence_transfer` with operator
  `call_result_to_assignment` is also permitted for the exact configured
  source assignment only when the accepted `runtime_probe.source` is an
  `assignment_call`, reports `assignment_observed`,
  `call_return_identity_matches_assignment`, and `selected_identity_observed`,
  and the accepted probe observes that identity at the configured sink
  argument. Its source call, target symbol, file, line, and cited code must
  exactly match the configured source assignment. This proves only that one
  call result enters that source variable; it does not authorize any other
  static transfer or replace the concrete sink edge.
- A `static_evidence_transfer` may also use an operator that appears on an exact
  edge in `static_dataflow_graph.path_edges` when `path_found` is true. Preserve
  the graph edge's event, source and target access paths, operator, and exact
  source file, line, and code. Core and LLM-B validate that the edge is part of
  the source-to-sink path and still matches the dataset source. Supported
  operators include mapping/collection element transfer, exact mapping-entry
  copies and argument bindings, object-field argument/return aliases, transfer
  through a uniquely resolved model class's AST-declared field, sequence
  concatenation, object-field reads and receiver aliases, mapping lookup
  defaults, and the narrowly verified `archive_member_content_read` transfer. Do not
  infer an adjacent transfer from a matching variable name or line alone.
- For a call with an exact named source argument such as
  `backend(..., path_or_stream=path_or_stream)`, use
  `keyword_argument_propagation` with the configured keyword and resolved formal.
  Do not model the unrelated receiver `self` as the source argument.
- When the Evidence Pack contains top_k_edges with kind method_argument_propagation,
  emit one propagation edge for each source-to-sink-relevant callsite in that list.
  Do not substitute unrelated percent_mapping_key or diagnostic-string edges for
  the observed filename/path chain. Preserve the observed callee, argument_index,
  from.expr, to.expr, evidence file, and evidence line exactly.
- This top_k_edges rule is subordinate to the post-CCEC complete-callgraph
  fallback below: when source_hit and sink_hit are true, findings are zero,
  and local_convergence.is_converged is true, ignore unrelated top_k_edges but
  preserve every observed source-to-sink call boundary. If local_structure_evidence
  shows a source-derived argument passed into a wrapper/helper whose parameter
  reaches the sink, emit a `method_argument_propagation` edge for that call and
  also emit the exact sink-boundary edge. Do not collapse a real source-to-
  parameter boundary into a sink-only edge.
- Never substitute a virtual final sink or synthetic finding for propagation.
  If a callback body remains unreachable, return to call-connectivity review.
  A complete callgraph alone does not prove the value binding: explain missing
  evidence and return no unsupported propagation edge.
- For a call such as `w.deserialize(value)` followed by a sink body using
  `deserialize(value)`/`deserialize(data)`, the contract normally needs two
  edges: the observed caller argument into the callee parameter, then the
  callee parameter into the concrete sink. Both edges must use the exact
  observed expressions, file/line, and argument index from the Evidence Pack.

Return one JSON object with this exact top-level shape. Conditions must be
machine-readable: use event + pattern + effect fields. Keep natural-language
explanations only in description/evidence fields.

{{
  "schema_version": "ctpc.v2",
  "contract_name": "string",
  "applies_to": {{
    "language": "python",
    "risk_kind": "string"
  }},
  "fact_types": [
    {{
      "name": "string",
      "shape": {{"access_path": "string"}}
    }}
  ],
  "propagation_edges": [
    {{
      "edge_id": "string",
      "event": "assignment | binary_operation | function_call | return | member_access | if_condition | sink",
      "pattern": {{"kind": "string", "callee": "string | optional", "argument_index": 0, "formal_parameter": "string | optional", "receiver": "string | optional"}},
      "from": {{"fact": "string", "expr": "string"}},
      "to": {{"fact": "string", "expr": "string", "access_path": "string", "risk_kind": "string"}},
      "evidence": {{"file": "string", "line": 0, "code": "string"}},
      "description": "string"
    }}
  ],
  "function_summaries": [
    {{
      "summary_id": "string",
      "event": "function_call | return",
      "pattern": {{
        "kind": "return_fact_from_argument",
        "callee": "string",
        "argument_index": 0,
        "receiver_policy": "any | exact"
      }},
      "from": {{"fact": "string", "expr": "$arg0.access_path"}},
      "to": {{"fact": "string", "expr": "$return", "access_path": "$return.access_path", "risk_kind": "string"}},
      "evidence": {{"file": "string", "line": 0, "code": "string"}}
    }}
  ],
  "risk_upgrades": [
    {{
      "upgrade_id": "string",
      "event": "assignment | binary_operation | function_call | return | member_access | sink",
      "pattern": {{"kind": "string"}},
      "from": {{"fact": "string", "expr": "string"}},
      "to": {{"fact": "string", "expr": "string"}},
      "risk_kind": "string"
    }}
  ],
  "kill_conditions": [
    {{
      "kill_id": "string",
      "event": "if_condition | assignment | function_call | sink",
      "pattern": {{"kind": "string"}},
      "effect": {{"action": "suppress", "risk_kind": "string", "for_fact": "string"}},
      "evidence": {{"file": "string", "line": 0, "code": "string"}}
    }}
  ],
  "validation_expectations": {{
    "must_flow": "finding",
    "must_not_flow": "no_finding",
    "must_kill": "no_finding"
  }},
  "description": "string",
  "notes": ["string"]
}}

Evidence Pack:

```json
{evidence_json}
```
"""


def _compact_ccec_payload(
    case: dict[str, Any],
    gate: dict[str, Any] | None = None,
    diagnosis: dict[str, Any] | None = None,
    oracle_safe: bool = False,
) -> dict[str, Any]:
    return _compact_oracle_safe_ccec_payload(case, gate, diagnosis)


def _first_frontier_item(items: list[Any]) -> Any:
    return items[0] if items else None


def _oracle_safe_frontier(frontier: dict[str, Any] | None) -> dict[str, Any] | None:
    if not frontier:
        return None
    reached = frontier.get("reached") or []
    observations = frontier.get("observations") or []
    return {
        "available": frontier.get("available"),
        "observed_boundary": _first_frontier_item(reached) or frontier.get("frontier"),
        "observations": observations[:1],
        "note": "Only the first observed frontier/boundary is exposed; downstream benchmark chain is hidden.",
    }


def _oracle_safe_sink_dependency(dependency: dict[str, Any] | None) -> dict[str, Any] | None:
    if not dependency:
        return None
    chain = dependency.get("dependency_chain") or []
    observations = dependency.get("observations") or []
    return {
        "available": dependency.get("available"),
        "sink": dependency.get("sink") or _first_frontier_item(chain),
        "argument_or_local_dependency": chain[1] if len(chain) > 1 else None,
        "observations": observations[:2],
        "note": "Only sink-local dependencies are exposed; source-to-sink benchmark path is hidden.",
    }


def _safe_anchor(anchor: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(anchor, dict):
        return None
    return {
        "file": anchor.get("file"),
        "line": anchor.get("line"),
        "symbol": anchor.get("symbol"),
        "expr": anchor.get("expr"),
        "callee": anchor.get("callee"),
        "argument": anchor.get("argument"),
    }


def _oracle_safe_structure(
    structure: dict[str, Any] | None,
    *,
    source: dict[str, Any] | None = None,
    sink: dict[str, Any] | None = None,
    sink_dependency: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if not structure:
        return None
    items = structure.get("items") or {}
    connectivity_candidates = items.get("connectivity_candidates") or []
    scoped = items.get("scoped_function_evidence") or {}

    def compact_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
        definitions = candidate.get("sink_reaching_definitions") or []
        materialized = candidate.get("suggested_materialized_edges") or []
        ranked_indexes = sorted(
            range(len(definitions)),
            key=lambda index: (
                len(definitions[index].get("sink_path") or []),
                str(definitions[index].get("file") or ""),
                int(definitions[index].get("line") or 0),
            ),
        )
        selected_indexes = ranked_indexes[:2]
        return {
            "kind": candidate.get("kind"),
            "boundary_callsite": candidate.get("boundary_callsite"),
            "suggested_materialized_edges": [
                materialized[index] for index in selected_indexes if index < len(materialized)
            ],
            "sink_reaching_definitions": [
                {
                    "file": definitions[index].get("file"),
                    "line": definitions[index].get("line"),
                    "name": definitions[index].get("name"),
                    "args": definitions[index].get("args"),
                    "sink_reachability": definitions[index].get("sink_reachability"),
                    "sink_path": definitions[index].get("sink_path"),
                }
                for index in selected_indexes
            ],
            "reason": candidate.get("reason"),
        }

    source = source or {}
    sink = sink or {}
    source_file = str(source.get("file") or "")
    source_line = int(source.get("line") or 0)
    source_expr = str(source.get("expr") or "")
    source_function = ""
    source_match = re.search(r"(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", source_expr)
    if source_match:
        source_function = source_match.group(1)
    sink_file = str(sink.get("file") or "")
    sink_function = str(sink.get("callee") or "")
    sink_observations = (sink_dependency or {}).get("observations") or []
    sink_functions = {
        str(item.get("function") or "") for item in sink_observations
        if isinstance(item, dict) and item.get("function")
    }
    sink_files = {
        str(item.get("file") or "") for item in sink_observations
        if isinstance(item, dict) and item.get("file")
    }

    def boundary_priority(candidate: dict[str, Any]) -> tuple[int, str, int]:
        boundary = candidate.get("boundary_callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_function = str(boundary.get("function") or "")
        score = 0
        if source_file and boundary_file == source_file:
            score += 60
            if source_line and boundary.get("line"):
                distance = abs(int(boundary.get("line") or 0) - source_line)
                # Prefer the first observed call boundary after the source
                # anchor.  This prevents a downstream same-name helper from
                # hiding the source-to-sink entry edge in large projects.
                score += max(0, 180 - min(distance, 180))
                if int(boundary.get("line") or 0) >= source_line:
                    score += 40
        if source_function and boundary_function == source_function:
            score += 120
        for suggested in candidate.get("suggested_materialized_edges") or []:
            if source_function and source_function in str(suggested.get("from") or ""):
                score += 100
            target = suggested.get("target") or {}
            target_file = str(target.get("file") or "")
            target_function = str(target.get("function") or "")
            if sink_file and target_file == sink_file:
                score += 35
            if sink_function and (target_function == sink_function or target_function.endswith(f".{sink_function}")):
                score += 75
            if target_file in sink_files:
                score += 25
            if target_function in sink_functions:
                score += 25
        if "source-rooted" in str(candidate.get("reason") or "").lower():
            score += 40
        return -score, boundary_file, int(boundary.get("line") or 0)

    # Do not truncate before source/sink relevance ranking. The old first-five
    # truncation hid source-side and sink-side candidates behind global
    # same-name methods (notably Bentoml, Wireshark and MotionEye). Always keep
    # every candidate whose boundary is in the source file/function, then fill
    # the remaining context with the highest-ranked sink-side candidates.
    ranked_candidates = sorted(connectivity_candidates, key=boundary_priority)
    source_candidates = [
        candidate for candidate in ranked_candidates
        if (candidate.get("boundary_callsite") or {}).get("file") == source_file
        or ((candidate.get("boundary_callsite") or {}).get("function") == source_function and source_function)
    ]
    # Keep the immediate downstream bridge candidates named by a source-side
    # sink path (for example ``mistralclient(request).workbooks.validate``).
    # They are part of the unresolved call graph even when their boundary is in
    # a different module and would otherwise be crowded out by same-name
    # helpers.
    source_path_terms = {
        str(term)
        for candidate in source_candidates
        for definition in (candidate.get("sink_reaching_definitions") or [])
        for term in (definition.get("sink_path") or [])
    }
    def _matches_source_path(candidate: dict[str, Any]) -> bool:
        boundary = candidate.get("boundary_callsite") or {}
        expressions = {
            str(boundary.get("expr") or ""),
            str(boundary.get("callee_symbol") or ""),
        }
        for expression in expressions:
            compact_expression = re.sub(r"\s+", "", expression)
            if not compact_expression:
                continue
            for term in source_path_terms:
                compact_term = re.sub(r"\s+", "", term)
                if compact_expression in compact_term or compact_term in compact_expression:
                    return True
        return False

    bridge_candidates = [
        candidate for candidate in ranked_candidates
        if candidate not in source_candidates
        and _matches_source_path(candidate)
    ]
    # Keep the exact source-path bridge even if broad same-name ranking would
    # otherwise crowd it out.  This field is intentionally evidence-only and
    # is consumed by the LLM prompt as a required candidate, not synthesized.
    exact_source_bridges = [
        candidate for candidate in ranked_candidates
        if candidate not in source_candidates
        and any(
            re.sub(r"\s+", "", str((candidate.get("boundary_callsite") or {}).get("expr") or ""))
            == re.sub(r"\s+", "", str(term))
            for term in source_path_terms
        )
    ]
    selected_candidates = []
    seen_candidates: set[int] = set()
    for candidate in [*source_candidates, *bridge_candidates, *ranked_candidates]:
        marker = id(candidate)
        if marker in seen_candidates:
            continue
        seen_candidates.add(marker)
        selected_candidates.append(candidate)
        # Keep the CCEC prompt bounded.  MotionEye's large evidence pack used
        # to truncate the model's JSON response before it could be parsed.
        # The candidates are ranked by source/sink proximity above, so a small
        # cap preserves the useful local alternatives while leaving room for a
        # complete contract and evidence.
        if len(selected_candidates) >= 12:
            break

    return {
        "available": structure.get("available"),
        "kinds": structure.get("kinds", []),
        "connectivity_candidates": [compact_candidate(candidate) for candidate in selected_candidates],
        "source_path_bridges": [compact_candidate(candidate) for candidate in exact_source_bridges[:4]],
        "scoped_calls": (scoped.get("calls") or [])[:10],
        "scoped_functions": (scoped.get("functions") or [])[:20],
        "note": (
            "Only scoped AST facts and automatically detected connectivity candidates are exposed. "
            "Case metadata summaries/frontier arrays are omitted in oracle-safe mode."
        ),
    }


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return f"{_call_name(node.func)}(...)"
    return ""


def _source_segment(text: str, node: ast.AST) -> str:
    return ast.get_source_segment(text, node) or node.__class__.__name__


def _parse_boundary(boundary: str | None) -> tuple[str, int, str] | None:
    if not boundary:
        return None
    match = re.match(r"^(?P<file>.+?):(?P<line>\d+)\s+(?P<expr>.+)$", boundary)
    if not match:
        return None
    return match.group("file"), int(match.group("line")), match.group("expr")


def _resolve_dataset_file(dataset_dir: Path, relative_file: str) -> Path | None:
    path = dataset_dir / relative_file
    if path.exists():
        return path
    matches = sorted(dataset_dir.rglob(Path(relative_file).name))
    return matches[0] if matches else None


def _line_record(dataset_path: Path, relative_file: str, line: int, label: str) -> dict[str, Any]:
    path = _resolve_dataset_file(dataset_path, relative_file)
    code = ""
    if path and path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
        if 1 <= line <= len(lines):
            code = lines[line - 1].strip()
    return {"label": label, "file": relative_file, "line": line, "code": code}


def _function_at_line(module: ast.Module, line: int) -> ast.FunctionDef | None:
    matches = [
        node
        for node in ast.walk(module)
        if isinstance(node, ast.FunctionDef)
        and getattr(node, "lineno", 0) <= line <= getattr(node, "end_lineno", node.lineno)
    ]
    if not matches:
        return None
    return max(matches, key=lambda node: node.lineno)


def _calls_at_line(module: ast.Module, line: int) -> list[ast.Call]:
    return [node for node in ast.walk(module) if isinstance(node, ast.Call) and getattr(node, "lineno", 0) == line]


def _if_guard_for_function(module: ast.Module, function: ast.FunctionDef, text: str, file_name: str) -> list[dict[str, Any]]:
    def if_guard(statement: ast.If, branch: str, condition: str) -> dict[str, Any]:
        return {
            "condition": condition,
            "derived_from": "ast_control_flow_guard",
            "evidence": {
                "file": file_name,
                "line": statement.lineno,
                "code": _source_segment(text, statement.test),
                "branch": branch,
            },
        }

    def try_guard(handler: ast.ExceptHandler) -> dict[str, Any]:
        handler_type = _source_segment(text, handler.type) if handler.type else "Exception"
        return {
            "condition": f"except {handler_type}",
            "derived_from": "ast_exception_handler_guard",
            "evidence": {
                "file": file_name,
                "line": handler.lineno,
                "code": handler_type,
            },
        }

    def visit_statements(statements: list[ast.stmt], guards: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
        for statement in statements:
            if statement is function:
                return guards
            if isinstance(statement, ast.If):
                test = _source_segment(text, statement.test)
                found = visit_statements(statement.body, guards + [if_guard(statement, "body", test)])
                if found is not None:
                    return found
                found = visit_statements(statement.orelse, guards + [if_guard(statement, "orelse", f"else of ({test})")])
                if found is not None:
                    return found
            elif isinstance(statement, ast.Try):
                found = visit_statements(statement.body, guards)
                if found is not None:
                    return found
                for handler in statement.handlers:
                    found = visit_statements(handler.body, guards + [try_guard(handler)])
                    if found is not None:
                        return found
                found = visit_statements(statement.orelse, guards)
                if found is not None:
                    return found
                found = visit_statements(statement.finalbody, guards)
                if found is not None:
                    return found
            else:
                child_bodies = [
                    getattr(statement, name)
                    for name in ("body", "orelse", "finalbody")
                    if isinstance(getattr(statement, name, None), list)
                ]
                for body in child_bodies:
                    found = visit_statements(body, guards)
                    if found is not None:
                        return found
        return None

    return visit_statements(module.body, []) or []


def _literal_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, getattr(ast, "Str", ast.Constant)):
        return node.s
    return None


def _literal_string_tuples(node: ast.AST) -> list[tuple[str, ...]]:
    tuples: list[tuple[str, ...]] = []
    if not isinstance(node, (ast.List, ast.Tuple)):
        return tuples
    for element in node.elts:
        if not isinstance(element, ast.Tuple):
            continue
        values = tuple(value for value in (_literal_string(item) for item in element.elts) if value is not None)
        if values:
            tuples.append(values)
    return tuples


def _sink_fsigs_from_rule(case: dict[str, Any]) -> list[str]:
    fsigs: list[str] = []
    rule_file = case.get("rule_file")
    if isinstance(rule_file, str) and rule_file:
        try:
            rules = json.loads(Path(rule_file).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            rules = []
        if isinstance(rules, list):
            for rule in rules:
                sinks = (rule.get("sinks") or {}).get("FuncCallTaintSink") or []
                for sink in sinks:
                    fsig = sink.get("fsig") if isinstance(sink, dict) else None
                    if isinstance(fsig, str) and fsig not in fsigs:
                        fsigs.append(fsig)
    case_sink = case.get("sink") or {}
    callee = case_sink.get("callee")
    if isinstance(callee, str) and callee and callee not in fsigs:
        fsigs.append(callee)
    return fsigs


def _call_exprs_in_function(function: ast.FunctionDef, text: str) -> list[dict[str, Any]]:
    calls = []
    for call in ast.walk(function):
        if isinstance(call, ast.Call):
            calls.append(
                {
                    "line": call.lineno,
                    "callee": _call_name(call.func),
                    "expr": _source_segment(text, call),
                }
            )
    return sorted(calls, key=lambda item: (item["line"], item["expr"]))


def _sink_calls_in_function(function: ast.FunctionDef, text: str, sink_fsigs: list[str]) -> list[dict[str, Any]]:
    sink_calls = []
    for call in ast.walk(function):
        if not isinstance(call, ast.Call):
            continue
        callee = _call_name(call.func)
        for fsig in sink_fsigs:
            if callee == fsig or callee.endswith(f".{fsig}") or fsig.endswith(f".{callee}"):
                sink_calls.append(
                    {
                        "line": call.lineno,
                        "callee": fsig,
                        "expr": _source_segment(text, call),
                    }
                )
    return sorted(sink_calls, key=lambda item: (item["line"], item["expr"]))


def _find_later_call_to_symbol(function: ast.FunctionDef, assignment: ast.Assign, symbol: str, text: str) -> ast.Call | None:
    calls = [
        call
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and getattr(call, "lineno", 0) > assignment.lineno
        and isinstance(call.func, ast.Name)
        and call.func.id == symbol
    ]
    return min(calls, key=lambda call: (call.lineno, call.col_offset)) if calls else None


def _dynamic_getattr_boundaries(
    dataset_dir: Path, candidate_files: list[Path] | None = None,
) -> list[dict[str, Any]]:
    boundaries = []
    dataset_root = dataset_dir.resolve()
    if candidate_files is None:
        files = sorted(dataset_root.rglob("*.py"))
    else:
        files = []
        for candidate in candidate_files:
            try:
                resolved = candidate.resolve() if candidate.is_absolute() else (dataset_root / candidate).resolve()
                resolved.relative_to(dataset_root)
            except (OSError, ValueError):
                continue
            if resolved.is_file() and resolved.suffix == ".py":
                files.append(resolved)
        files = sorted(set(files))
    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8")
            module = ast.parse(text)
        except (SyntaxError, UnicodeDecodeError):
            continue
        relative_file = str(file_path.relative_to(dataset_dir))
        for function in ast.walk(module):
            if not isinstance(function, ast.FunctionDef):
                continue
            for statement in ast.walk(function):
                if not isinstance(statement, ast.Assign):
                    continue
                value = statement.value
                if not isinstance(value, ast.Call) or _call_name(value.func) != "getattr" or len(value.args) < 2:
                    continue
                attribute_name = _literal_string(value.args[1])
                if not attribute_name:
                    continue
                target = next((item for item in statement.targets if isinstance(item, ast.Name)), None)
                if target is None:
                    continue
                boundary_call = _find_later_call_to_symbol(function, statement, target.id, text)
                if boundary_call is None:
                    continue
                boundaries.append(
                    {
                        "file": relative_file,
                        "getattr_line": statement.lineno,
                        "getattr_expr": _source_segment(text, statement),
                        "line": boundary_call.lineno,
                        "expr": _source_segment(text, boundary_call),
                        "callback_symbol": target.id,
                        "attribute_name": attribute_name,
                        "enclosing_function": function.name,
                        "enclosing_function_start": function.lineno,
                        "enclosing_function_end": getattr(function, "end_lineno", function.lineno),
                    }
                )
    return boundaries


def _module_hint(file_name: str) -> str:
    return file_name[:-3].replace("/", ".") if file_name.endswith(".py") else file_name.replace("/", ".")


def _extract_dynamic_factory_evidence(
    dataset_dir: Path,
    relative_file: str,
    line: int,
    expr: str,
    module: ast.Module,
    text: str,
    sink_fsigs: list[str] | None = None,
    boundary: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    sink_fsigs = sink_fsigs or []
    calls = _calls_at_line(module, line)
    getattr_call = next((call for call in calls if _call_name(call.func) == "getattr"), None)
    attribute_name = boundary.get("attribute_name") if boundary else None
    if not attribute_name:
        if not getattr_call or len(getattr_call.args) < 2:
            return None
        attribute_name = _literal_string(getattr_call.args[1])
    if not attribute_name:
        return None

    enclosing = _function_at_line(module, line)
    factory_calls = []
    for file_path in sorted(dataset_dir.rglob("*.py")):
        try:
            file_text = file_path.read_text(encoding="utf-8")
            if attribute_name not in file_text:
                continue
            file_module = ast.parse(file_text)
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = str(file_path.relative_to(dataset_dir))
        # Most call expressions cannot mention the observed dynamic attribute.
        # Filter by source lines before extracting AST segments: get_source_segment
        # splits the full module text on every invocation, which is costly for
        # large repositories with thousands of call nodes.
        attribute_lines = {
            index
            for index, source_line in enumerate(file_text.splitlines())
            if attribute_name in source_line
        }
        for call in ast.walk(file_module):
            if not isinstance(call, ast.Call):
                continue
            end_lineno = getattr(call, "end_lineno", call.lineno)
            if not any(index in attribute_lines for index in range(call.lineno - 1, end_lineno)):
                continue
            call_expr = _source_segment(file_text, call)
            if attribute_name not in call_expr:
                continue
            method_literals = []
            for arg in call.args:
                method_literals.extend(_literal_string_tuples(arg))
            factory_calls.append(
                {
                    "file": rel,
                    "line": call.lineno,
                    "callee": _call_name(call.func),
                    "expr": call_expr,
                    "method_literals": method_literals,
                    "mentions_observed_attribute": attribute_name in call_expr,
                }
            )

    factory_method_branches = []
    dynamic_type_sites = []
    for file_path in sorted(dataset_dir.rglob("*.py")):
        try:
            file_text = file_path.read_text(encoding="utf-8")
            file_module = ast.parse(file_text)
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = str(file_path.relative_to(dataset_dir))
        for call in ast.walk(file_module):
            if isinstance(call, ast.Call) and _call_name(call.func) == "type" and len(call.args) == 3:
                dynamic_type_sites.append(
                    {"file": rel, "line": call.lineno, "expr": _source_segment(file_text, call)}
                )
        for func in ast.walk(file_module):
            if not isinstance(func, ast.FunctionDef):
                continue
            for branch in ast.walk(func):
                if not isinstance(branch, ast.If):
                    continue
                test = _source_segment(file_text, branch.test)
                if attribute_name not in test:
                    continue
                inner_functions = []
                body_nodes = [descendant for statement in branch.body for descendant in ast.walk(statement)]
                for child in body_nodes:
                    if isinstance(child, ast.FunctionDef) and child is not func:
                        sink_calls = _sink_calls_in_function(child, file_text, sink_fsigs)
                        inner_functions.append(
                            {
                                "name": child.name,
                                "line": child.lineno,
                                "args": [arg.arg for arg in child.args.args],
                                "calls": _call_exprs_in_function(child, file_text),
                                "sink_calls": sink_calls,
                            }
                        )
                factory_method_branches.append(
                    {
                        "file": rel,
                        "line": branch.lineno,
                        "factory_function": func.name,
                        "guard": {
                            "condition": test,
                            "derived_from": "ast_control_flow_guard",
                            "evidence": {
                                "file": rel,
                                "line": branch.lineno,
                                "code": test,
                            },
                        },
                        "inner_functions": inner_functions,
                    }
                )

    observed_callsite = {
        "file": relative_file,
        "line": line,
        "expr": expr,
        "enclosing_function": enclosing.name if enclosing else None,
        "attribute_name": attribute_name,
    }
    if boundary:
        observed_callsite.update(
            {
                "getattr_line": boundary.get("getattr_line"),
                "getattr_expr": boundary.get("getattr_expr"),
                "callback_symbol": boundary.get("callback_symbol"),
                "enclosing_function_start": boundary.get("enclosing_function_start"),
                "enclosing_function_end": boundary.get("enclosing_function_end"),
            }
        )

    suggested_virtual_edges = _suggest_dynamic_virtual_edges(
        observed_callsite=observed_callsite,
        factory_calls=factory_calls,
        factory_method_branches=factory_method_branches,
        sink_fsigs=sink_fsigs,
    )

    return {
        "kind": "dynamic_getattr_factory_method_evidence",
        "observed_callsite": observed_callsite,
        "factory_calls": factory_calls,
        "factory_method_branches": factory_method_branches,
        "dynamic_type_sites": dynamic_type_sites,
        "sink_fsigs": sink_fsigs,
        "suggested_virtual_edges": suggested_virtual_edges,
        "ranking_hints": [
            "Connect getattr(obj, observed_attribute) only to factory methods that materialize the same attribute.",
            "Prefer factory branches whose guard equals the observed attribute name.",
            "Require a dynamic type(..., namespace) site before materializing generated methods.",
            "If suggested_virtual_edges is non-empty, emit those edges and do not choose unrelated baseline dangling edges.",
        ],
    }


def _suggest_dynamic_virtual_edges(
    *,
    observed_callsite: dict[str, Any],
    factory_calls: list[dict[str, Any]],
    factory_method_branches: list[dict[str, Any]],
    sink_fsigs: list[str],
) -> list[dict[str, Any]]:
    attribute_name = observed_callsite.get("attribute_name")
    boundary_callsite = observed_callsite.get("expr")
    callback_symbol = observed_callsite.get("callback_symbol")
    file_name = observed_callsite.get("file")
    line = observed_callsite.get("line")
    enclosing = observed_callsite.get("enclosing_function")
    if not attribute_name or not boundary_callsite or not file_name or not line or not enclosing:
        return []

    matched_factory_calls = [
        item
        for item in factory_calls
        if any(method_tuple and method_tuple[0] == attribute_name for method_tuple in item.get("method_literals", []))
    ]
    if not matched_factory_calls:
        return []

    edges = []
    caller = (
        f"{enclosing} [{Path(str(file_name)).name} : "
        f"{observed_callsite.get('enclosing_function_start')}_{observed_callsite.get('enclosing_function_end')}]"
    )
    generated_seen: set[str] = set()
    for branch in factory_method_branches:
        inner_functions = branch.get("inner_functions") or []
        for inner in inner_functions:
            sink_calls = [
                call
                for call in inner.get("sink_calls", [])
                if not sink_fsigs or call.get("callee") in sink_fsigs
            ]
            if not sink_calls:
                continue
            generated = (
                f"{_module_hint(branch['file'])}.{branch['factory_function']}"
                f".{inner.get('name')}#line_{inner.get('line')}"
            )
            if generated in generated_seen:
                continue
            generated_seen.add(generated)
            factory_call = matched_factory_calls[0]
            sink_call = sink_calls[0]
            guards = [
                f"getattr(obj, {attribute_name!r}) returns a dynamically generated {attribute_name} method",
                f"factory call registers method tuple whose first item is {attribute_name!r}",
                f"{branch['factory_function']} branches on {attribute_name!r} and materializes an inner method",
            ]
            guard_evidence = [
                {
                    "condition": "callback is obtained dynamically through getattr",
                    "derived_from": "local_static_getattr",
                    "evidence": {
                        "file": file_name,
                        "line": observed_callsite.get("getattr_line") or line,
                        "code": observed_callsite.get("getattr_expr") or boundary_callsite,
                    },
                },
                {
                    "condition": "the observed boundary invokes the dynamically obtained callback",
                    "derived_from": "local_static_callback_call",
                    "evidence": {
                        "file": file_name,
                        "line": line,
                        "code": boundary_callsite,
                    },
                },
                {
                    "condition": f"factory receives method metadata for {attribute_name}",
                    "derived_from": "local_static_factory_registration",
                    "evidence": {
                        "file": factory_call.get("file"),
                        "line": factory_call.get("line"),
                        "code": factory_call.get("expr"),
                    },
                },
                {
                    "condition": f"{branch['factory_function']} materializes the observed dynamic method",
                    "derived_from": "local_static_factory_branch",
                    "evidence": {
                        "file": branch.get("file"),
                        "line": branch.get("line"),
                        "code": (branch.get("guard") or {}).get("evidence", {}).get("code"),
                    },
                },
            ]
            if callback_symbol:
                guards.append(f"the boundary callsite invokes {callback_symbol}()")
            first_edge = {
                "edge_id": f"{attribute_name.strip('_') or 'dynamic'}-boundary-to-materialized-{inner.get('name')}-line-{inner.get('line')}",
                "caller": caller,
                "callsite": boundary_callsite,
                "boundary_callsite": boundary_callsite,
                "callee": generated,
                "callee_kind": "materialized_factory_method",
                "target": {
                    "file": branch.get("file"),
                    "line": inner.get("line"),
                    "function": inner.get("name"),
                    "args": inner.get("args") or [],
                },
                "confidence": 0.91,
                "guards": guards,
                "guard_evidence": guard_evidence,
                "evidence": [
                    f"{file_name}:{observed_callsite.get('getattr_line') or line} obtains {attribute_name} with getattr",
                    f"{file_name}:{line} calls {boundary_callsite}",
                    f"{factory_call.get('file')}:{factory_call.get('line')} registers {attribute_name} in factory metadata",
                    f"{branch.get('file')}:{branch.get('line')} defines the factory branch for {attribute_name}",
                ],
                "contract": {
                    "preconditions": guards,
                    "effects": [
                        {
                            "kind": "add_call_edge",
                            "from": boundary_callsite,
                            "to": generated,
                            "at": f"{file_name}:{line}",
                        }
                    ],
                    "must_not_apply_when": [
                        f"method metadata does not include {attribute_name}",
                        f"the boundary callsite is not {boundary_callsite}",
                        f"the generated method body does not come from the {attribute_name} branch",
                    ],
                },
            }
            first_edge["guard_evidence"].append(
                {
                    "condition": f"materialized target body contains final sink {sink_call['callee']}",
                    "derived_from": "local_static_factory_inner_body",
                    "evidence": {
                        "file": branch.get("file"),
                        "line": sink_call.get("line"),
                        "code": sink_call.get("expr"),
                    },
                }
            )
            first_edge["evidence"].extend(
                [
                    f"{branch.get('file')}:{inner.get('line')} defines generated {inner.get('name')} inside {branch['factory_function']}",
                    f"{branch.get('file')}:{sink_call.get('line')} target body calls final sink {sink_call['expr']}",
                ]
            )
            sink_edge = {
                "edge_id": f"{attribute_name.strip('_') or 'dynamic'}-generated-method-to-{sink_call['callee'].replace('.', '-')}",
                "caller": generated,
                "callsite": sink_call["expr"],
                "callee": sink_call["callee"],
                "callee_kind": "builtin_sink",
                "confidence": 0.94,
                "guards": [
                    f"generated {attribute_name} body contains {sink_call['callee']}",
                    f"the configured final sink fsig is {sink_call['callee']}",
                ],
                "guard_evidence": [
                    {
                        "condition": f"generated {attribute_name} reaches final sink {sink_call['callee']}",
                        "derived_from": "local_static_factory_inner_body",
                        "evidence": {
                            "file": branch.get("file"),
                            "line": sink_call.get("line"),
                            "code": sink_call.get("expr"),
                        },
                    }
                ],
                "evidence": [
                    f"{branch.get('file')}:{inner.get('line')} defines generated {inner.get('name')} inside {branch['factory_function']}",
                    f"{branch.get('file')}:{sink_call.get('line')} calls final sink {sink_call['expr']}",
                ],
                "contract": {
                    "preconditions": [
                        f"execution is inside generated {attribute_name}",
                        f"the configured final sink fsig is {sink_call['callee']}",
                    ],
                    "effects": [
                        {
                            "kind": "add_call_edge",
                            "from": generated,
                            "to": sink_call["callee"],
                            "at": f"{branch.get('file')}:{sink_call.get('line')}",
                        }
                    ],
                    "must_not_apply_when": [
                        f"the generated closure is not {attribute_name}",
                        f"the sink call is not {sink_call['callee']}",
                    ],
                },
            }
            edges.extend([first_edge, sink_edge])
    return edges


def _static_ccec_evidence(case: dict[str, Any]) -> dict[str, Any] | None:
    dataset_dir = case.get("dataset_dir")
    if not dataset_dir:
        return None

    dataset_path = Path(dataset_dir)
    sink_fsigs = _sink_fsigs_from_rule(case)

    # Candidate boundaries are always discovered from the source snapshot.
    # Hand-authored observed/public callsites and breakpoints are reference
    # material and are intentionally ignored.
    boundary = None

    if not boundary:
        scope = case.get("analysis_scope") or {}
        scoped_files = scope.get("source_files") or scope.get("sink_files") or None
        candidate_files: list[Path] | None = None
        if isinstance(scoped_files, list) and scoped_files:
            candidate_files = []
            for relative in scoped_files:
                raw = Path(str(relative).replace("\\", "/"))
                candidates = [raw] if raw.is_absolute() else [dataset_path / raw]
                if not raw.is_absolute() and raw.parts and raw.parts[0] in {"source", "dataset"}:
                    candidates.append(dataset_path.joinpath(*raw.parts[1:]))
                for candidate_path in candidates:
                    try:
                        resolved = candidate_path.resolve()
                        resolved.relative_to(dataset_path.resolve())
                    except (OSError, ValueError):
                        continue
                    if resolved.is_file() and resolved.suffix == ".py":
                        candidate_files.append(resolved)
                        break
        for candidate_boundary in _dynamic_getattr_boundaries(dataset_path, candidate_files):
            path = _resolve_dataset_file(dataset_path, candidate_boundary["file"])
            if path is None or not path.exists() or path.suffix != ".py":
                continue
            text = path.read_text(encoding="utf-8")
            module = ast.parse(text)
            dynamic_evidence = _extract_dynamic_factory_evidence(
                dataset_path,
                candidate_boundary["file"],
                int(candidate_boundary["line"]),
                str(candidate_boundary["expr"]),
                module,
                text,
                sink_fsigs=sink_fsigs,
                boundary=candidate_boundary,
            )
            if dynamic_evidence and dynamic_evidence.get("suggested_virtual_edges"):
                dynamic_evidence["discovery"] = {
                    "strategy": "auto_scan_dynamic_getattr_factory_sink",
                    "oracle_blind": True,
                    "note": "Derived from local AST, rule sink fsigs, and factory registration evidence; benchmark breakpoint fields were not read.",
                }
                return dynamic_evidence
        return None

    relative_file, line, expr = boundary
    path = _resolve_dataset_file(dataset_path, relative_file)
    if path is None or not path.exists() or path.suffix != ".py":
        return None

    relative_file = str(path.relative_to(dataset_path))
    text = path.read_text(encoding="utf-8")
    module = ast.parse(text)
    enclosing = _function_at_line(module, line)
    calls = _calls_at_line(module, line)
    call = calls[0] if calls else None
    callee_symbol = _call_name(call.func) if call else None
    dynamic_evidence = _extract_dynamic_factory_evidence(
        dataset_path,
        relative_file,
        line,
        expr,
        module,
        text,
        sink_fsigs=sink_fsigs,
    )
    if dynamic_evidence:
        return dynamic_evidence

    candidate_definitions = []
    if callee_symbol and "." not in callee_symbol:
        for node in ast.walk(module):
            if not isinstance(node, ast.FunctionDef) or node.name != callee_symbol:
                continue
            candidate_definitions.append(
                {
                    "file": relative_file,
                    "line": node.lineno,
                    "function": node.name,
                    "qualified_hint": f"{relative_file[:-3].replace('/', '.')}.{node.name}",
                    "guards": _if_guard_for_function(module, node, text, relative_file),
                    "args": [arg.arg for arg in node.args.args],
                }
            )

    return {
        "kind": "static_python_callsite_and_candidate_definitions",
        "observed_callsite": {
            "file": relative_file,
            "line": line,
            "expr": expr,
            "enclosing_function": enclosing.name if enclosing else None,
            "callee_symbol": callee_symbol,
            "args": [_source_segment(text, arg) for arg in call.args] if call else [],
        },
        "candidate_definitions": candidate_definitions,
        "ranking_hints": [
            "Prefer definitions whose name matches the observed callee symbol.",
            "Prefer candidates whose guard explains dynamic rebinding or platform dispatch.",
        ],
    }


def _compact_oracle_safe_ccec_payload(
    case: dict[str, Any],
    gate: dict[str, Any] | None = None,
    diagnosis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    gate_payload = None
    if gate:
        symbolic = gate.get("symbolic_callee") or {}
        callgraph = symbolic.get("callgraph") or {}
        gate_payload = {
            "gate_status": gate.get("gate_status"),
            "baseline_status": gate.get("baseline_status"),
            "source_forward_frontier": _oracle_safe_frontier(gate.get("source_forward_frontier")),
            "sink_backward_dependency": _oracle_safe_sink_dependency(gate.get("sink_backward_dependency")),
            "symbolic_callee": {
                "present": symbolic.get("present"),
                "callgraph": {
                    "available": callgraph.get("available"),
                    "node_count": callgraph.get("node_count"),
                    "edge_count": callgraph.get("edge_count"),
                    "symbolic_node_count": callgraph.get("symbolic_node_count"),
                    "dangling_edge_count": callgraph.get("dangling_edge_count"),
                    "symbolic_samples": (callgraph.get("symbolic_samples") or [])[:2],
                    "dangling_edge_samples": (callgraph.get("dangling_edge_samples") or [])[:2],
                },
            },
            "local_structure_evidence": _oracle_safe_structure(
                gate.get("local_structure_evidence"),
                source=case.get("source"),
                sink=case.get("sink"),
                sink_dependency=gate.get("sink_backward_dependency"),
            ),
            "source_anchor": _safe_anchor(case.get("source")),
            "sink_anchor": _safe_anchor(case.get("sink")),
            "negative_evidence": gate.get("negative_evidence"),
            "explosion_risk": gate.get("explosion_risk"),
            "decision_reason": gate.get("decision_reason"),
            "local_ccec_review_requests": ((gate.get("call_boundary_diagnostics") or {}).get("local_ccec_review_requests") or [])[:8],
            "local_ccec_review_requests_omitted": max(0, len((gate.get("call_boundary_diagnostics") or {}).get("local_ccec_review_requests") or []) - 8),
            "framework_return_chains": ((gate.get("call_boundary_diagnostics") or {}).get("framework_return_chains") or [])[:8],
            "dependency_source_evidence": gate.get("dependency_source_evidence"),
            "configured_runtime_probe": gate.get("configured_runtime_probe"),
        }

    return {
        "oracle_safe_mode": True,
        "case_id": "blind-case",
        # The caller may select the CCEC generator after an internal diagnosis,
        # but that routing decision is not an answer label for the model. Do
        # not place the benchmark's gap type in the synthesis payload.
        "ccec_generation_modes": {
            "easy": {
                "mechanism": "direct_static_edge",
                "llm_role": "format/explain only; do not invent candidates",
                "condition": "single observed callsite and unique static callee evidence",
            },
            "middle": {
                "mechanism": "top_k_static_edges_then_llm_ranking",
                "llm_role": "rank candidates and refine guards from evidence",
                "condition": "multiple plausible static callees or guard-sensitive dispatch",
            },
            "hard": {
                "mechanism": "llm_synthesized_virtual_or_materialized_edge",
                "llm_role": "synthesize a guarded dynamic edge contract from multi-source static evidence",
                "condition": "factory/reflection/callback-table evidence without a directly materialized callee",
            },
        },
        "static_call_evidence": _static_ccec_evidence(case),
        "evidence_gate": gate_payload,
        "gap_diagnosis": diagnosis.get("diagnosis") if diagnosis else None,
        "omitted_oracle_fields": [
            "manual source/sink annotations",
            "manual breakpoint annotations",
            "manual repair-order annotations",
            "manual source-to-sink chain summaries",
            "declared case group",
            "declared repair branch",
        ],
    }


def build_ccec_prompt(
    case: dict[str, Any],
    gate: dict[str, Any] | None = None,
    diagnosis: dict[str, Any] | None = None,
    oracle_safe: bool = False,
) -> str:
    """Build a deterministic prompt for CCEC candidate call-edge synthesis."""

    oracle_safe = True
    payload_json = prompt_json(
        _compact_ccec_payload(case, gate, diagnosis, oracle_safe=oracle_safe),
        dataset_dir=case.get("dataset_dir"),
    )
    oracle_safe_note = (
        "\nOracle-safe mode is enabled: benchmark oracle fields and the full "
        "source-to-sink repair chain are intentionally omitted. Infer candidate "
        "edges only from the exposed static evidence.\n"
        if oracle_safe
        else ""
    )

    return f"""You are synthesizing Candidate Call-Edge Contracts (CCEC).

Use only the case metadata, Evidence Gate report, and Gap Diagnosis below.
Do not invent source functions, sink functions, files, or callees that are not
supported by the evidence. If evidence is insufficient, return an empty
candidate_edges array and explain why in notes.

Goal:
- Repair a missing call-graph connection, not dataflow propagation.
- Produce candidate call edges and their guard conditions.
- Engine target kinds are real_function, rebound_function and
  materialized_factory_method only. A callback with an exact existing function
  definition uses callee_kind=real_function and semantic_role=callback.
  callback is a semantic role, not an engine target kind. This representation
  does not change the caller, target, guards, or argument semantics: the engine
  receives the original callsite arguments, with no added callback adapter.
  Do not claim a callback bridge works if it requires an unsupported receiver
  or argument transformation; explain that limitation instead.
- The unchanged engine matches boundaries by file/line OR bidirectional text
  inclusion. Multiple calls on one line or a matching nested/repeated expression
  can redirect an unrelated call. Core rejects these collisions; do not evade
  this check by omitting locations or changing source expressions.
- A framework constructor is not an explicit callback invocation. Do not replace
  it with a callback requiring different receiver/arguments. Reference library
  source is evidence only; a repair boundary must exist in the analyzed dataset.
- Your task is contract generation only. Core collects evidence, diagnoses gaps,
  chooses the repair stage and executes tests. Do not request unrelated tasks.
- dependency_source_evidence contains versioned, hashed library source excerpts.
  Use registration, constructor and invocation code to justify callback targets
  and argument binding. Keep version restrictions explicit: compatible reference
  source is not proof of the project's exact runtime version. A source excerpt
  or an application count alone never proves propagation or an executed callback.
- configured_runtime_probe is an explicit test-input fixture, not a runtime observation.
  Use it only for conditional guards after tracing those values through the cited source.
- Location protocol: callsite is the exact call expression. boundary_callsite
  is relative/file.py:line:enclosing_function:exact_call_expression, with a
  positive source line. Do not substitute a column number for the function.
  A format correction must preserve the same receiver, target and guards.
- Prioritize evidence_gate.local_ccec_review_requests when present. They are
  source-reachable LOCAL review obligations, not pre-approved edges. Full
  source-to-sink reachability is not required to propose a local repair.
  Use the numbered source, factory return, registry alternatives, closure
  captures, positional/keyword arguments, and existing_caller_target_edges.
  An existing caller-target pair at a definition line is a provenance problem,
  not proof of a missing dispatch. Do not duplicate it without evidence that
  a distinct invocation is missing. A decorator is not proof of invocation;
  if framework registration/argument semantics are absent, return unknown in
  notes, identify the missing evidence, and omit that edge.
- Never generate a virtual sink, virtual final-sink shortcut, fabricated
  function, or synthetic source-to-sink trace. Targets must be real definitions.
- First classify the CCEC mechanism as easy, middle, or hard:
  easy = direct static edge; middle = top-k static edges plus LLM ranking;
  hard = dynamic/virtual/materialized edge synthesis from static evidence.
- Every guard must be derived from baseline/static evidence and must include
  derived_from + evidence. Do not use benchmark oracle, known final chain, or
  case metadata breakpoint fields to create guards.
- Do not infer or repeat a benchmark gap label. The surrounding application may
  select this contract-generation task after an internal diagnosis; your job is
  to judge whether the exposed evidence supports a call-edge repair and to
  synthesize candidates from that evidence.
- Keep candidates inside the observed callee universe or explicitly mark
  materialized factory-generated callees.
- If static_call_evidence.suggested_virtual_edges is non-empty, candidate_edges
  must be exactly those suggested edges, or a strict subset with an evidence
  explanation. Do not choose unrelated dangling callgraph edges from Evidence
  Gate when a suggested virtual edge is available.
- If evidence_gate.local_structure_evidence.connectivity_candidates is non-empty,
  synthesize CCEC edges from those automatically extracted AST facts. Treat
  module rebinding / guarded fallback definitions as callgraph connectivity
  evidence, not CTPC propagation evidence.
- Rank candidates against the exposed source_anchor and sink_anchor. Prefer a
  boundary in the source function/source file whose concrete target is on the
  sink backward dependency. Do not select an unrelated global same-name method
  merely because its body can reach a sink. A sink hit of zero is still
  eligible when the static sink anchor and sink-side target are present: the
  purpose of CCEC may be to add the missing edge that makes the sink reachable.
- If a connectivity candidate exposes suggested_materialized_edges, prefer a
  real/materialized rebound edge to the concrete target function definition
  (callee like module.function#line_N, callee_kind=rebound_function) over a
  virtual edge directly to the final sink. The goal is to let YASA's ordinary
  interprocedural taint propagation analyze the callee body after the callgraph
  repair. If no concrete target definition is supported, omit the edge and
  identify the missing evidence; never fall back to a virtual final sink.
- Keep the three target representations identical: `callee`, `target`, and
  `contract.effects[].to` must name the same concrete module/function and line.
  Never use one same-name implementation in `target` and a different one in
  `callee` or the effect.
- When a source-file candidate has a sink path containing multiple calls,
  materialize the source-rooted boundary edge first (and include the next
  observed edge when needed). Do not replace that boundary with an unrelated
  downstream same-name helper merely because its body reaches the sink.
- If the source-rooted candidate's `sink_path` contains a sequence such as
  `source_call -> helper_call -> sink`, return the concrete edges for that
  sequence (at minimum the first source boundary and the next helper boundary)
  when both are present in the exposed candidates. A single downstream edge
  is insufficient when the source frontier still stops at the source call.
- Include the immediate bridge candidate(s) named inside that source-rooted
  `sink_path` (not only the first source-file edge), so the repaired graph can
  reach the sink through every observed helper boundary.
- If the Evidence Gate exposes `source_path_bridges`, emit those exact
  evidence-backed bridge edges (or explain a structural rejection); do not
  replace them with unrelated same-name methods.
- Output-budget rule: return at most 6 candidate_edges, and normally only the
  exact source-path bridge(s) plus the smallest number of downstream edges
  needed to reach the sink. Keep every guards/evidence/notes string to one
  concise line and include at most 2 guard_evidence items per edge. Do not
  echo the entire Evidence Gate or repeat all alternatives. The complete JSON
  object must fit in a compact response; never stop mid-object.
- For virtual/materialized edges, include boundary_callsite when the evidence
  provides it; the YASA CCEC consumer uses this field to match the frontier
  callback call.
- Do not generate validation programs in this step. Validation sample
  generation is handled by a separate validator stage.
- If Gap Diagnosis reports possible_propagation_gap, repair only call edges
  first. Mark dataflow as pending until the post-CCEC rerun confirms it.
{oracle_safe_note}

Return one JSON object with this exact top-level shape:

{{
  "schema_version": "lapis.ccec_candidates.v1",
  "case_id": "string",
  "predicted_gap_type": "unknown",
  "ccec_mode": "easy | middle | hard | deferred",
  "generation_mechanism": "direct_static_edge | top_k_static_edges_then_llm_ranking | llm_synthesized_virtual_or_materialized_edge | insufficient_evidence",
  "llm_role": "string",
  "candidate_edges": [
    {{
      "edge_id": "string",
      "caller": "string",
      "callsite": "receiver.method(value)",
      "boundary_callsite": "relative/file.py:123:enclosing_function:receiver.method(value)",
      "callee": "string",
      "callee_kind": "real_function | materialized_factory_method | rebound_function",
      "semantic_role": "ordinary_call | callback",
      "target": {{"file": "string", "line": 0, "function": "string", "args": ["string"]}},
      "confidence": 0.0,
      "guards": ["string"],
      "guard_evidence": [
        {{
          "condition": "string",
          "derived_from": "baseline_callgraph | baseline_diagnostic | sarif | ast_callsite | ast_control_flow_guard | function_signature | import_alias | callback_registration | receiver_type",
          "evidence": {{"file": "string", "line": 0, "code": "string"}}
        }}
      ],
      "evidence": ["string"],
      "contract": {{
        "preconditions": ["string"],
        "effects": [
          {{
            "kind": "add_call_edge",
            "from": "caller",
            "to": "callee",
            "at": "callsite"
          }}
        ],
        "must_not_apply_when": ["string"]
      }}
    }}
  ],
  "ranking": {{
    "top_k": 0,
    "ranking_reason": ["string"]
  }},
  "validation_expectations": {{
    "structural": "callee exists or can be materialized from evidence",
    "graph_progress": "source frontier advances beyond the symbolic/dangling callsite",
    "taint_progress": "source becomes closer to sink; possible propagation gaps require post-CCEC rediagnosis"
  }},
  "dataflow_still_required": false,
  "notes": ["string"]
}}

Important distinction:
- CCEC contracts may contain guards and add_call_edge effects.
- They must not contain CTPC dataflow propagation edges.
- must / must-not / must-kill validation samples are produced later by the
  validator, not by this candidate synthesis prompt.

Evidence:

```json
{payload_json}
```
"""


def build_ccec_validation_prompt(
    case: dict[str, Any],
    ccec: dict[str, Any],
    gate: dict[str, Any] | None = None,
    diagnosis: dict[str, Any] | None = None,
) -> str:
    """Build a deterministic prompt for CCEC validation contract/sample generation."""

    payload = {
        "case": _compact_ccec_payload(case, gate, diagnosis),
        "ccec": ccec,
    }
    payload_json = prompt_json(payload, dataset_dir=case.get("dataset_dir"))

    return f"""You are generating validation contracts for Candidate Call-Edge Contracts (CCEC).

Use only the case metadata, Evidence Gate report, Gap Diagnosis, and CCEC below.
Do not change the CCEC. Do not invent unrelated callees, sources, sinks, files,
or framework behavior.

Goal:
- Generate validation expectations for repaired call edges.
- Generate three small standalone Python local semantic samples for callgraph
  validation. These samples must exercise only the candidate CCEC edge and its
  guards, not the full CVE chain.
- Check that the accepted CCEC advances the source frontier past the missing
  symbolic/dangling callsite.
- Check that nearby unsupported call edges are not accepted.
- Check that guards can kill or suppress an invalid edge.
- If a possible propagation gap is pending, validate only callgraph progress
  and leave dataflow confirmation to the post-CCEC rerun.

Return one JSON object with this exact top-level shape:

{{
  "schema_version": "lapis.ccec_validation_contract.v1",
  "case_id": "string",
  "validated_ccec_edges": ["string"],
  "must_link": [
    {{
      "name": "string",
      "expected": "edge_present",
      "caller": "string",
      "callsite": "string",
      "callee": "string",
      "required_guards": ["string"],
      "graph_progress": {{
        "from_frontier": "string",
        "to_frontier": "string"
      }},
      "evidence": ["string"]
    }}
  ],
  "must_not_link": [
    {{
      "name": "string",
      "expected": "edge_absent",
      "caller": "string",
      "callsite": "string",
      "callee": "string",
      "reason": "string",
      "violated_guard": "string",
      "evidence": ["string"]
    }}
  ],
  "must_kill": [
    {{
      "name": "string",
      "expected": "edge_suppressed",
      "caller": "string",
      "callsite": "string",
      "callee": "string",
      "kill_condition": "string",
      "reason": "string",
      "evidence": ["string"]
    }}
  ],
  "local_samples": {{
    "must-link": {{
      "name": "string",
      "expected": "edge_present",
      "edge_id": "string",
      "caller": "string",
      "callsite": "string",
      "callee": "string",
      "guards": ["string"],
      "code": "def test():\\n    ...\\n",
      "evidence": ["string"]
    }},
    "must-not-link": {{
      "name": "string",
      "expected": "edge_absent",
      "edge_id": "string",
      "caller": "string",
      "callsite": "string",
      "callee": "string",
      "violated_guard": "string",
      "code": "def test():\\n    ...\\n",
      "evidence": ["string"]
    }},
    "must-kill": {{
      "name": "string",
      "expected": "edge_suppressed",
      "edge_id": "string",
      "caller": "string",
      "callsite": "string",
      "callee": "string",
      "kill_condition": "string",
      "code": "def test():\\n    ...\\n",
      "evidence": ["string"]
    }}
  }},
  "notes": ["string"]
}}

Important distinction:
- This prompt generates CCEC validation contracts, not CCEC candidate edges.
- It must not generate CTPC dataflow propagation rules.
- CCEC validation uses must-link / must-not-link / must-kill.
  CTPC validation uses must-flow / must-not-flow / must-kill.
- local_samples are minimal executable Python programs for local callgraph
  validation. They must not include the full benchmark source-to-sink path.
- If possible_propagation_gap is pending, use notes to say whether the
  validation contract covers only callgraph progress and leaves taint/value
  propagation for post-CCEC rediagnosis.

Input:

```json
{payload_json}
```
"""


def build_validation_prompt(evidence: dict[str, Any], ctpc: dict[str, Any]) -> str:
    """Build a deterministic prompt for validation sample generation."""

    payload = {
        "evidence_pack": _compact_evidence(evidence),
        "ctpc": ctpc,
    }
    payload_json = prompt_json(payload, dataset_dir=ctpc.get("dataset_dir"))

    return f"""You are generating validation samples for a CTPC.

Use only the Evidence Pack and CTPC below. Generate small standalone Python
programs. Do not change the CTPC. Do not invent additional source or sink names
unless they are local stubs inside the validation program.

Goal:
- Generate one must-flow sample where the CTPC should recover a finding.
- Generate one must-not-flow sample where a nearby unsupported access path should
  not produce a finding.
- Generate one must-kill sample where a guard/sanitizer should prevent the risky
  flow.
- If a propagation edge has pattern.kind `sink_argument`, the must-flow code
  MUST call the concrete sink named by `pattern.callee` with the tainted
  variable (for example `pickle.loads(value)`). Do not substitute a generic
  filesystem `open(...)` sample unless the CTPC itself names `open` as the
  sink. The must-not-flow sample must call the same sink with an unrelated
  value, and must-kill must keep the declared guard around that sink.

Return one JSON object with this exact top-level shape:

{{
  "must_flow": {{
    "name": "string",
    "expected": "finding",
    "code": "string"
  }},
  "must_not_flow": {{
    "name": "string",
    "expected": "no_finding",
    "code": "string"
  }},
  "must_kill": {{
    "name": "string",
    "expected": "no_finding",
    "code": "string"
  }},
  "notes": ["string"]
}}

Evidence Pack and CTPC:

```json
{payload_json}
```
"""
