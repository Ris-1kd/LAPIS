"""Generic runtime feedback for oracle-blind CCEC/CTPC repair loops."""

from __future__ import annotations

import ast
import json
import hashlib
import re
from pathlib import Path
from typing import Any

from .contract_observations import ccec_observations
from .prompt import prompt_json
from .trace_validation import has_validated_finding


def contract_fingerprint(contract: dict[str, Any]) -> str:
    """Return the complete artifact digest for experiment auditing."""

    payload = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def ccec_execution_fingerprint(contract: dict[str, Any]) -> str:
    """Identify the executable CCEC proposal within one fixed-input run.

    Explanation-only fields must not trigger another engine run. Preserve
    edge order (the consumer selects the first match), targets, arguments,
    conditions, effects and unknown edge fields. Full artifact hashes remain
    available separately. Rejected or failed runs are not execution-cache hits.
    """
    descriptive_fields = {"edge_id", "confidence", "evidence", "ccec_location_source", "engine_compatibility"}
    edges = [{key: value for key, value in edge.items() if key not in descriptive_fields}
             for edge in contract.get("candidate_edges", [])]
    return contract_fingerprint({"candidate_edges": edges})


def build_feedback_chain_report(
    attempts: list[dict[str, Any]],
    *,
    max_attempts: int,
    termination_reason: str,
) -> dict[str, Any]:
    """Summarize a frozen, oracle-blind repair feedback chain."""

    executed = [item for item in attempts if item.get("run_result") is not None]
    accepted = [item for item in attempts if item.get("validation_status") == "accepted"]
    successful = [item for item in executed if item.get("run_result") == "finding"
                  and (item.get("feedback") or {}).get("failure_kind") == "complete_trace"]
    return {
        "schema_version": "lapis.feedback_chain.v1",
        "repair_kind": "ccec",
        "oracle_accessed": False,
        "max_attempts": max_attempts,
        "attempts_generated": len(attempts),
        "attempts_executed": len(executed),
        "contracts_accepted": len(accepted),
        "success": bool(successful),
        "pass_at": successful[0].get("attempt") if successful else None,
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


def _path_obligations_from_static_graph(graph: dict[str, Any]) -> list[dict[str, Any]]:
    """Translate graph path transfer operators into precise CTPC obligations."""
    nodes = {str(item.get("id")): item for item in graph.get("nodes") or [] if item.get("id")}
    result: list[dict[str, Any]] = []

    def node_fact_name(node: dict[str, Any]) -> str:
        return {
            "mapping_key": "mapping_key",
            "mapping_value": "mapping_value",
            "sql_structure_value": "sql_structure_value",
        }.get(str(node.get("kind") or ""), "tainted_symbol")

    for edge in graph.get("path_edges") or []:
        kind = str(edge.get("kind") or "")
        evidence = dict(edge.get("evidence") or {})
        source_node = nodes.get(str(edge.get("from") or {}), {})
        target_node = nodes.get(str(edge.get("to") or {}), {})
        source_access = str(source_node.get("access_path") or "")
        target_access = str(target_node.get("access_path") or "")
        if kind == "receiver_argument_to_parameter":
            result.append({
                "pattern": "receiver_argument_propagation",
                "callee": edge.get("callee"), "formal_parameter": edge.get("formal_parameter"),
                "reason": "the source-reached receiver binds to the resolved method receiver parameter",
                "evidence": {**evidence, "from": source_access, "receiver": edge.get("receiver"),
                             "callee": edge.get("callee"), "formal_parameter": edge.get("formal_parameter"),
                             "resolution": edge.get("resolution")},
            })
        elif kind == "kwargs_mapping_value_to_parameter":
            result.append({
                "pattern": "kwargs_mapping_value_to_parameter",
                "callee": edge.get("callee"), "formal_parameter": edge.get("formal_parameter"),
                "from_fact": node_fact_name(source_node), "to_fact": node_fact_name(target_node),
                "reason": "the mapping entry is expanded as a keyword and bound to this resolved formal",
                "evidence": {**evidence, "mapping_variable": edge.get("mapping_variable"),
                             "mapping_key": edge.get("mapping_key"), "callee": edge.get("callee"),
                             "formal_parameter": edge.get("formal_parameter"),
                             "source_symbol": edge.get("source_symbol"),
                             "resolution": edge.get("resolution")},
            })
        elif kind in {"call_argument_to_parameter", "mapping_key_argument_to_parameter",
                      "keyword_argument_to_parameter", "mapping_key_keyword_to_parameter"}:
            fact_name = "mapping_key" if kind.startswith("mapping_key") else "tainted_symbol"
            source_symbol = source_access.split(".", 1)[0].split("[", 1)[0]
            keyword_binding = kind in {"keyword_argument_to_parameter", "mapping_key_keyword_to_parameter"}
            result.append({
                "pattern": "keyword_argument_propagation" if keyword_binding else "method_argument_propagation",
                "callee": edge.get("callee"), "argument_index": edge.get("argument_index"),
                "keyword": edge.get("keyword"),
                "reason": "source-to-sink graph resolves this actual argument to the callee formal",
                "from_fact": fact_name,
                "evidence": {**evidence, "from": source_symbol,
                             "to": edge.get("formal_parameter") or target_access,
                             "callee": edge.get("callee"), "argument_index": edge.get("argument_index"),
                             "keyword": edge.get("keyword"),
                             "resolution": edge.get("resolution")},
            })
        elif kind == "tuple_list_element":
            result.append({"pattern": "tuple_list_element", "tuple_index": edge.get("tuple_index"),
                           "reason": "the source value occupies this statically indexed tuple/list element",
                           "evidence": {**evidence, "from": source_access, "to": target_access,
                                        "tuple_variable": edge.get("tuple_variable"),
                                        "tuple_index": edge.get("tuple_index")}})
        elif kind == "starred_tuple_argument_to_parameter":
            result.append({"pattern": "starred_tuple_argument_propagation",
                           "callee": edge.get("callee"), "formal_parameter": edge.get("formal_parameter"),
                           "reason": "the statically indexed tuple element binds to this formal through *args",
                           "evidence": {**evidence, "from": edge.get("source_symbol") or source_access,
                                        "to": edge.get("formal_parameter") or target_access,
                                        "source_symbol": edge.get("source_symbol"),
                                        "tuple_variable": edge.get("tuple_variable"),
                                        "tuple_index": edge.get("tuple_index"),
                                        "callee": edge.get("callee"),
                                        "formal_parameter": edge.get("formal_parameter"),
                                        "resolution": edge.get("resolution")}})
        elif kind == "dict_literal_key":
            result.append({"pattern": "dict_literal_key", "reason": "source-to-sink graph carries the source through a mapping key",
                           "evidence": {**evidence, "source_symbol": source_access, "target_access_path": target_access}})
        elif kind == "dict_literal_value":
            target = target_access.split("[", 1)[0]
            result.append({"pattern": "dict_literal_value", "reason": "source-to-sink graph stores the source in this mapping entry",
                           "evidence": {**evidence, "source_symbol": source_access, "target": target,
                                        "mapping_key": str(edge.get("mapping_key") or "").strip("'\"")}})
        elif kind == "dict_item_value":
            # Preserve the complete indexed container (for example,
            # ``self.config[section][option]``) so CTPC can match the exact
            # mapping write instead of collapsing it to ``self.config``.
            target = str(edge.get("mapping_variable") or target_access.split("[", 1)[0])
            result.append({"pattern": "dict_item_value", "reason": "source-to-sink graph writes the source into this indexed mapping entry",
                           "evidence": {**evidence, "source_symbol": source_access,
                                        "target": target, "mapping_variable": edge.get("mapping_variable"),
                                        "target_access_path": target_access,
                                        "mapping_key": str(edge.get("mapping_key") or "").strip("'\"")}})
        elif kind == "dict_item_key":
            result.append({"pattern": "dict_item_key", "reason": "source-to-sink graph writes a source-derived key into this mapping",
                           "evidence": {**evidence, "source_symbol": source_access,
                                        "target": edge.get("mapping_variable"),
                                        "mapping_key": str(edge.get("mapping_key") or "").strip("'\"")}})
        elif kind == "assignment":
            if source_access and target_access and source_access != target_access:
                result.append({"pattern": "direct_assignment",
                               "reason": "the source-to-sink graph observes this local alias assignment",
                               "evidence": {**evidence, "from": source_access, "to": target_access}})
        elif kind == "filesystem_path_assignment":
            result.append({
                "pattern": "filesystem_path_assignment",
                "reason": "a Path-typed source parameter is normalized into this assigned path value",
                "evidence": {**evidence, "from": source_access, "to": target_access,
                             "transfer_operator": edge.get("transfer_operator"),
                             "source_annotation": edge.get("source_annotation"),
                             "resolution": edge.get("resolution")},
            })
        elif kind in {"mapping_key_alias", "mapping_value_alias"}:
            fact_name = "mapping_key" if kind == "mapping_key_alias" else "mapping_value"
            result.append({"pattern": kind, "from_fact": fact_name,
                           "reason": "the source-to-sink graph records this typed mapping alias",
                           "evidence": {**evidence, "from": source_access, "to": target_access}})
        elif kind in {"mapping_key_alias", "mapping_value_alias"}:
            fact_name = "mapping_key" if kind == "mapping_key_alias" else "mapping_value"
            result.append({"pattern": kind, "from_fact": fact_name,
                           "reason": "the source-to-sink graph records this typed mapping alias",
                           "evidence": {**evidence, "from": source_access, "to": target_access}})
        elif kind == "assignment":
            if source_access and target_access and source_access != target_access:
                result.append({"pattern": "direct_assignment",
                               "reason": "the source-to-sink graph observes this local alias assignment",
                               "evidence": {**evidence, "from": source_access, "to": target_access}})
        elif kind == "kwargs_mapping_value_to_sink":
            result.append({"pattern": "kwargs_mapping_value_to_sink",
                           "reason": "the source-bearing mapping entry is expanded into the sink call",
                           "evidence": {**evidence, "mapping_variable": edge.get("mapping_variable"),
                                        "mapping_key": str(edge.get("mapping_key") or "").strip("'\""),
                                        "callee": edge.get("callee")}})
        elif kind == "sink_argument" and edge.get("keyword"):
            result.append({"pattern": "keyword_sink_argument", "callee": edge.get("callee"),
                           "keyword": edge.get("keyword"),
                           "reason": "the declared sink consumes this source-reached keyword argument",
                           "evidence": {**evidence, "from": source_access, "keyword": edge.get("keyword"),
                                        "callee": edge.get("callee")}})
        elif kind == "sink_receiver_argument":
            result.append({"pattern": "receiver_sink_argument", "callee": edge.get("callee"),
                           "reason": "the declared sink consumes the source-reached receiver object",
                           "evidence": {**evidence, "receiver": edge.get("receiver") or source_access,
                                        "callee": edge.get("callee"), "argument": "receiver"}})
        elif kind == "sink_receiver_argument":
            result.append({"pattern": "receiver_sink_argument", "callee": edge.get("callee"),
                           "reason": "the declared sink consumes the source-reached receiver object",
                           "evidence": {**evidence, "receiver": edge.get("receiver"),
                                        "callee": edge.get("callee"), "argument": "receiver"}})
        elif kind == "dict_comprehension_key_preserved":
            if edge.get("callee") and isinstance(edge.get("argument_index"), int) and edge.get("argument_index") >= 0:
                result.append({"pattern": "return_fact_from_argument", "callee": edge.get("callee"),
                               "argument_index": edge.get("argument_index"), "from_fact": "mapping_key",
                               "reason": "the returned dict comprehension preserves mapping keys from this formal argument",
                               "evidence": {**evidence, "callsite_file": evidence.get("file"),
                                            "callsite_line": evidence.get("line"),
                                            "callee": edge.get("callee"),
                                            "argument_index": edge.get("argument_index")}})
            else:
                result.append({"pattern": "dict_comprehension_key_preserved",
                               "reason": "the source-to-sink graph preserves the mapping key through this comprehension",
                               "evidence": {**evidence, "from": source_access, "to": target_access}})
        elif kind in {"return_value", "return_sql_structure_value", "call_return_to_assignment",
                      "return_mapping_key_to_assignment", "return_sql_structure_to_assignment"}:
            return_site = edge.get("return_site") or (evidence if kind in {"return_value", "return_sql_structure_value"} else {})
            if kind == "call_return_to_assignment" and return_site.get("source_access"):
                result.append({
                    "pattern": "static_evidence_transfer", "event": "assignment",
                    "operator": "call_return_from_local",
                    "reason": "the returned local value is statically bound to this caller assignment",
                    "from_fact": node_fact_name(source_node), "to_fact": node_fact_name(target_node),
                    "evidence": {**evidence, "from": source_access,
                                 "to": target_access, "source_symbol": source_access,
                                 "target_access_path": target_access, "operator": "call_return_from_local",
                                 "return_site": return_site, "callee": edge.get("callee")},
                })
                continue
            fact_name = "mapping_key" if kind == "return_mapping_key_to_assignment" else (
                "sql_structure_value" if kind in {"return_sql_structure_value", "return_sql_structure_to_assignment"}
                else "tainted_symbol"
            )
            result.append({
                "pattern": "return_fact_from_argument",
                "callee": edge.get("callee"), "argument_index": edge.get("argument_index"),
                "keyword": edge.get("keyword"),
                "from_fact": fact_name,
                "reason": "the source-reachable formal reaches this statically observed return value",
                "evidence": {**return_site, "callsite_file": evidence.get("file"),
                             "callsite_line": evidence.get("line"),
                             "callee": edge.get("callee"),
                             "argument_index": edge.get("argument_index"),
                             "keyword": edge.get("keyword"),
                             "resolution": edge.get("resolution")},
            })
        elif kind == "percent_mapping_key":
            result.append({"pattern": "percent_mapping_key",
                           "reason": "the source-to-sink graph consumes a mapping key in percent formatting",
                           "evidence": {**evidence, "targets": [target_access],
                                        "mapping_variables": edge.get("mapping_variables") or [],
                                        "returned_by": edge.get("returned_by")}})
        elif kind in {
            "tuple_unpack_assignment", "inline_mapping_iteration_value", "inline_mapping_iteration_key",
            "mapping_iteration_value", "mapping_iteration_key", "iterable_item", "iterable_tuple_item",
            "iterable_item_field", "mapping_value_to_container_values", "mapping_value_to_model_field",
            "mapping_entry_unpack", "mapping_entry_copy", "object_field_argument_alias",
            "object_field_return_alias", "generator_yield_value",
            "generator_yield_tuple_item", "generator_yield_mapping_value", "generator_yield_mapping_values",
            "generator_yield_to_assignment", "callback_generator_result_to_assignment",
            "iterable_argument_to_parameter", "callback_argument_to_parameter", "file_content_to_execution",
            "dict_item_read", "dict_item_read_wildcard", "closure_capture",
            "dict_constructor_argument_values",
            "object_field_store", "object_field_load", "constructor_field_to_assignment",
            "attribute_read_assignment",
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
            "call_result_to_assignment", "archive_member_content_read",
        }:
            source_fact = node_fact_name(source_node)
            target_fact = node_fact_name(target_node)
            result.append({
                "pattern": "static_evidence_transfer",
                "event": "sink" if kind == "file_content_to_execution" else (
                    "function_call" if kind in {"iterable_argument_to_parameter", "callback_argument_to_parameter", "closure_capture", "object_field_load", "object_field_receiver_alias",
                                                  "mapping_value_argument_to_parameter", "kwargs_mapping_argument_to_parameter",
                                                  "object_field_argument_alias",
                                                  "kwargs_mapping_key_argument_to_parameter"}
                    else "assignment"
                ),
                "operator": kind,
                "from_fact": source_fact,
                # A change of fact family is allowed only at the exact
                # source-located graph transfer that changes the access-path
                # container (for example, value -> mapping entry).
                "to_fact": target_fact,
                "reason": "this transfer is justified by the concrete source-located AST edges in the sliced path",
                "evidence": {**evidence,
                             "from": edge.get("source_symbol") or source_access,
                             "to": target_access,
                             "operator": kind,
                             "source_symbol": edge.get("source_symbol") or source_access,
                             "target_access_path": target_access,
                             "formal_parameter": edge.get("formal_parameter"),
                             "callee": edge.get("callee"),
                             "callback": edge.get("callback"),
                             "file_path": edge.get("file_path"),
                             "write_line": edge.get("write_line"),
                             "write_code": edge.get("write_code")},
            })
    deduplicated = []
    seen: set[tuple[Any, ...]] = set()
    for item in result:
        evidence = item.get("evidence") or {}
        key = (item.get("pattern"), item.get("callee"), item.get("argument_index"),
               item.get("from_fact"), item.get("operator"), evidence.get("from"), evidence.get("to"),
               evidence.get("file"), evidence.get("line"))
        if key in seen:
            continue
        seen.add(key)
        deduplicated.append(item)
    return deduplicated


def derive_pattern_obligations(evidence: dict[str, Any], repair_kind: str) -> list[dict[str, Any]]:
    """Derive pattern obligations from generic static structures, not an oracle."""

    if repair_kind == "ccec":
        candidates = (evidence.get("local_structure_evidence") or {}).get("connectivity_candidates") or []
        return [{"pattern": "guarded_call_edge", "evidence_kind": item.get("kind")} for item in candidates[:5]]

    structure = evidence.get("local_structure_evidence") or {}
    scoped = structure.get("scoped_function_evidence") or {}
    obligations: list[dict[str, Any]] = []
    graph = evidence.get("static_dataflow_graph") or {}
    if graph.get("path_found"):
        graph_obligations = _path_obligations_from_static_graph(graph)
        if graph_obligations:
            return graph_obligations
    top_kinds = {str(edge.get("kind")) for edge in evidence.get("top_k_edges") or [] if edge.get("kind")}
    source, sink = evidence.get("source") or {}, evidence.get("sink") or {}
    source_names = {str(source.get("symbol") or "")}
    source_names.update(str(name) for name in ((evidence.get("source_forward_slice") or {}).get("reached") or []))
    source_names.discard("")
    for edge in evidence.get("top_k_edges") or []:
        if edge.get("kind") != "method_argument_propagation":
            continue
        actual = str(edge.get("from") or "").strip()
        if not actual or (source_names and actual not in source_names):
            continue
        location = str(edge.get("location") or "")
        file_name, _, line_text = location.rpartition(":")
        try:
            line = int(line_text)
        except ValueError:
            file_name, line = "", 0
        obligations.append({
            "pattern": "keyword_argument_propagation" if edge.get("keyword") else "method_argument_propagation",
            "callee": edge.get("callee"),
            "keyword": edge.get("keyword"),
            "argument_index": edge.get("argument_index"),
            "reason": "source-rooted candidate records this concrete call argument",
            "evidence": {"file": file_name, "line": line, "code": edge.get("evidence"), "from": actual},
        })
    sink_observations = (evidence.get("sink_backward_slice") or {}).get("observations") or []
    sink_functions = {str(item.get("function")) for item in sink_observations if item.get("function")}
    sink_files = {str(item.get("file")) for item in sink_observations if item.get("file")}

    # Find a concrete call binding from the source function into the sink
    # function. This records the actual positional index and resolved formal,
    # instead of asking the LLM to infer an argument index from names alone.
    source_function = next((
        str(item.get("function")) for item in (scoped.get("assignments") or [])
        if item.get("file") == source.get("file")
        and int(item.get("line") or 0) == int(source.get("line") or 0)
        and source_names.intersection(str(name) for name in (item.get("targets") or []))
    ), "")
    function_defs = scoped.get("functions") or []
    for call in scoped.get("calls") or []:
        if call.get("function") != source_function or call.get("file") != source.get("file"):
            continue
        actuals = [str(arg).strip() for arg in (call.get("args") or [])]
        callee = str(call.get("callee") or "").split(".")[-1]
        for index, actual in enumerate(actuals):
            if actual not in source_names:
                continue
            target = next((
                item for item in function_defs
                if item.get("name") == callee
                and (not sink_functions or item.get("name") in sink_functions)
                and (not sink_files or item.get("file") in sink_files)
            ), None)
            params = [str(param) for param in (target or {}).get("args") or []]
            # The AST call arguments exclude the receiver, while a method
            # signature includes ``self``/``cls``. Keep the CTPC argument_index
            # in call-site coordinates and offset only the formal lookup.
            receiver_offset = 1 if "." in str(call.get("callee") or "") and (target or {}).get("owner_class") else 0
            formal_index = index + receiver_offset
            if target is None or formal_index >= len(params):
                continue
            obligations.append({
                "pattern": "method_argument_propagation",
                "callee": callee,
                "argument_index": index,
                "reason": "source-reached actual argument binds to a formal on the sink function path",
                "evidence": {
                    "file": call.get("file"), "line": call.get("line"),
                    "code": call.get("expr"), "caller": source_function,
                    "callee": callee, "from": actual, "to": params[formal_index],
                },
            })

    relevant_dict_literals = []
    for item in scoped.get("dict_literals") or []:
        if sink_functions and item.get("function") not in sink_functions:
            continue
        if sink_files and item.get("file") not in sink_files:
            continue
        values = [str(value).strip() for value in (item.get("values") or [])]
        keys = [str(key).strip() for key in (item.get("keys") or [])]
        relevant_indexes = [index for index, value in enumerate(values) if value in source_names]
        for index in relevant_indexes:
            value = values[index]
            relevant_dict_literals.append(item)
            obligations.append({
                "pattern": "dict_literal_value",
                "reason": "source-reached value is stored in a mapping that flows to the declared sink",
                "evidence": {
                    "file": item.get("file"), "line": item.get("line"),
                    "code": item.get("expr"), "source_symbol": value,
                    "target": (item.get("targets") or ["mapping"])[0],
                    "mapping_key": keys[index].strip("'\"") if index < len(keys) else "",
                },
            })

    sink_expression = str(sink.get("expr") or "")
    for item in relevant_dict_literals:
        target = str((item.get("targets") or [""])[0])
        if not target or not re.search(rf"\*\*\s*{re.escape(target)}\b", sink_expression):
            continue
        for obligation in obligations:
            data = obligation.get("evidence") or {}
            if obligation.get("pattern") != "dict_literal_value" or data.get("target") != target or not data.get("mapping_key"):
                continue
            obligations.append({
                "pattern": "kwargs_mapping_value_to_sink",
                "reason": "the sink expands this source-bearing mapping as keyword arguments",
                "evidence": {
                    "file": sink.get("file"), "line": sink.get("line"), "code": sink_expression,
                    "callee": sink.get("callee"), "mapping_variable": target,
                    "mapping_key": data["mapping_key"], "source_symbol": data["source_symbol"],
                },
            })
            break

    has_endpoint_scope = bool(source.get("file") or sink.get("file"))
    relevant_comprehensions = []
    format_observations = scoped.get("percent_operations") or []
    for item in scoped.get("dict_comprehensions") or []:
        if sink_files and item.get("file") not in sink_files:
            continue
        function = str(item.get("function") or "")
        referenced = bool(function) and any(
            re.search(rf"(?<!\w){re.escape(function)}\s*\(", str(obs.get("expr") or ""))
            for obs in [*sink_observations, *format_observations]
        )
        exact = any(obs.get("file") == item.get("file") and int(obs.get("line") or 0) == int(item.get("line") or 0) for obs in sink_observations)
        if referenced or exact:
            relevant_comprehensions.append(item)
    if not has_endpoint_scope and not relevant_comprehensions:
        # Older evidence packs may not carry endpoint file anchors. Preserve
        # their scoped comprehension obligations until a source/sink slice is
        # available to distinguish unrelated project code.
        relevant_comprehensions = list(scoped.get("dict_comprehensions") or [])

    relevant_key_literals = [
        item for item in scoped.get("dict_literals") or []
        if (not sink_functions or item.get("function") in sink_functions)
        and source_names.intersection(str(key).strip() for key in (item.get("keys") or []))
    ]
    if "dict_literal_key" in top_kinds or relevant_key_literals:
        obligations.append({"pattern": "dict_literal_key", "reason": "tainted expression occurs as a dictionary key"})
    dict_comprehensions = relevant_comprehensions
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
    percent_ops = scoped.get("percent_operations") or []
    relevant_percent = [
        item for item in percent_ops
        if (item.get("file") in {source.get("file"), sink.get("file")})
        or (item.get("function") in {source.get("function"), sink.get("function")})
    ]
    if "percent_mapping_key" in top_kinds or relevant_percent or (not has_endpoint_scope and percent_ops and dict_comprehensions):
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
    if graph and not graph.get("path_found"):
        obligations.append({
            "pattern": "static_dataflow_path_unproven",
            "reason": "the extracted AST transfer graph does not currently connect the declared source and sink; do not synthesize a missing edge without evidence",
            "evidence": {
                "source_node": graph.get("source_node"),
                "sink_node": graph.get("sink_node"),
                "frontier_edges": graph.get("frontier_edges") or [],
                "source_frontier_nodes": graph.get("source_frontier_nodes") or [],
                "sink_frontier_nodes": graph.get("sink_frontier_nodes") or [],
                "near_misses": graph.get("near_misses") or [],
            },
        })
    # Keep distinct source-located occurrences of the same transfer kind.
    seen: set[tuple[Any, ...]] = set()
    result = []
    for item in obligations:
        detail = item.get("evidence") or {}
        key = (item.get("pattern"), detail.get("file"), detail.get("line"),
               item.get("callee"), item.get("argument_index"), item.get("from_fact"), detail.get("mapping_key"))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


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
    verified_finding = has_validated_finding(run_report)
    validation = (run_report.get("trace_quality") or {}).get("endpointValidation") or {}
    trace_feedback = {
        "available": bool(validation), "accepted": validation.get("accepted") is True,
        "expected_source": validation.get("expected_source"),
        "expected_sink": validation.get("expected_sink"),
        "failed_flows": [
            {"finding_index": finding.get("index"),
             "thread_flow_index": flow.get("thread_flow_index"),
             "failures": flow.get("failures"),
             "reported_origin": next((x for x in flow.get("locations", []) if x.get("source_label")),
                                     next(iter(flow.get("locations", [])), None))}
            for finding in validation.get("findings", [])
            for flow in finding.get("thread_flows", []) if not flow.get("accepted")
        ][:10],
    }
    if repair_kind == "ccec":
        diagnostics = _jsonl(report_dir / "lapis-ccec-diagnostics.jsonl")
        materialized = _jsonl(report_dir / "lapis-ccec-materialized-diagnostics.jsonl")
        # Raw totals are telemetry only. Verify actual callsites before
        # using any record as evidence of application or progress.
        checker_matched = int(consumption.get("checkerMatched", 0) or 0)
        materialized_matched = int(consumption.get("materializedMatched", 0) or 0)
        diagnostic_matches = [row for row in diagnostics + materialized if row.get("matched") is True]
        matched_count = max(checker_matched + materialized_matched, len(diagnostic_matches))
        observations = ccec_observations(report_dir, contract or {})
        reliable = observations["application_reliable"]
        contract_materialized = reliable and observations["verified_materialized_edge_count"] > 0
        # A finding from a misapplied or unverified contract cannot establish
        # progress, even when the engine reports no auxiliary match records.
        frontier_advanced = True if reliable and (verified_finding or consumption.get("postCcecSinkReached")) else None
        if not reliable and (matched_count or result == "finding"):
            failure_kind = "unreliable_ccec_application"
        elif verified_finding:
            failure_kind = "complete_trace"
        elif result == "finding":
            failure_kind = "finding_trace_unverified"
        elif not contract_materialized:
            failure_kind = "runtime_not_materialized"
        elif not frontier_advanced:
            failure_kind = "sink_not_reached_after_ccec"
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
            **observations,
            "progress_note": "An unreached sink does not establish whether an individual local repair advanced. Use per-edge records; do not assign aggregate counts to edges.",
            "analyzer_consumption": consumption,
            "trace_validation": trace_feedback,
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
    if verified_finding:
        failure_kind = "complete_trace"
    elif result == "finding":
        failure_kind = "finding_trace_unverified"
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
        "trace_validation": trace_feedback,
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
        + prompt_json(previous, dataset_dir=previous.get("dataset_dir"))
        + "\n```\n\nRuntime feedback from the analyzer:\n```json\n"
        + prompt_json(feedback, dataset_dir=previous.get("dataset_dir"))
        + "\n```\n\nRevision rules:\n"
        + "- Generate only a revised contract from the supplied evidence; Core owns diagnosis, evidence collection and execution.\n"
        + "- Use per_edge_application to distinguish observed, unreliable, not_observed and rejected. A wrong or unverifiable actual callsite invalidates application evidence; do not use that run to claim graph completion. Never allocate aggregate match counts to individual edges.\n"
        + "- Not observed, unknown target entry and an unreached sink are not proof that an edge is wrong. Retain independently supported edges unless exact evidence contradicts them.\n"
        + "- Candidate lists are hypotheses, not mandatory edges. Add a candidate only when its exact receiver, arguments and guards are supported.\n"
        + "- If a structural rejection names target/effect consistency, make `callee`, `target`, and every add_call_edge effect `to` identical before returning the replacement.\n"
        + "- Repair only the first runtime-supported gap; do not add a direct or virtual source-to-sink shortcut.\n"
        + "- Do not use benchmark labels, expected results, hidden oracles, or pre-authored contracts.\n"
        + "- Return one complete replacement JSON object in the original schema.\n"
    )
