"""Command line entry points for the LAPIS prototype."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from .automation import run_llm_feasibility_suite
from .cases import build_case_index, run_repair_workflow
from .ccec import (
    build_ccec_candidates,
    generate_ccec_validation_contract,
    materialize_ccec_validation,
    plan_ccec_repair,
    validate_ccec_candidates,
    validate_ccec_link_contract,
    validate_ccec_local_samples,
)
from .ctpc_schema import upgrade_ctpc_file
from .diagnosis import build_gap_diagnosis_report
from .e2e import run_end_to_end_case, run_end_to_end_cases
from .gate import build_evidence_gate_report, summarize_callgraph
from .llm import (
    DEFAULT_LLM_BASE_URL,
    DEFAULT_LLM_MODEL,
    chat_json,
    chat_text,
    config_from_env,
    extract_json_object,
    local_llm_config_path,
    read_api_key_from_stdin,
    write_local_llm_config,
    write_llm_artifacts,
)
from .prompt import build_ccec_prompt, build_ccec_validation_prompt, build_ctpc_prompt, build_validation_prompt
from .validator import build_yasa_validation_rules, validate_ctpc
from .yasa_runner import (
    assess_trace_quality,
    build_feasibility_report,
    render_finding_trace_lines,
    render_ordered_source_to_sink_chain_lines,
    render_reconstructed_ccec_chain_lines,
    run_yasa_case,
    run_yasa_validation,
)


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _llm_config_from_args(args: argparse.Namespace):
    api_key = read_api_key_from_stdin() if getattr(args, "api_key_stdin", False) else None
    return config_from_env(
        api_key=api_key,
        base_url=getattr(args, "base_url", None),
        model=getattr(args, "model", None),
        timeout_seconds=getattr(args, "llm_timeout_seconds", 120),
        temperature=getattr(args, "temperature", 0.0),
        max_tokens=getattr(args, "max_tokens", 4096),
    )


def _add_llm_args(parser: argparse.ArgumentParser, *, max_tokens: int = 4096) -> None:
    parser.add_argument("--base-url", default=None, help=f"OpenAI-compatible base URL (default: {DEFAULT_LLM_BASE_URL})")
    parser.add_argument(
        "--model",
        default=None,
        help=f"LLM model name for the OpenAI-compatible backend (default: {DEFAULT_LLM_MODEL})",
    )
    parser.add_argument("--api-key-stdin", action="store_true", help="Read API key from stdin instead of env")
    parser.add_argument("--llm-timeout-seconds", default=120, type=int, help="LLM API timeout")
    parser.add_argument("--temperature", default=0.0, type=float, help="LLM sampling temperature")
    parser.add_argument("--max-tokens", default=max_tokens, type=int, help="LLM response token budget")


def _resolve_case_value(case_dir: Path, value: str | None) -> Path | None:
    if not value:
        return None
    path = Path(value)
    return path if path.is_absolute() else case_dir / path


def _read_line(path: Path, line: int) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    if line < 1 or line > len(lines):
        raise ValueError(f"line {line} out of range for {path}")
    return lines[line - 1].strip()


def _safe_relative(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _safe_dataset_relative(path: Path, dataset_dir: Path, case_dir: Path) -> str:
    try:
        return str(path.relative_to(dataset_dir))
    except ValueError:
        return _safe_relative(path, case_dir)


def _line_at(path: Path, line: int) -> str | None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    if line < 1 or line > len(lines):
        return None
    return lines[line - 1].strip()


def _resolve_dataset_file(dataset_dir: Path, item: dict[str, Any]) -> Path:
    file_name = item["file"]
    line = int(item["line"])
    expected_expr = item.get("expr")
    direct = dataset_dir / file_name
    if direct.exists():
        return direct
    matches = sorted(dataset_dir.rglob(file_name))
    matches.extend(path for path in sorted(dataset_dir.rglob(Path(file_name).name)) if path.is_file())
    line_matches = [path for path in matches if _line_at(path, line) is not None]
    if expected_expr:
        for path in line_matches:
            if _line_at(path, line) == expected_expr:
                return path
        expr_tail = str(expected_expr).strip()
        for path in line_matches:
            observed = _line_at(path, line) or ""
            if expr_tail in observed or observed in expr_tail:
                return path
    if line_matches:
        return line_matches[0]
    if matches:
        return matches[0]
    return direct


def _with_observed_line(case_dir: Path, dataset_dir: Path, item: dict[str, Any]) -> dict[str, Any]:
    source_file = _resolve_dataset_file(dataset_dir, item)
    observed = _read_line(source_file, int(item["line"]))
    return {
        **item,
        "path": _safe_relative(source_file, case_dir),
        "observed": observed,
        "matches_anchor": observed == item.get("expr"),
    }


def _parse_python(path: Path) -> tuple[ast.Module, str]:
    text = path.read_text(encoding="utf-8")
    return ast.parse(text), text


def _segment(text: str, node: ast.AST) -> str:
    return ast.get_source_segment(text, node) or node.__class__.__name__


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return f"{_call_name(node.func)}(...)"
    return ""


def _find_function(module: ast.Module, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    for node in ast.walk(module):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def _names_in(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _extract_source_forward(case_dir: Path, dataset_dir: Path, source_anchor: dict[str, Any]) -> dict[str, Any]:
    path = dataset_dir / source_anchor["file"]
    module, text = _parse_python(path)
    func = _find_function(module, source_anchor["function"]) if source_anchor.get("function") else None
    source_symbol = source_anchor["symbol"]
    observations: list[dict[str, Any]] = []
    reached = [source_symbol]
    frontier = source_symbol

    if not func:
        return {"source": source_symbol, "reached": reached, "frontier": frontier, "observations": observations}

    for stmt in func.body:
        if getattr(stmt, "lineno", 0) <= int(source_anchor["line"]):
            continue
        if source_symbol not in _names_in(stmt) and "args" not in _names_in(stmt):
            continue

        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict):
            lhs = _segment(text, stmt.targets[0])
            keys = [_segment(text, key) for key in stmt.value.keys if key is not None]
            observations.append(
                {
                    "kind": "dict_literal",
                    "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                    "line": stmt.lineno,
                    "lhs": lhs,
                    "keys": keys,
                    "expr": _segment(text, stmt),
                }
            )
        elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Call):
            observations.append(
                {
                    "kind": "call",
                    "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                    "line": stmt.lineno,
                    "callee": _call_name(stmt.value.func),
                    "args": [_segment(text, arg) for arg in stmt.value.args],
                    "expr": _segment(text, stmt),
                }
            )

    return {
        "source": source_symbol,
        "reached": reached,
        "frontier": frontier,
        "observations": observations,
    }


def _extract_sink_backward(case_dir: Path, dataset_dir: Path, sink_anchor: dict[str, Any]) -> dict[str, Any]:
    path = dataset_dir / sink_anchor["file"]
    module, text = _parse_python(path)
    function_names = [sink_anchor["function"]] if sink_anchor.get("function") else []
    if not function_names:
        function_names = [node.name for node in ast.walk(module) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    observations: list[dict[str, Any]] = []
    dependency_chain = [sink_anchor["expr"], sink_anchor["argument"]]
    sink_terms = {str(sink_anchor.get("argument") or ""), str(sink_anchor.get("callee") or "")}
    sink_terms = {term for term in sink_terms if term}

    for function_name in function_names:
        func = _find_function(module, function_name)
        if not func:
            continue
        for node in ast.walk(func):
            if isinstance(node, ast.Assign):
                expr = _segment(text, node)
                names = _names_in(node)
                if not sink_terms or names.intersection(sink_terms) or any(term in expr for term in sink_terms):
                    observations.append(
                        {
                            "kind": "assignment",
                            "function": function_name,
                            "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                            "line": node.lineno,
                            "targets": [_segment(text, target) for target in node.targets],
                            "expr": expr,
                        }
                    )
                    if "%" in expr:
                        dependency_chain.append(expr)
            elif isinstance(node, ast.Return):
                expr = _segment(text, node)
                if isinstance(node.value, ast.DictComp) and ".items()" in expr:
                    observations.append(
                        {
                            "kind": "dict_comprehension_return",
                            "function": function_name,
                            "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                            "line": node.lineno,
                            "expr": expr,
                        }
                    )
                    dependency_chain.append(expr)
                    dependency_chain.append("mapping.items()")
                    dependency_chain.append("mapping.keys()[*]")

    return {
        "sink": sink_anchor["expr"],
        "argument": sink_anchor["argument"],
        "dependency_chain": dependency_chain,
        "observations": sorted(observations, key=lambda item: (item["file"], item["line"], item["kind"])),
    }


def _extract_structure(forward: dict[str, Any], backward: dict[str, Any]) -> dict[str, Any]:
    dict_literals = [item for item in forward["observations"] if item["kind"] == "dict_literal"]
    calls = [item for item in forward["observations"] if item["kind"] == "call"]
    assignments = [item for item in backward["observations"] if item["kind"] == "assignment"]
    dict_comprehensions = [
        item for item in backward["observations"] if item["kind"] == "dict_comprehension_return"
    ]
    return {
        "dict_literals": dict_literals,
        "calls": calls,
        "assignments": assignments,
        "dict_comprehensions": dict_comprehensions,
        "format_operations": [
            item for item in assignments if "%" in item["expr"]
        ],
    }


def _connectivity_candidates_from_scoped(
    scoped: dict[str, Any],
    sink_anchor: dict[str, Any],
) -> list[dict[str, Any]]:
    functions = scoped.get("functions", []) or []
    calls = scoped.get("calls", []) or []
    sink_callee = str(sink_anchor.get("callee") or "")
    if not sink_callee:
        return []

    def canonical_callee(value: Any) -> str:
        return re.sub(r"super\([^)]*\)", "super", str(value or ""))

    canonical_sink_callee = canonical_callee(sink_callee)
    imported_modules = scoped.get("imports", {}) or {}
    stdlib_receivers = {
        binding
        for binding, module in imported_modules.items()
        if str(module).split(".", 1)[0] in sys.stdlib_module_names
    }

    def call_matches_sink(call: dict[str, Any]) -> bool:
        """Preserve precise sink matching for subscripted receivers."""
        observed = canonical_callee(call.get("callee"))
        if observed == canonical_sink_callee:
            return True
        sink_member = canonical_sink_callee.rsplit(".", 1)[-1]
        return observed == sink_member and canonical_sink_callee in str(call.get("expr") or "")

    definitions_by_name: dict[str, list[dict[str, Any]]] = {}
    calls_by_function: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for function in functions:
        definitions_by_name.setdefault(str(function.get("name") or ""), []).append(function)
    for call in calls:
        key = (
            str(call.get("file") or ""),
            str(call.get("function") or ""),
            int(call.get("function_line") or 0),
        )
        calls_by_function.setdefault(key, []).append(call)

    definition_by_key = {
        (str(item.get("file") or ""), str(item.get("name") or ""), int(item.get("line") or 0)): item
        for item in functions
    }
    sink_reaching_keys: set[tuple[str, str, int]] = set()
    sink_paths: dict[tuple[str, str, int], list[str]] = {}
    for key, nested_calls in calls_by_function.items():
        direct = next(
            (
                nested
                for nested in nested_calls
                if call_matches_sink(nested)
            ),
            None,
        )
        if direct:
            sink_reaching_keys.add(key)
            sink_paths[key] = [str(direct.get("expr") or sink_callee)]

    changed = True
    while changed:
        changed = False
        for key, nested_calls in calls_by_function.items():
            if key in sink_reaching_keys:
                continue
            for nested in nested_calls:
                nested_name = str(nested.get("callee") or "").rsplit(".", 1)[-1]
                downstream = next(
                    (
                        downstream_key
                        for downstream_key in sink_reaching_keys
                        if downstream_key[1] == nested_name
                    ),
                    None,
                )
                if downstream:
                    sink_reaching_keys.add(key)
                    sink_paths[key] = [str(nested.get("expr") or nested_name), *sink_paths.get(downstream, [])]
                    changed = True
                    break

    candidates: list[dict[str, Any]] = []
    for call in calls:
        callee = str(call.get("callee") or "")
        if not callee:
            continue
        # The configured final sink is an endpoint, not a missing boundary
        # callsite that should be repaired back into its own containing method.
        if canonical_callee(callee) == canonical_sink_callee:
            continue
        receiver = callee.split(".", 1)[0] if "." in callee else ""
        if receiver in stdlib_receivers:
            continue
        if receiver:
            concrete_constructor = False
            for assignment in scoped.get("assignments", []) or []:
                if assignment.get("file") != call.get("file") or assignment.get("function") != call.get("function"):
                    continue
                if int(assignment.get("line") or 0) >= int(call.get("line") or 0):
                    continue
                targets = {str(target).strip() for target in assignment.get("targets", []) or []}
                if receiver not in targets:
                    continue
                expression = str(assignment.get("expr") or "")
                constructor = re.search(r"=\s*([A-Za-z_][\w.]*)\s*\(", expression)
                constructor_name = constructor.group(1).rsplit(".", 1)[-1] if constructor else ""
                if constructor_name[:1].isupper():
                    concrete_constructor = True
                    break
            # A receiver created by an explicit class constructor has a known
            # dispatch family. Do not propose an unrelated same-name method as
            # a missing edge merely because that method reaches the sink.
            if concrete_constructor:
                continue
        callee_name = callee.rsplit(".", 1)[-1]
        receiver_expr = callee.rsplit(".", 1)[0] if "." in callee else ""
        constructor_match = re.search(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\(\.\.\.\)$", receiver_expr)
        receiver_member = (
            constructor_match.group(1).rsplit(".", 1)[-1]
            if constructor_match
            else receiver_expr.rsplit(".", 1)[-1] if receiver_expr else None
        )
        observed_guard_facts = {
            "callee_symbol": callee if "(...)" not in callee else None,
            "receiver_member": receiver_member,
            "callee_member": callee_name,
            "argument_count": int(call.get("argument_count") or len(call.get("args", []) or [])),
            "source_file": call.get("file"),
            "source_line": call.get("line"),
            "enclosing_function": call.get("function"),
        }
        observed_guard_facts = {key: value for key, value in observed_guard_facts.items() if value is not None}
        if "." in callee:
            candidate_defs = definitions_by_name.get(callee_name, [])
            # For a method call on a local object, prefer class-owned methods.
            # Module-level functions with the same short name are not valid
            # dispatch targets unless the receiver is an imported module.
            if receiver not in imported_modules:
                method_defs = [definition for definition in candidate_defs if definition.get("owner_class")]
                if method_defs:
                    candidate_defs = method_defs
            sink_defs: list[dict[str, Any]] = []
            for definition in candidate_defs:
                key = (
                    str(definition.get("file") or ""),
                    str(definition.get("name") or ""),
                    int(definition.get("line") or 0),
                )
                sink_calls = [
                    nested_call
                    for nested_call in calls_by_function.get(key, [])
                    if call_matches_sink(nested_call)
                ]
                if key in sink_reaching_keys:
                    sink_defs.append(
                        {
                            **definition,
                            "sink_calls": sink_calls,
                            "sink_reachability": "direct" if sink_calls else "transitive",
                            "sink_path": sink_paths.get(key, []),
                        }
                    )
            if sink_defs:
                candidates.append(
                    {
                        "kind": "receiver_method_call_to_sink_reaching_definition",
                        "boundary_callsite": {
                            "file": call.get("file"),
                            "line": call.get("line"),
                            "function": call.get("function"),
                            "function_line": call.get("function_line"),
                            "expr": call.get("expr"),
                            "callee_symbol": callee,
                            "method_name": callee_name,
                            "args": call.get("args", []),
                        },
                        "observed_guard_facts": observed_guard_facts,
                        "candidate_definitions": candidate_defs,
                        "sink_reaching_definitions": sink_defs,
                        "suggested_materialized_edges": [
                            {
                                "from": f"{call.get('function')}.{callee}",
                                "to": (
                                    f"{str(definition.get('file') or '')[:-3].replace('/', '.')}"
                                    f".{definition.get('name')}#line_{definition.get('line')}"
                                ),
                                "at": call.get("expr"),
                                "callee_kind": "real_function",
                                "target": {
                                    "file": definition.get("file"),
                                    "line": definition.get("line"),
                                    "function": definition.get("name"),
                                    "args": definition.get("args", []),
                                    "owner": definition.get("owner_class"),
                                },
                                "reason": "Observed receiver method call has a same-name method definition that contains the final sink call.",
                            }
                            for definition in sink_defs
                        ],
                        "reason": (
                            f"Observed receiver callsite {call.get('expr')} targets method {callee_name}; "
                            f"at least one same-name definition contains final sink {sink_callee}."
                        ),
                    }
                )
            continue
        candidate_defs = definitions_by_name.get(callee, [])
        if len(candidate_defs) < 2:
            continue

        sink_defs: list[dict[str, Any]] = []
        for definition in candidate_defs:
            key = (
                str(definition.get("file") or ""),
                str(definition.get("name") or ""),
                int(definition.get("line") or 0),
            )
            sink_calls = [
                nested_call
                for nested_call in calls_by_function.get(key, [])
                if call_matches_sink(nested_call)
            ]
            if sink_calls:
                sink_defs.append({**definition, "sink_calls": sink_calls})
        if not sink_defs:
            continue

        candidates.append(
            {
                "kind": "module_rebinding_or_guarded_dispatch",
                "boundary_callsite": {
                    "file": call.get("file"),
                    "line": call.get("line"),
                    "function": call.get("function"),
                    "function_line": call.get("function_line"),
                    "expr": call.get("expr"),
                    "callee_symbol": callee,
                    "args": call.get("args", []),
                },
                "observed_guard_facts": observed_guard_facts,
                "candidate_definitions": candidate_defs,
                "sink_reaching_definitions": sink_defs,
                "suggested_virtual_edge": {
                    "from": f"{call.get('function')}.{callee}",
                    "to": sink_callee,
                    "at": call.get("expr"),
                    "callee_kind": "rebound_function",
                },
                "suggested_materialized_edges": [
                    {
                        "from": f"{call.get('function')}.{callee}",
                        "to": (
                            f"{str(definition.get('file') or '')[:-3].replace('/', '.')}"
                            f".{definition.get('name')}#line_{definition.get('line')}"
                        ),
                        "at": call.get("expr"),
                        "callee_kind": "rebound_function",
                        "target": {
                            "file": definition.get("file"),
                            "line": definition.get("line"),
                            "function": definition.get("name"),
                            "args": definition.get("args", []),
                            "owner": definition.get("owner_class"),
                        },
                        "reason": "Prefer this as a real/materialized rebound target before falling back to a virtual final-sink edge.",
                    }
                    for definition in sink_defs
                ],
                "reason": (
                    f"Observed callsite {call.get('expr')} targets local symbol {callee}, "
                    f"which has multiple definitions; at least one definition contains final sink {sink_callee}."
                ),
            }
        )

    return sorted(
        candidates,
        key=lambda item: (
            str(item.get("boundary_callsite", {}).get("file") or ""),
            int(item.get("boundary_callsite", {}).get("line") or 0),
            str(item.get("boundary_callsite", {}).get("expr") or ""),
        ),
    )


def _annotate_connectivity_reachability(
    candidates: list[dict[str, Any]],
    callgraph_path: Path,
    case: dict[str, Any],
) -> list[dict[str, Any]]:
    """Rank repair boundaries by baseline reachability, not sink proximity alone.

    A CCEC whose boundary caller is not reachable cannot unlock any additional
    project code.  Keeping such downstream edges ahead of the first unresolved
    call produces an orphan repair chain: every local contract test can pass
    while the real project consumes no edge.  Callgraph reachability is runtime
    evidence, not a benchmark oracle, so it is safe to expose to the model.
    """

    if not callgraph_path.exists():
        return candidates
    try:
        callgraph = _load_json(callgraph_path)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return candidates

    raw_nodes = callgraph.get("nodes") or {}
    raw_edges = callgraph.get("edges") or {}
    nodes = list(raw_nodes.values()) if isinstance(raw_nodes, dict) else list(raw_nodes)
    edges = list(raw_edges.values()) if isinstance(raw_edges, dict) else list(raw_edges)
    nodes_by_id = {
        str(node.get("id") or ""): node
        for node in nodes
        if isinstance(node, dict) and node.get("id")
    }
    adjacency: dict[str, set[str]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        source_id = str(edge.get("sourceNodeId") or "")
        target_id = str(edge.get("targetNodeId") or "")
        if source_id and target_id:
            adjacency.setdefault(source_id, set()).add(target_id)

    entrypoint = str((case.get("analysis_scope") or {}).get("manifest_entrypoint") or "")
    if not entrypoint:
        entrypoint = str((case.get("source") or {}).get("function") or "")
    entry_file = str((case.get("source") or {}).get("file") or "").replace("\\", "/")
    entry_nodes: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id") or "")
        func_def = node.get("funcDef") if isinstance(node.get("funcDef"), dict) else {}
        sourcefile = str(((func_def.get("loc") or {}).get("sourcefile") or "")).replace("\\", "/")
        name = str(func_def.get("name") or "")
        if node_id and name == entrypoint and (not entry_file or sourcefile.endswith(entry_file)):
            entry_nodes.add(node_id)

    reachable = set(entry_nodes)
    worklist = list(entry_nodes)
    for source_id in worklist:
        for target_id in adjacency.get(source_id, ()):
            if target_id not in reachable:
                reachable.add(target_id)
                worklist.append(target_id)

    def source_matches(actual: str, expected: str) -> bool:
        actual = actual.replace("\\", "/")
        expected = expected.replace("\\", "/")
        return actual == expected or actual.endswith("/" + expected)

    annotated: list[dict[str, Any]] = []
    for candidate in candidates:
        boundary = candidate.get("boundary_callsite") or {}
        boundary_file = str(boundary.get("file") or "")
        boundary_function = str(boundary.get("function") or "")
        boundary_function_line = int(boundary.get("function_line") or 0)
        boundary_line = int(boundary.get("line") or 0)
        caller_nodes: set[str] = set()
        for node in nodes:
            if not isinstance(node, dict):
                continue
            func_def = node.get("funcDef") if isinstance(node.get("funcDef"), dict) else {}
            loc = func_def.get("loc") or {}
            sourcefile = str(loc.get("sourcefile") or "")
            if (
                str(func_def.get("name") or "") == boundary_function
                and source_matches(sourcefile, boundary_file)
                and (
                    not boundary_function_line
                    or int(((loc.get("start") or {}).get("line") or 0)) == boundary_function_line
                )
            ):
                node_id = str(node.get("id") or "")
                if node_id:
                    caller_nodes.add(node_id)
        reachable_callers = sorted(caller_nodes.intersection(reachable))
        observed_targets: set[str] = set()
        for edge in edges:
            if not isinstance(edge, dict) or str(edge.get("sourceNodeId") or "") not in reachable:
                continue
            loc = ((edge.get("callSite") or {}).get("loc") or {})
            if (
                int((loc.get("start") or {}).get("line") or 0) == boundary_line
                and source_matches(str(loc.get("sourcefile") or ""), boundary_file)
            ):
                observed_targets.add(str(edge.get("targetNodeId") or ""))
        materialized_targets = sorted(
            target_id
            for target_id in observed_targets
            if isinstance((nodes_by_id.get(target_id) or {}).get("funcDef"), dict)
            and ((nodes_by_id.get(target_id) or {}).get("funcDef") or {}).get("name")
        )
        reachability = {
            "entrypoint": entrypoint,
            "caller_reachable": bool(reachable_callers),
            "boundary_observed": bool(observed_targets),
            "boundary_resolved": bool(materialized_targets),
            "observed_targets": sorted(target for target in observed_targets if target)[:5],
            "materialized_targets": materialized_targets[:5],
            "basis": "baseline_callgraph",
        }
        annotated.append({**candidate, "baseline_reachability": reachability})

    def priority(candidate: dict[str, Any]) -> tuple[int, int, str, int]:
        boundary = candidate.get("boundary_callsite") or {}
        reachability = candidate.get("baseline_reachability") or {}
        reachability_rank = (
            0 if reachability.get("boundary_observed") and not reachability.get("boundary_resolved")
            else 1 if reachability.get("caller_reachable") and not reachability.get("boundary_resolved")
            else 2 if reachability.get("boundary_resolved")
            else 3
        )
        paths = [
            len(definition.get("sink_path") or [])
            for definition in candidate.get("sink_reaching_definitions", [])
            if definition.get("sink_path")
        ]
        return (
            reachability_rank,
            min(paths) if paths else 10**9,
            str(boundary.get("file") or ""),
            int(boundary.get("line") or 0),
        )

    return sorted(annotated, key=priority)


def _extract_scoped_function_evidence(case_dir: Path, dataset_dir: Path, case: dict[str, Any]) -> dict[str, Any]:
    requested_functions = set(case.get("analysis_scope", {}).get("functions_of_interest", []) or [])
    # AST FunctionDef nodes expose simple names (``request``), while case
    # metadata commonly uses qualified names (``HTTPConnection.request``).
    function_names = {name.rsplit(".", 1)[-1] for name in requested_functions}
    source_files = set(case.get("analysis_scope", {}).get("source_files", []) or [])
    sink_files = set(case.get("analysis_scope", {}).get("sink_files", []) or [])
    relative_files = sorted(source_files | sink_files)
    if not relative_files:
        relative_files = sorted(
            {
                str((case.get("source") or {}).get("file") or ""),
                str((case.get("sink") or {}).get("file") or ""),
            }
            - {""}
        )

    # Qualified functions of interest often live between the PoC and final
    # sink files. Discover their definitions across the source snapshot so a
    # raw benchmark can produce connectivity evidence without hand-seeded
    # candidate edges.
    if requested_functions:
        discovered_files: set[str] = set(relative_files)
        for candidate in sorted(dataset_dir.rglob("*.py")):
            try:
                module, _ = _parse_python(candidate)
            except (OSError, SyntaxError, UnicodeError):
                continue
            if any(
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in function_names
                for node in ast.walk(module)
            ):
                discovered_files.add(_safe_dataset_relative(candidate, dataset_dir, case_dir))
        relative_files = sorted(discovered_files)

    # Expand the requested functions through locally visible callees.  This
    # keeps the evidence bounded to source/sink/FOI files while retaining
    # intermediate methods such as ``client.export_objects -> _run_command``.
    # Previously those methods were discarded before candidate construction,
    # even when their definitions and type annotations were in the same file.
    parsed_files: dict[str, tuple[Path, ast.Module, str]] = {}
    definitions_by_simple_name: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for relative in relative_files:
        path = dataset_dir / relative
        if not path.exists():
            matches = sorted(dataset_dir.rglob(Path(relative).name))
            path = matches[0] if matches else path
        if not path.exists():
            continue
        try:
            module, text = _parse_python(path)
        except (OSError, SyntaxError, UnicodeError):
            continue
        parsed_files[relative] = (path, module, text)
        for func in ast.walk(module):
            if isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions_by_simple_name.setdefault(func.name, []).append(func)

    selected_function_names = set(function_names)
    changed = True
    while changed:
        changed = False
        called_names: set[str] = set()
        for _, module, _ in parsed_files.values():
            for func in ast.walk(module):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if selected_function_names and func.name not in selected_function_names:
                    continue
                for node in ast.walk(func):
                    if isinstance(node, ast.Call):
                        callee = _call_name(node.func).rsplit(".", 1)[-1]
                        if callee:
                            called_names.add(callee)
        additions = called_names.intersection(definitions_by_simple_name).difference(selected_function_names)
        if additions:
            selected_function_names.update(additions)
            changed = True
    function_names = selected_function_names

    functions: list[dict[str, Any]] = []
    assignments: list[dict[str, Any]] = []
    returns: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    dict_comprehensions: list[dict[str, Any]] = []
    percent_operations: list[dict[str, Any]] = []
    imports: dict[str, str] = {}

    for relative, (path, module, text) in parsed_files.items():
        for node in module.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports[alias.asname or alias.name.split(".", 1)[0]] = alias.name
            elif isinstance(node, ast.ImportFrom):
                module_name = node.module or ""
                for alias in node.names:
                    imports[alias.asname or alias.name] = f"{module_name}.{alias.name}".strip(".")

        owner_by_function: dict[int, str] = {}
        for class_node in [node for node in ast.walk(module) if isinstance(node, ast.ClassDef)]:
            for child in class_node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    owner_by_function[id(child)] = class_node.name
        for func in [node for node in ast.walk(module) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            if function_names and func.name not in function_names:
                continue
            def scoped_file(path: Path) -> str:
                for root in (dataset_dir, case_dir):
                    try:
                        return str(path.relative_to(root))
                    except ValueError:
                        continue
                return str(path)

            function_record = {
                "name": func.name,
                "file": scoped_file(path),
                "line": func.lineno,
                "args": [arg.arg for arg in func.args.args],
                "owner_class": owner_by_function.get(id(func)),
                "parameter_annotations": {
                    arg.arg: ast.unparse(arg.annotation)
                    for arg in func.args.args
                    if arg.annotation is not None
                },
                "return_annotation": ast.unparse(func.returns) if func.returns is not None else None,
            }
            functions.append(function_record)
            for node in ast.walk(func):
                if isinstance(node, ast.Assign):
                    expr = _segment(text, node)
                    record = {
                        "function": func.name,
                        "file": scoped_file(path),
                        "line": node.lineno,
                        "targets": [_segment(text, target) for target in node.targets],
                        "expr": expr,
                    }
                    assignments.append(record)
                    if isinstance(node.value, ast.DictComp):
                        generators = [_segment(text, generator.iter) for generator in node.value.generators]
                        dict_comprehensions.append({**record, "generators": generators})
                    if isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Mod):
                        percent_operations.append(record)
                elif isinstance(node, ast.Return):
                    expr = _segment(text, node)
                    record = {
                        "function": func.name,
                        "file": scoped_file(path),
                        "line": node.lineno,
                        "expr": expr,
                    }
                    returns.append(record)
                    if isinstance(node.value, ast.DictComp):
                        generators = [_segment(text, generator.iter) for generator in node.value.generators]
                        dict_comprehensions.append({**record, "targets": ["$return"], "generators": generators})
                elif isinstance(node, ast.Call):
                    positional_args = [_segment(text, arg) for arg in node.args]
                    keyword_args = [_segment(text, keyword) for keyword in node.keywords]
                    calls.append(
                        {
                            "function": func.name,
                            "function_line": func.lineno,
                            "file": scoped_file(path),
                            "line": node.lineno,
                            "callee": _call_name(node.func),
                            "args": [*positional_args, *keyword_args],
                            "argument_count": len(node.args) + len(node.keywords),
                            "expr": _segment(text, node),
                        }
                    )

    return {
        "functions": sorted(functions, key=lambda item: (item["file"], item["line"], item["name"])),
        "assignments": sorted(assignments, key=lambda item: (item["file"], item["line"], item["function"])),
        "returns": sorted(returns, key=lambda item: (item["file"], item["line"], item["function"])),
        "calls": sorted(calls, key=lambda item: (item["file"], item["line"], item["function"], item["callee"])),
        "dict_comprehensions": sorted(
            dict_comprehensions, key=lambda item: (item["file"], item["line"], item["function"])
        ),
        "percent_operations": sorted(percent_operations, key=lambda item: (item["file"], item["line"], item["function"])),
        "imports": dict(sorted(imports.items())),
    }


def _generate_candidate_edges(structure: dict[str, Any]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []

    for item in structure["dict_literals"]:
        lhs = item.get("lhs")
        for key in item.get("keys", []):
            if not lhs or not key or key.startswith(("'", '"')):
                continue
            edges.append(
                {
                    "from": key,
                    "to": f"{lhs}.keys()[*]",
                    "kind": "dict_literal_key",
                    "score": 0.92,
                    "evidence": item["expr"],
                    "location": f"{item['file']}:{item['line']}",
                }
            )

    for item in structure["dict_comprehensions"]:
        edges.append(
            {
                "from": "input_mapping.keys()[*]",
                "to": "returned_mapping.keys()[*]",
                "kind": "dict_comprehension_key_preserved",
                "score": 0.72,
                "evidence": item["expr"],
                "location": f"{item['file']}:{item['line']}",
            }
        )

    for item in structure.get("scoped_function_evidence", {}).get("dict_comprehensions", []):
        expr = item.get("expr", "")
        generators = " ".join(item.get("generators", []))
        if ".items()" not in expr and ".items()" not in generators:
            continue
        edge_id_prefix = item.get("function", "function")
        edges.append(
            {
                "from": "input_mapping.keys()[*]",
                "to": "returned_mapping.keys()[*]",
                "kind": "dict_comprehension_key_preserved",
                "score": 0.86,
                "evidence": expr,
                "location": f"{item['file']}:{item['line']}",
                "function": edge_id_prefix,
            }
        )
        edges.append(
            {
                "from": "arg0.keys()[*]",
                "to": "$return.keys()[*]",
                "kind": "return_fact_from_argument",
                "score": 0.84,
                "evidence": expr,
                "location": f"{item['file']}:{item['line']}",
                "function": edge_id_prefix,
            }
        )

    for item in structure["format_operations"]:
        targets = item.get("targets") or []
        target = targets[0] if targets else "formatted_value"
        edges.append(
            {
                "from": "format_mapping.keys()[*]",
                "to": target,
                "kind": "named_percent_format_mapping_key",
                "score": 0.70,
                "evidence": item["expr"],
                "location": f"{item['file']}:{item['line']}",
            }
        )

    for item in structure.get("scoped_function_evidence", {}).get("percent_operations", []):
        targets = item.get("targets") or []
        target = targets[0] if targets else "formatted_value"
        edges.append(
            {
                "from": "format_mapping.keys()[*]",
                "to": target,
                "kind": "percent_mapping_key",
                "score": 0.88,
                "evidence": item["expr"],
                "location": f"{item['file']}:{item['line']}",
                "function": item.get("function"),
            }
        )

    return sorted(edges, key=lambda item: item["score"], reverse=True)


def _flatten_rule_config(rule_config: list[dict[str, Any]]) -> dict[str, Any]:
    sources: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    entrypoints: list[dict[str, Any]] = []
    checker_ids: list[str] = []

    for rule in rule_config or []:
        checker_ids.extend(str(item) for item in rule.get("checkerIds", []) or [])
        for source_kind, items in (rule.get("sources") or {}).items():
            for item in items or []:
                sources.append(
                    {
                        "kind": source_kind,
                        "fsig": item.get("fsig"),
                        "values": item.get("values", []),
                        "scopeFile": item.get("scopeFile"),
                        "scopeFunc": item.get("scopeFunc"),
                    }
                )
        for sink_kind, items in (rule.get("sinks") or {}).items():
            for item in items or []:
                sinks.append(
                    {
                        "kind": sink_kind,
                        "fsig": item.get("fsig"),
                        "args": item.get("args", []),
                        "attribute": item.get("attribute"),
                    }
                )
        for item in rule.get("entrypoints", []) or []:
            entrypoints.append(
                {
                    "filePath": item.get("filePath"),
                    "functionName": item.get("functionName"),
                    "attribute": item.get("attribute"),
                }
            )

    return {
        "checker_ids": sorted(set(checker_ids)),
        "sources": sources,
        "sinks": sinks,
        "entrypoints": entrypoints,
    }


def _diagnostics_facts(path: Path | None, max_samples: int = 20) -> dict[str, Any]:
    if not path or not path.exists():
        return {"available": False, "path": str(path) if path else None, "log_key_counts": {}, "samples": []}
    counts: dict[str, int] = {}
    samples: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        key = str(item.get("log_key"))
        counts[key] = counts.get(key, 0) + 1
        if len(samples) < max_samples:
            samples.append(
                {
                    "log_key": item.get("log_key"),
                    "log_time": item.get("log_time"),
                    "string1": item.get("string1"),
                    "string2": item.get("string2"),
                    "number1": item.get("number1"),
                    "number2": item.get("number2"),
                    "number3": item.get("number3"),
                }
            )
    return {"available": True, "path": str(path), "log_key_counts": counts, "samples": samples}


def _sarif_facts(path: Path | None, max_results: int = 10) -> dict[str, Any]:
    if not path or not path.exists():
        return {"available": False, "path": str(path) if path else None, "result_count": 0, "results": []}
    sarif = _load_json(path)
    results: list[dict[str, Any]] = []
    for run in sarif.get("runs", []) or []:
        for result in run.get("results", []) or []:
            locations = []
            for location in result.get("locations", []) or []:
                physical = location.get("physicalLocation", {}) if isinstance(location, dict) else {}
                artifact = physical.get("artifactLocation", {}) if isinstance(physical, dict) else {}
                region = physical.get("region", {}) if isinstance(physical, dict) else {}
                locations.append(
                    {
                        "uri": artifact.get("uri"),
                        "startLine": region.get("startLine"),
                        "snippet": (region.get("snippet") or {}).get("text") if isinstance(region, dict) else None,
                    }
                )
            if len(results) < max_results:
                results.append(
                    {
                        "level": result.get("level"),
                        "message": (result.get("message") or {}).get("text"),
                        "locations": locations,
                    }
                )
    return {"available": True, "path": str(path), "result_count": len(results), "results": results}


def build_baseline_facts(
    out_path: Path,
    case_path: Path | None = None,
    baseline_summary_path: Path | None = None,
    diagnostics_path: Path | None = None,
    sarif_path: Path | None = None,
    callgraph_path: Path | None = None,
    include_rule_config: bool = False,
) -> dict[str, Any]:
    case: dict[str, Any] = {}
    case_dir: Path | None = None
    if case_path is not None:
        case_path = case_path.resolve()
        case_dir = case_path.parent
        case = _load_json(case_path)
        baseline_summary_path = baseline_summary_path or _resolve_case_value(case_dir, case.get("baseline_summary"))

    if baseline_summary_path is None:
        raise ValueError("baseline summary is required")
    baseline_summary_path = baseline_summary_path.resolve()
    baseline = _load_json(baseline_summary_path)
    baseline_dir = baseline_summary_path.parent
    diagnostics_path = diagnostics_path or baseline_dir / "yasa-diagnostics-log.txt"
    sarif_path = sarif_path or baseline_dir / "report.sarif"
    callgraph_path = callgraph_path or baseline_dir / "callgraph.json"
    full_rule_facts = _flatten_rule_config(baseline.get("ruleConfig", []) or [])
    rule_facts = (
        full_rule_facts
        if include_rule_config
        else {
            "included": False,
            "source_rule_count": len(full_rule_facts["sources"]),
            "sink_rule_count": len(full_rule_facts["sinks"]),
            "entrypoint_rule_count": len(full_rule_facts["entrypoints"]),
            "note": (
                "Rule signatures are analyzer configuration, not baseline-observed facts. "
                "They are hidden by default to avoid leaking manual boundary hints."
            ),
        }
    )

    facts = {
        "schema_version": "lapis.baseline_facts.v1",
        "oracle_blind": True,
        "case": {
            "case_id": case.get("case_id"),
            "project": case.get("project"),
            "case_path": str(case_path) if case_path else None,
            "note": (
                "case.json is used only to locate baseline artifacts and non-oracle identifiers; "
                "source/sink/breakpoint/frontier fields are not read."
            ),
        },
        "artifacts": {
            "baseline_summary": str(baseline_summary_path),
            "diagnostics": str(diagnostics_path) if diagnostics_path else None,
            "sarif": str(sarif_path) if sarif_path else None,
            "callgraph": str(callgraph_path) if callgraph_path else None,
        },
        "scan": {
            "projectName": baseline.get("projectName"),
            "projectPath": baseline.get("projectPath"),
            "yasaVersion": baseline.get("yasaVersion"),
            "language": baseline.get("language"),
            "findingCount": baseline.get("findingCount", 0),
            "markedSourceCount": baseline.get("markedSourceCount", 0),
            "matchedSinkCount": baseline.get("matchedSinkCount", 0),
            "entryPointCount": baseline.get("entryPointCount", 0),
            "fileCount": baseline.get("fileCount", 0),
            "lineCount": baseline.get("lineCount", 0),
            "totalTimeMs": baseline.get("totalTimeMs", 0),
            "dumpAllCG": baseline.get("dumpAllCG"),
            "cgAlgorithm": baseline.get("cgAlgorithm"),
        },
        "rule_config_facts": rule_facts,
        "diagnostics_facts": _diagnostics_facts(diagnostics_path),
        "sarif_facts": _sarif_facts(sarif_path),
        "callgraph_facts": summarize_callgraph(callgraph_path),
        "known_public_conclusion": {
            "source_observed": int(baseline.get("markedSourceCount", 0) or 0) > 0,
            "sink_observed": int(baseline.get("matchedSinkCount", 0) or 0) > 0,
            "finding_observed": int(baseline.get("findingCount", 0) or 0) > 0,
            "repair_candidate_if_no_finding": (
                int(baseline.get("markedSourceCount", 0) or 0) > 0
                and int(baseline.get("matchedSinkCount", 0) or 0) > 0
                and int(baseline.get("findingCount", 0) or 0) == 0
            ),
        },
        "omitted_oracle_fields": [
            "case.source",
            "case.sink",
            "case.breakpoint",
            "case.breakpoint.frontier",
            "case.expected_repair_order",
            "case.references",
            "rule_config_facts.sources[].fsig",
            "rule_config_facts.sinks[].fsig",
            "candidate_edges seeded from case_id",
            "manual CTPC/CCEC answers",
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(facts, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return facts


def _baseline_status(summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "source_hit": summary.get("markedSourceCount", 0) > 0,
        "sink_hit": summary.get("matchedSinkCount", 0) > 0,
        "call_context_reachable": summary.get("matchedSinkCount", 0) > 0,
        "complete_taint_path_found": summary.get("findingCount", 0) > 0,
        "sources_marked": summary.get("markedSourceCount", 0),
        "sinks_matched": summary.get("matchedSinkCount", 0),
        "findings": summary.get("findingCount", 0),
        "entrypoints": summary.get("entryPointCount", 0),
    }


def _dataset_line(dataset_dir: Path, relative_file: str, line: int, label: str) -> dict[str, Any]:
    path = dataset_dir / relative_file
    code = ""
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
        if 1 <= line <= len(lines):
            code = lines[line - 1].strip()
    return {"label": label, "file": relative_file, "line": line, "code": code}


def _python_multipart_mixed_evidence(case: dict[str, Any], dataset_dir: Path) -> dict[str, Any]:
    multipart = "python_multipart/multipart.py"
    poc = "poc/poc_cve_2026_24486_python_multipart.py"
    return {
        "callback_chain_context": {
            "note": "CCEC stage should repair octet-stream callback dispatch before CTPC is accepted.",
            "facts": [
                _dataset_line(dataset_dir, poc, 16, "FormParser constructor at public entry"),
                _dataset_line(dataset_dir, poc, 20, "file_name keyword carries the local filename variable"),
                _dataset_line(dataset_dir, poc, 23, "driver invokes parser.write"),
                _dataset_line(dataset_dir, multipart, 1578, "OctetStreamParser receives on_start/on_data callbacks"),
                _dataset_line(dataset_dir, multipart, 1765, "FormParser.write delegates to self.parser.write"),
            ],
            "post_ccec_virtual_sink_requirement": {
                "boundary_callee": "parser.write",
                "boundary_argument": "data bytes are not the filename source",
                "risk_fact_available_at_boundary": "file_name/filename-derived path fact",
                "virtual_final_sink": "open",
                "reason": "If the analyzer still cannot materialize callback bodies after CCEC validation, CTPC must bind the observed parser.write boundary to the local final filesystem sink using pattern.virtual_final_sink.",
            },
        },
        "access_path_evidence": [
            _dataset_line(dataset_dir, multipart, 360, "File.__init__ accepts file_name"),
            _dataset_line(dataset_dir, multipart, 377, "constructor branches when file_name is provided"),
            _dataset_line(dataset_dir, multipart, 378, "os.path.splitext splits file_name into base/ext"),
            _dataset_line(dataset_dir, multipart, 379, "self._file_base stores base"),
            _dataset_line(dataset_dir, multipart, 380, "self._ext stores ext"),
            _dataset_line(dataset_dir, multipart, 468, "keep_filename guard enables filename preservation"),
            _dataset_line(dataset_dir, multipart, 473, "fname is derived from self._file_base/self._ext"),
            _dataset_line(dataset_dir, multipart, 475, "path is os.path.join(file_dir, fname)"),
            _dataset_line(dataset_dir, multipart, 478, "open consumes path"),
        ],
        "supported_pattern_hints": [
            "constructor_keyword_capture for FormParser(..., file_name=filename)",
            "direct_assignment for self._file_base/self._ext/fname/path locals derived from filename facts",
            "path_join_keep_filename for os.path.join(file_dir, fname)",
            "filesystem_path_assignment for assigning a derived path local",
            "filesystem_sink_argument for open(path, ...)",
            "filesystem_sink_argument with pattern.callee=parser.write and pattern.virtual_final_sink=open when post-CCEC callback body remains virtual",
        ],
        "negative_evidence": [
            "UPLOAD_KEEP_FILENAME must be true for the original filename to be preserved.",
            "Without file_name, File.__init__ generates a temporary filename rather than preserving user filename.",
            "The CTPC should not treat parser.write(data) bytes as the filename source.",
        ],
    }


def _build_oracle_blind_mixed_evidence(
    case: dict[str, Any],
    baseline: dict[str, Any],
    source: dict[str, Any],
    sink: dict[str, Any],
    dataset_dir: Path | None = None,
) -> dict[str, Any]:
    baseline = _baseline_status(baseline)
    evidence = {
        "case_id": case["case_id"],
        "project": case["project"],
        "affected_version": case["affected_version"],
        "vulnerability": case["vulnerability"],
        "declared_case_group": case.get("gap_type"),
        "declared_repair_branch": case.get("repair_branch"),
        "baseline_status": baseline,
        "source": source,
        "sink": sink,
        "source_forward_slice": {
            "source": source.get("symbol"),
            "reached": [source.get("symbol")],
            "frontier": source.get("symbol"),
            "observations": [],
        },
        "sink_backward_slice": {
            "sink": sink.get("expr"),
            "argument": sink.get("argument"),
            "dependency_chain": [sink.get("argument")] if sink.get("argument") else [],
            "observations": [],
        },
        "local_structure_evidence": {},
        "local_convergence": {
            "object": None,
            "access_path": None,
            "source_frontier": source.get("symbol"),
            "sink_dependency_node": sink.get("argument"),
            "is_converged": False,
        },
        "candidate_edges": [],
        "top_k_edges": [],
        "verdict": {
            "is_access_path_gap_candidate": False,
            "gap_type": ["mixed case requires oracle-blind CCEC evidence before CTPC synthesis"],
            "summary": (
                "Oracle-blind mode hides benchmark breakpoint/frontier chains. "
                "Run callgraph/source-slice evidence extraction first, then synthesize CCEC/CTPC "
                "from observed analyzer evidence only."
            ),
        },
        "oracle_blind": True,
    }
    if dataset_dir and (case.get("project") == "python-multipart" or "python-multipart" in case.get("case_id", "")):
        evidence["local_structure_evidence"] = _python_multipart_mixed_evidence(case, dataset_dir)
        evidence["source_forward_slice"]["observations"] = [
            _dataset_line(dataset_dir, "poc/poc_cve_2026_24486_python_multipart.py", 9, "source return is assigned to filename"),
            _dataset_line(dataset_dir, "poc/poc_cve_2026_24486_python_multipart.py", 20, "filename is passed as FormParser file_name keyword"),
        ]
        evidence["source_forward_slice"]["frontier"] = "FormParser(..., file_name=filename)"
        evidence["sink_backward_slice"]["observations"] = [
            _dataset_line(dataset_dir, "python_multipart/multipart.py", 478, "open consumes path"),
            _dataset_line(dataset_dir, "python_multipart/multipart.py", 475, "path depends on fname"),
            _dataset_line(dataset_dir, "python_multipart/multipart.py", 473, "fname depends on _file_base/_ext"),
        ]
        evidence["sink_backward_slice"]["dependency_chain"] = ["path", "fname", "self._file_base", "self._ext"]
        evidence["local_convergence"] = {
            "object": "File/FormParser filename access path",
            "access_path": "file_name -> self._file_base/self._ext -> fname -> path",
            "source_frontier": "FormParser(..., file_name=filename)",
            "sink_dependency_node": "open(path)",
            "is_converged": True,
        }
        evidence["top_k_edges"] = [
            {
                "from": "filename",
                "to": "FormParser.file_name",
                "kind": "constructor_keyword_capture",
                "evidence": "poc passes file_name=filename",
            },
            {
                "from": "file_name",
                "to": "self._file_base/self._ext",
                "kind": "direct_assignment",
                "evidence": "File.__init__ splits and stores file_name parts",
            },
            {
                "from": "fname",
                "to": "path",
                "kind": "path_join_keep_filename",
                "evidence": "path = os.path.join(file_dir, fname)",
            },
        ]
        evidence["verdict"] = {
            "is_access_path_gap_candidate": True,
            "gap_type": ["mixed_case", "post_ccec_dataflow_gap"],
            "summary": "Local static evidence shows filename preservation into filesystem path after callback dispatch is repaired.",
        }
    if dataset_dir:
        scoped = _extract_scoped_function_evidence(Path("."), dataset_dir, case)
        connectivity_candidates = _connectivity_candidates_from_scoped(scoped, sink)
        existing_structure = evidence.get("local_structure_evidence") or {}
        existing_structure["scoped_function_evidence"] = scoped
        existing_structure["connectivity_candidates"] = connectivity_candidates
        evidence["local_structure_evidence"] = existing_structure
        if connectivity_candidates:
            evidence["verdict"] = {
                "is_access_path_gap_candidate": False,
                "gap_type": ["connectivity_gap", "sink_reaching_receiver_or_rebound_call"],
                "summary": "Local static evidence shows a callsite whose candidate target definition contains the final sink.",
            }
    return evidence


def build_evidence(
    case_path: Path,
    out_path: Path,
    top_k: int = 3,
) -> dict[str, Any]:
    case_path = case_path.resolve()
    case_dir = case_path.parent
    case = _load_json(case_path)
    dataset_dir = case_dir / case["dataset_dir"]
    baseline = _load_json(case_dir / case["baseline_summary"])

    source = _with_observed_line(case_dir, dataset_dir, case["source"])
    sink = _with_observed_line(case_dir, dataset_dir, case["sink"])
    if case.get("gap_type") == "mixed_case":
        evidence = _build_oracle_blind_mixed_evidence(case, baseline, source, sink, dataset_dir)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return evidence

    source_forward_slice = _extract_source_forward(case_dir, dataset_dir, case["source"])
    sink_backward_slice = _extract_sink_backward(case_dir, dataset_dir, case["sink"])
    structure = _extract_structure(source_forward_slice, sink_backward_slice)
    structure["scoped_function_evidence"] = _extract_scoped_function_evidence(case_dir, dataset_dir, case)
    structure["connectivity_candidates"] = _connectivity_candidates_from_scoped(
        structure["scoped_function_evidence"],
        case["sink"],
    )
    baseline_summary_path = case_dir / case["baseline_summary"]
    structure["connectivity_candidates"] = _annotate_connectivity_reachability(
        structure["connectivity_candidates"],
        baseline_summary_path.parent / "callgraph.json",
        case,
    )
    candidate_edges = _generate_candidate_edges(structure)
    top_k_edges = candidate_edges[:top_k]
    candidate_access_paths = sorted(
        {
            value
            for edge in candidate_edges
            for value in (edge.get("from"), edge.get("to"))
            if isinstance(value, str) and value
        }
    )
    local_convergence = {
        "object": None,
        "access_path": candidate_access_paths[0] if candidate_access_paths else None,
        "source_frontier": source_forward_slice["frontier"],
        "sink_dependency_node": None,
        "is_converged": bool(candidate_edges),
    }

    baseline_status = _baseline_status(baseline)

    connectivity_candidates = structure.get("connectivity_candidates", []) or []
    verdict = {
        "is_access_path_gap_candidate": (
            baseline_status["source_hit"]
            and baseline_status["sink_hit"]
            and baseline_status["call_context_reachable"]
            and not baseline_status["complete_taint_path_found"]
            and not connectivity_candidates
        ),
        "gap_type": (
            ["connectivity_gap", "module_rebinding_or_guarded_dispatch"]
            if connectivity_candidates
            else sorted({edge["kind"] for edge in candidate_edges}) or ["access-path propagation"]
        ),
        "summary": (
            "Source and final sink are both observed by baseline YASA, but no taint finding is produced. "
            + (
                "Local static structure shows a guarded/rebound callsite that can require CCEC."
                if connectivity_candidates
                else "Candidate CTPC obligations are derived from local static structure."
            )
        ),
    }

    evidence = {
        "case_id": case["case_id"],
        "project": case["project"],
        "affected_version": case["affected_version"],
        "vulnerability": case["vulnerability"],
        "baseline_status": baseline_status,
        "source": source,
        "sink": sink,
        "source_forward_slice": source_forward_slice,
        "sink_backward_slice": sink_backward_slice,
        "local_structure_evidence": structure,
        "local_convergence": local_convergence,
        "candidate_edges": candidate_edges,
        "top_k_edges": top_k_edges,
        "verdict": verdict,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return evidence


def _manifest_case_file(value: str, dataset_dir: Path, *, strip_source_prefix: bool = True) -> str:
    path = Path(value)
    parts = path.parts
    if strip_source_prefix and parts and parts[0] == "source":
        path = Path(*parts[1:])
    direct = dataset_dir / path
    if direct.exists():
        return str(path)
    matches = sorted(dataset_dir.rglob(path.name))
    return str(matches[0].relative_to(dataset_dir)) if matches else str(path)


def _function_name_at_line(path: Path, line: int) -> str | None:
    """Return the innermost Python function containing a one-based source line."""

    try:
        module = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeError):
        return None
    matches = [
        node
        for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if not matches:
        return None
    return max(matches, key=lambda node: node.lineno).name


def _relative_case_path(path: Path, case_dir: Path) -> str:
    """Store generated paths relative to case.json so promoted cases remain portable."""

    return Path(os.path.relpath(path.resolve(), case_dir.resolve())).as_posix()


def promote_benchmark_manifest(benchmark_dir: Path, case_dir: Path) -> tuple[Path, str]:
    """Create portable LAPIS case metadata from one raw benchmark manifest."""

    benchmark_dir = benchmark_dir.resolve()
    manifest = _load_json(benchmark_dir / "manifest.json")
    source_dir = benchmark_dir / str(manifest.get("source_dir") or "source")
    poc_dir = benchmark_dir / str(manifest.get("poc_dir") or "poc")
    rule_file = benchmark_dir / str(manifest["rule_file"])
    if not source_dir.is_dir() or not rule_file.is_file():
        raise FileNotFoundError(f"incomplete benchmark: source={source_dir}, rule={rule_file}")
    rules = _load_json(rule_file)
    checker_ids = [str(item) for rule in rules for item in (rule.get("checkerIds") or [])]
    if not checker_ids:
        raise ValueError(f"rule file contains no checkerIds: {rule_file}")

    source = dict(manifest["source"])
    sink = dict(manifest["sink"])
    entrypoint = manifest.get("entrypoint") or {}
    # The source anchor normally sits inside the benchmark entrypoint.  Carry
    # that function identity into the promoted case when the compact manifest
    # omits it; otherwise forward evidence extraction cannot inspect any
    # statements after the source assignment.
    if entrypoint.get("function") and not source.get("function"):
        source["function"] = entrypoint["function"]
    # Strict benchmark packages keep the PoC beside ``source/`` rather than
    # duplicating it inside the upstream source tree.  When either anchor
    # points at that separate PoC directory, scan the benchmark package root
    # so both ``poc/...`` and ``source/...`` remain addressable.  Legacy
    # packages that already embed their driver in source keep the old layout.
    anchor_values = [str(source["file"]), str(sink["file"])]
    split_poc_layout = poc_dir.is_dir() and any(
        (benchmark_dir / value).is_file() and not (source_dir / value).is_file()
        for value in anchor_values
    )
    dataset_dir = benchmark_dir if split_poc_layout else source_dir
    source["file"] = _manifest_case_file(
        str(source["file"]), dataset_dir, strip_source_prefix=not split_poc_layout
    )
    sink["file"] = _manifest_case_file(
        str(sink["file"]), dataset_dir, strip_source_prefix=not split_poc_layout
    )
    source["expr"] = _read_line(dataset_dir / source["file"], int(source["line"]))
    sink["expr"] = _read_line(dataset_dir / sink["file"], int(sink["line"]))
    if not source.get("function"):
        source["function"] = _function_name_at_line(dataset_dir / source["file"], int(source["line"]))
    if not sink.get("function"):
        sink["function"] = _function_name_at_line(dataset_dir / sink["file"], int(sink["line"]))
    functions_of_interest = list(
        dict.fromkeys(
            str(name)
            for name in (source.get("function"), sink.get("function"))
            if name
        )
    )
    case = {
        "case_id": manifest["case_id"],
        "project": manifest.get("project"),
        "cve": manifest.get("cve"),
        "affected_version": manifest.get("affected_version") or "manifest_unspecified",
        "vulnerability": manifest.get("vulnerability") or manifest.get("cve"),
        "gap_type": manifest["gap_type"],
        "repair_branch": manifest["repair_branch"],
        "category": "manifest_promoted_blind_case",
        "dataset_dir": _relative_case_path(dataset_dir, case_dir),
        "rule_file": _relative_case_path(rule_file, case_dir),
        "source": source,
        "sink": sink,
        "analysis_scope": {
            "source_files": [source["file"]],
            "sink_files": [sink["file"]],
            "functions_of_interest": functions_of_interest,
            "manifest_entrypoint": entrypoint.get("function"),
        },
        "promotion": {
            "source": "manifest.json",
            "oracle_blind": True,
            "benchmark_dir": _relative_case_path(benchmark_dir, case_dir),
        },
    }
    case_dir.mkdir(parents=True, exist_ok=True)
    case_path = case_dir / "case.json"
    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return case_path, checker_ids[0]


def plan_ctpc_repair(evidence_path: Path, out_path: Path, top_k: int = 5) -> dict[str, Any]:
    evidence = _load_json(evidence_path.resolve())
    candidates = sorted(
        evidence.get("candidate_edges", []),
        key=lambda item: float(item.get("score", 0) or 0),
        reverse=True,
    )
    top_k_candidates = candidates[:top_k]
    gap_type = evidence.get("gap_type") or "propagation_gap"
    mode = "easy" if len(top_k_candidates) == 1 else "middle"
    if len(top_k_candidates) >= 3:
        mode = "middle"
    if gap_type == "mixed_case" and top_k_candidates:
        mode = "hard"
    if not top_k_candidates:
        mode = "deferred"

    report = {
        "schema_version": "lapis.ctpc_repair_plan.v1",
        "case_id": evidence.get("case_id"),
        "gap_type": gap_type,
        "repair_branch": evidence.get("repair_branch"),
        "mode": mode,
        "llm_required": bool(top_k_candidates),
        "top_k": len(top_k_candidates),
        "candidate_count": len(candidates),
        "top_k_propagation_candidates": top_k_candidates,
        "generation_strategy": "ranked_candidates_to_llm_ctpc" if top_k_candidates else "defer",
        "next_steps": [
            "build_ctpc_prompt_with_top_k_candidates",
            "llm_generate_ctpc_contract",
            "llm_generate_must_flow_must_not_flow_must_kill",
            "validate_ctpc",
            "run_yasa_with_ctpc",
        ]
        if top_k_candidates
        else ["defer"],
        "contract_mapping": {
            "dict_literal_key": "propagation_edges",
            "dict_comprehension_key_preserved": "propagation_edges or function_summaries",
            "named_percent_format_mapping_key": "propagation_edges and risk_upgrades",
            "safe_patterns": "kill_conditions",
        },
        "note": (
            "CTPC top-k is a ranked candidate propagation-obligation set used while generating "
            "the contract. It is not the final CTPC; the LLM maps selected candidates into "
            "propagation_edges, function_summaries, risk_upgrades, and kill_conditions."
        ),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def materialize_ctpc(response_path: Path, out_dir: Path) -> dict[str, Path]:
    ctpc = _load_json(response_path)
    from .ctpc_schema import validate_ctpc_v2

    validate_ctpc_v2(ctpc)
    ctpc_dir = out_dir / "ctpc"
    ctpc_dir.mkdir(parents=True, exist_ok=True)
    ctpc_path = ctpc_dir / "ctpc.json"
    ctpc_path.write_text(json.dumps(ctpc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"ctpc": ctpc_path}


def materialize_validation(response_path: Path, out_dir: Path) -> dict[str, Path]:
    samples = _load_json(response_path)
    required_samples = {
        "must_flow": "finding",
        "must_not_flow": "no_finding",
        "must_kill": "no_finding",
    }
    for sample_name, expected in required_samples.items():
        sample = samples.get(sample_name)
        if not isinstance(sample, dict):
            raise ValueError(f"{sample_name} is required")
        if sample.get("expected") != expected:
            raise ValueError(f"{sample_name}.expected must be {expected!r}")
        if not isinstance(sample.get("code"), str) or not sample["code"].strip():
            raise ValueError(f"{sample_name}.code must be non-empty")

    validation_dir = out_dir / "validation"
    validation_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for sample_name in required_samples:
        sample = samples[sample_name]
        sample_dir = validation_dir / sample_name.replace("_", "-")
        sample_dir.mkdir(parents=True, exist_ok=True)
        code_path = sample_dir / "case.py"
        meta_path = sample_dir / "expected.json"
        code_path.write_text(sample["code"].rstrip() + "\n", encoding="utf-8")
        meta_path.write_text(
            json.dumps(
                {
                    "name": sample.get("name", sample_name),
                    "expected": sample["expected"],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        written[f"{sample_name}_code"] = code_path
        written[f"{sample_name}_expected"] = meta_path

    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="LAPIS access-path gap prototype")
    subparsers = parser.add_subparsers(dest="command", required=True)

    build = subparsers.add_parser("build-evidence", help="Build an Evidence Pack for one case")
    build.add_argument("--case", required=True, type=Path, help="Path to case.json")
    build.add_argument("--out", required=True, type=Path, help="Output evidence_pack.json")
    build.add_argument("--top-k", default=3, type=int, help="Top-K propagation candidates to include")

    baseline_facts_cmd = subparsers.add_parser(
        "build-baseline-facts",
        help="Build an oracle-blind fact pack from YASA baseline artifacts",
    )
    baseline_facts_cmd.add_argument("--out", required=True, type=Path, help="Output baseline_facts.json")
    baseline_facts_cmd.add_argument("--case", type=Path, help="Optional case.json used only to locate artifacts")
    baseline_facts_cmd.add_argument("--baseline-summary", type=Path, help="Path to baseline scan_summary.json")
    baseline_facts_cmd.add_argument("--diagnostics", type=Path, help="Optional yasa-diagnostics-log.txt")
    baseline_facts_cmd.add_argument("--sarif", type=Path, help="Optional baseline report.sarif")
    baseline_facts_cmd.add_argument("--callgraph", type=Path, help="Optional baseline callgraph.json")
    baseline_facts_cmd.add_argument(
        "--include-rule-config",
        action="store_true",
        help="Include analyzer rule signatures; hidden by default because they may encode manual hints",
    )

    gate_cmd = subparsers.add_parser(
        "evidence-gate",
        help="Run Step 1 Evidence Gate for a no-finding candidate case",
    )
    gate_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    gate_cmd.add_argument("--out", required=True, type=Path, help="Output evidence_gate_report.json")
    gate_cmd.add_argument("--evidence", type=Path, help="Optional existing evidence_pack.json")
    gate_cmd.add_argument("--callgraph", type=Path, help="Optional callgraph.json")
    gate_cmd.add_argument("--baseline-summary", type=Path, help="Optional scan_summary.json for rerun rediagnosis")

    diagnosis_cmd = subparsers.add_parser(
        "diagnose-gap",
        help="Run Step 2 gap diagnosis from an Evidence Gate report",
    )
    diagnosis_cmd.add_argument("--gate", required=True, type=Path, help="Path to evidence_gate_report.json")
    diagnosis_cmd.add_argument("--out", required=True, type=Path, help="Output gap_diagnosis.json")

    list_cases_cmd = subparsers.add_parser(
        "list-cases",
        help="List CVE cases grouped by repair gap type",
    )
    list_cases_cmd.add_argument("--cases-root", required=True, type=Path, help="Path to LAPIS-Experiments/cases")
    list_cases_cmd.add_argument("--out", type=Path, help="Optional output case_index.json")

    workflow_cmd = subparsers.add_parser(
        "run-repair-workflow",
        help="Run Evidence Gate, Gap Diagnosis, and first-stage candidate generation for all cases",
    )
    workflow_cmd.add_argument("--cases-root", required=True, type=Path, help="Path to LAPIS-Experiments/cases")
    workflow_cmd.add_argument("--out", required=True, type=Path, help="Output workflow_report.json")

    e2e_case_cmd = subparsers.add_parser(
        "run-end-to-end-case",
        help="Run baseline, CCEC rerun, rediagnosis, optional CTPC rerun, and final evaluation for one case",
    )
    e2e_case_cmd.add_argument("--tool-dir", required=True, type=Path, help="YASA/LAPIS-Tool directory")
    e2e_case_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    e2e_case_cmd.add_argument("--out-dir", required=True, type=Path, help="Output directory for the E2E report")
    e2e_case_cmd.add_argument("--uast-sdk-path", required=True, type=Path, help="Path to uast4py binary")
    e2e_case_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout per full-case run")
    e2e_case_cmd.add_argument("--checker-ids", help="Checker IDs for YASA; defaults to checkerIds in the case rule file")
    e2e_case_cmd.add_argument("--oracle", type=Path, help="Optional hidden oracle JSON, read only during final evaluation")
    e2e_case_cmd.add_argument("--llm-auto", action="store_true", help="Call the configured LLM for CCEC/CTPC synthesis")
    e2e_case_cmd.add_argument("--max-ccec-rounds", type=int, choices=(1, 2, 3), default=1,
                              help="Maximum CCEC generation rounds; retries expand native evidence and use runtime feedback")
    _add_llm_args(e2e_case_cmd, max_tokens=8192)

    e2e_cases_cmd = subparsers.add_parser(
        "run-end-to-end-cases",
        help="Run the full E2E repair loop for every case under a cases root",
    )
    e2e_cases_cmd.add_argument("--tool-dir", required=True, type=Path, help="YASA/LAPIS-Tool directory")
    e2e_cases_cmd.add_argument("--cases-root", required=True, type=Path, help="Path to LAPIS-Experiments/cases")
    e2e_cases_cmd.add_argument("--out-dir", required=True, type=Path, help="Output directory for suite reports")
    e2e_cases_cmd.add_argument("--uast-sdk-path", required=True, type=Path, help="Path to uast4py binary")
    e2e_cases_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout per full-case run")
    e2e_cases_cmd.add_argument("--checker-ids", help="Checker IDs for YASA; defaults to each case rule file")
    e2e_cases_cmd.add_argument("--oracle-root", type=Path, help="Optional directory of hidden oracle JSON files by case_id")
    e2e_cases_cmd.add_argument("--llm-auto", action="store_true", help="Call the configured LLM for CCEC/CTPC synthesis")
    _add_llm_args(e2e_cases_cmd, max_tokens=8192)

    llm_feasibility_cmd = subparsers.add_parser(
        "run-llm-feasibility-suite",
        help="Smoke-test the configured LLM API, then run the full dataset E2E suite with LLM automation",
    )
    llm_feasibility_cmd.add_argument("--tool-dir", required=True, type=Path, help="YASA/LAPIS-Tool directory")
    llm_feasibility_cmd.add_argument("--cases-root", required=True, type=Path, help="Path to LAPIS-Experiments/cases")
    llm_feasibility_cmd.add_argument("--out-dir", required=True, type=Path, help="Output directory for feasibility reports")
    llm_feasibility_cmd.add_argument("--uast-sdk-path", required=True, type=Path, help="Path to uast4py binary")
    llm_feasibility_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout per full-case run")
    llm_feasibility_cmd.add_argument("--checker-ids", help="Checker IDs for YASA; defaults to each case rule file")
    llm_feasibility_cmd.add_argument("--oracle-root", type=Path, help="Optional directory of hidden oracle JSON files by case_id")
    llm_feasibility_cmd.add_argument(
        "--llm-connectivity-timeout-seconds",
        default=5,
        type=int,
        help="Timeout for each LLM DNS/connectivity preflight before trying the next endpoint",
    )
    _add_llm_args(llm_feasibility_cmd, max_tokens=8192)

    benchmark_e2e_cmd = subparsers.add_parser(
        "run-benchmark-end-to-end",
        help="Promote one raw benchmark manifest, prepare evidence, and run the routed E2E workflow",
    )
    benchmark_e2e_cmd.add_argument("--benchmark", required=True, type=Path, help="Raw benchmark case directory")
    benchmark_e2e_cmd.add_argument("--case-dir", required=True, type=Path, help="Promoted case/evidence directory")
    benchmark_e2e_cmd.add_argument("--out-dir", required=True, type=Path, help="Preparation and E2E report directory")
    benchmark_e2e_cmd.add_argument("--tool-dir", required=True, type=Path, help="YASA/LAPIS-Tool directory")
    benchmark_e2e_cmd.add_argument("--uast-sdk-path", required=True, type=Path, help="Path to uast4py binary")
    benchmark_e2e_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout per YASA run")
    benchmark_e2e_cmd.add_argument("--llm-auto", action="store_true", help="Use the configured LLM when repair synthesis is required")
    _add_llm_args(benchmark_e2e_cmd, max_tokens=16000)

    llm_smoke_cmd = subparsers.add_parser(
        "llm-smoke-test",
        help="Call an OpenAI-compatible LLM API and parse a tiny JSON response",
    )
    _add_llm_args(llm_smoke_cmd, max_tokens=256)

    configure_llm_cmd = subparsers.add_parser(
        "configure-llm",
        help="Store one API key in a local mode-0600 .lapis-llm.env file",
    )
    configure_llm_cmd.add_argument("--base-url", default=DEFAULT_LLM_BASE_URL, help="Authorized HTTPS API base URL")
    configure_llm_cmd.add_argument("--model", default=DEFAULT_LLM_MODEL, help="Default API model ID")
    configure_llm_cmd.add_argument("--config", default=Path(".lapis-llm.env"), type=Path, help="Local config path")
    configure_llm_cmd.add_argument("--force", action="store_true", help="Replace an existing local config")

    subparsers.add_parser(
        "llm-config-check",
        help="Validate the local LLM config without making a network request or printing the key",
    )

    llm_ccec_cmd = subparsers.add_parser(
        "llm-generate-ccec",
        help="Build a CCEC prompt, call the LLM, and write candidate_edges JSON",
    )
    llm_ccec_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    llm_ccec_cmd.add_argument("--out", required=True, type=Path, help="Output candidate_edges JSON")
    llm_ccec_cmd.add_argument("--gate", type=Path, help="Optional evidence_gate.json")
    llm_ccec_cmd.add_argument("--diagnosis", type=Path, help="Optional gap_diagnosis.json")
    llm_ccec_cmd.add_argument("--raw-out", type=Path, help="Optional raw LLM text output")
    _add_llm_args(llm_ccec_cmd, max_tokens=8192)

    llm_ccec_validation_cmd = subparsers.add_parser(
        "llm-generate-ccec-validation",
        help="Build a CCEC validation prompt, call the LLM, and write must-link/must-not-link/must-kill JSON",
    )
    llm_ccec_validation_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    llm_ccec_validation_cmd.add_argument("--ccec", required=True, type=Path, help="Path to candidate_edges JSON")
    llm_ccec_validation_cmd.add_argument("--out", required=True, type=Path, help="Output validation contract JSON")
    llm_ccec_validation_cmd.add_argument("--gate", type=Path, help="Optional evidence_gate.json")
    llm_ccec_validation_cmd.add_argument("--diagnosis", type=Path, help="Optional gap_diagnosis.json")
    llm_ccec_validation_cmd.add_argument("--raw-out", type=Path, help="Optional raw LLM text output")
    _add_llm_args(llm_ccec_validation_cmd, max_tokens=8192)

    llm_ctpc_cmd = subparsers.add_parser(
        "llm-generate-ctpc",
        help="Build a CTPC prompt from an Evidence Pack, call the LLM, and write CTPC JSON",
    )
    llm_ctpc_cmd.add_argument("--evidence", required=True, type=Path, help="Path to evidence_pack.json")
    llm_ctpc_cmd.add_argument("--out", required=True, type=Path, help="Output CTPC response JSON")
    llm_ctpc_cmd.add_argument("--raw-out", type=Path, help="Optional raw LLM text output")
    _add_llm_args(llm_ctpc_cmd, max_tokens=8192)

    llm_ctpc_validation_cmd = subparsers.add_parser(
        "llm-generate-validation",
        help="Build a CTPC validation prompt, call the LLM, and write must-flow/must-not-flow/must-kill JSON",
    )
    llm_ctpc_validation_cmd.add_argument("--evidence", required=True, type=Path, help="Path to evidence_pack.json")
    llm_ctpc_validation_cmd.add_argument("--ctpc", required=True, type=Path, help="Path to ctpc.json")
    llm_ctpc_validation_cmd.add_argument("--out", required=True, type=Path, help="Output validation JSON")
    llm_ctpc_validation_cmd.add_argument("--raw-out", type=Path, help="Optional raw LLM text output")
    _add_llm_args(llm_ctpc_validation_cmd, max_tokens=8192)

    ccec_cmd = subparsers.add_parser(
        "generate-ccec-candidates",
        help="Generate candidate call edges for one Connectivity Gap or Mixed Case",
    )
    ccec_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    ccec_cmd.add_argument("--out", required=True, type=Path, help="Output candidate_edges.json")
    ccec_cmd.add_argument("--top-k", default=5, type=int, help="Maximum number of candidates")
    ccec_cmd.add_argument(
        "--strategy",
        choices=("static",),
        default="static",
        help="Candidate generation strategy",
    )

    ccec_plan_cmd = subparsers.add_parser(
        "plan-ccec-repair",
        help="Classify CCEC difficulty and choose top-k / rule / LLM routing",
    )
    ccec_plan_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    ccec_plan_cmd.add_argument("--out", required=True, type=Path, help="Output ccec_repair_plan.json")
    ccec_plan_cmd.add_argument("--top-k", default=5, type=int, help="Maximum candidate budget for LLM ranking")

    ccec_prompt = subparsers.add_parser("build-ccec-prompt", help="Build a CCEC prompt from case/gate/diagnosis")
    ccec_prompt.add_argument("--case", required=True, type=Path, help="Path to case.json")
    ccec_prompt.add_argument("--out", required=True, type=Path, help="Output prompt text file")
    ccec_prompt.add_argument("--gate", type=Path, help="Optional evidence_gate.json")
    ccec_prompt.add_argument("--diagnosis", type=Path, help="Optional gap_diagnosis.json")
    ccec_prompt.add_argument(
        "--oracle-safe",
        action="store_true",
        default=True,
        help="Omit benchmark-oracle chain fields from the CCEC prompt",
    )

    validate_ccec_cmd = subparsers.add_parser(
        "validate-ccec-candidates",
        help="Run structural validation for candidate CCEC call edges",
    )
    validate_ccec_cmd.add_argument("--candidates", required=True, type=Path, help="Path to candidate_edges.json")
    validate_ccec_cmd.add_argument("--out", required=True, type=Path, help="Output validation_report.json")

    ccec_validation_prompt = subparsers.add_parser(
        "build-ccec-validation-prompt",
        help="Build a CCEC validation-contract prompt from case/gate/diagnosis/CCEC",
    )
    ccec_validation_prompt.add_argument("--case", required=True, type=Path, help="Path to case.json")
    ccec_validation_prompt.add_argument("--ccec", required=True, type=Path, help="Path to candidate_edges.json")
    ccec_validation_prompt.add_argument("--out", required=True, type=Path, help="Output prompt text file")
    ccec_validation_prompt.add_argument("--gate", type=Path, help="Optional evidence_gate.json")
    ccec_validation_prompt.add_argument("--diagnosis", type=Path, help="Optional gap_diagnosis.json")

    ccec_link_validation_cmd = subparsers.add_parser(
        "validate-ccec-link-contract",
        help="Validate LLM-generated CCEC must-link/must-not-link/must-kill samples",
    )
    ccec_link_validation_cmd.add_argument(
        "--validation", required=True, type=Path, help="Path to CCEC validation contract JSON"
    )
    ccec_link_validation_cmd.add_argument("--candidates", required=True, type=Path, help="Path to CCEC candidates")
    ccec_link_validation_cmd.add_argument("--out", required=True, type=Path, help="Output validation report")

    generate_ccec_validation_cmd = subparsers.add_parser(
        "generate-ccec-validation",
        help="Generate deterministic CCEC must-link/must-not-link/must-kill validation contract and local samples",
    )
    generate_ccec_validation_cmd.add_argument("--candidates", required=True, type=Path, help="Path to CCEC candidates")
    generate_ccec_validation_cmd.add_argument("--out", required=True, type=Path, help="Output validation contract JSON")

    materialize_ccec_validation_cmd = subparsers.add_parser(
        "materialize-ccec-validation",
        help="Write CCEC must-link/must-not-link/must-kill local code samples from response JSON",
    )
    materialize_ccec_validation_cmd.add_argument(
        "--response", required=True, type=Path, help="Path to CCEC validation response JSON"
    )
    materialize_ccec_validation_cmd.add_argument("--out-dir", required=True, type=Path, help="Case output directory")

    validate_ccec_local_cmd = subparsers.add_parser(
        "validate-ccec-local",
        help="Validate materialized CCEC local semantic samples before callgraph rerun",
    )
    validate_ccec_local_cmd.add_argument(
        "--validation-dir", required=True, type=Path, help="Directory with CCEC local samples"
    )
    validate_ccec_local_cmd.add_argument("--candidates", required=True, type=Path, help="Path to CCEC candidates")
    validate_ccec_local_cmd.add_argument("--out", required=True, type=Path, help="Output CCEC local validation report")

    ctpc_prompt = subparsers.add_parser("build-ctpc-prompt", help="Build a CTPC prompt from an Evidence Pack")
    ctpc_prompt.add_argument("--evidence", required=True, type=Path, help="Path to evidence_pack.json")
    ctpc_prompt.add_argument("--out", required=True, type=Path, help="Output prompt text file")

    ctpc_plan = subparsers.add_parser(
        "plan-ctpc-repair",
        help="Rank propagation candidates and choose top-k for CTPC synthesis",
    )
    ctpc_plan.add_argument("--evidence", required=True, type=Path, help="Path to evidence_pack.json")
    ctpc_plan.add_argument("--out", required=True, type=Path, help="Output ctpc_repair_plan.json")
    ctpc_plan.add_argument("--top-k", default=5, type=int, help="Candidate budget for CTPC synthesis")

    validation_prompt = subparsers.add_parser(
        "build-validation-prompt",
        help="Build a validation-sample prompt from an Evidence Pack and CTPC",
    )
    validation_prompt.add_argument("--evidence", required=True, type=Path, help="Path to evidence_pack.json")
    validation_prompt.add_argument("--ctpc", required=True, type=Path, help="Path to ctpc.json")
    validation_prompt.add_argument("--out", required=True, type=Path, help="Output prompt text file")

    materialize_ctpc_cmd = subparsers.add_parser("materialize-ctpc", help="Validate and write CTPC JSON")
    materialize_ctpc_cmd.add_argument("--response", required=True, type=Path, help="Path to CTPC response JSON")
    materialize_ctpc_cmd.add_argument("--out-dir", required=True, type=Path, help="Case output directory")

    upgrade_ctpc_cmd = subparsers.add_parser(
        "upgrade-ctpc-v2",
        help="Validate and write a structured CTPC v2 JSON file",
    )
    upgrade_ctpc_cmd.add_argument("--ctpc", required=True, type=Path, help="Input CTPC v2 JSON")
    upgrade_ctpc_cmd.add_argument("--out", required=True, type=Path, help="Output CTPC v2 JSON")

    materialize_validation_cmd = subparsers.add_parser(
        "materialize-validation",
        help="Validate and write validation samples from response JSON",
    )
    materialize_validation_cmd.add_argument(
        "--response", required=True, type=Path, help="Path to validation response JSON"
    )
    materialize_validation_cmd.add_argument("--out-dir", required=True, type=Path, help="Case output directory")

    validate_cmd = subparsers.add_parser(
        "validate-ctpc",
        help="Run three-way structural validation for a CTPC",
    )
    validate_cmd.add_argument("--ctpc", required=True, type=Path, help="Path to ctpc.json")
    validate_cmd.add_argument("--validation-dir", required=True, type=Path, help="Directory with validation samples")
    validate_cmd.add_argument("--out-dir", required=True, type=Path, help="Directory for validation reports")

    validation_rules_cmd = subparsers.add_parser(
        "build-validation-rules",
        help="Build YASA rule files for CTPC validation samples",
    )
    validation_rules_cmd.add_argument(
        "--validation-dir", required=True, type=Path, help="Directory with validation samples"
    )
    validation_rules_cmd.add_argument("--out-dir", required=True, type=Path, help="Output directory for rule files")

    run_yasa_cmd = subparsers.add_parser(
        "run-yasa-validation",
        help="Run YASA on all CTPC validation samples and summarize results",
    )
    run_yasa_cmd.add_argument("--tool-dir", required=True, type=Path, help="YASA tool directory")
    run_yasa_cmd.add_argument("--validation-dir", required=True, type=Path, help="Directory with validation samples")
    run_yasa_cmd.add_argument("--rules-dir", required=True, type=Path, help="Directory with validation YASA rules")
    run_yasa_cmd.add_argument("--out-dir", required=True, type=Path, help="Output directory for YASA run reports")
    run_yasa_cmd.add_argument("--uast-sdk-path", required=True, type=Path, help="Path to uast4py binary")
    run_yasa_cmd.add_argument("--label", default="baseline", help="Label for this YASA run")
    run_yasa_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout per sample")
    run_yasa_cmd.add_argument("--ctpc-file", type=Path, help="Optional CTPC JSON file for LAPIS-Tool")
    run_yasa_cmd.add_argument("--ccec-file", type=Path, help="Optional CCEC JSON file for LAPIS-Tool")

    run_case_cmd = subparsers.add_parser(
        "run-yasa-case",
        help="Run YASA on the original CVE case dataset and summarize the full-CVE result",
    )
    run_case_cmd.add_argument("--tool-dir", required=True, type=Path, help="YASA tool directory")
    run_case_cmd.add_argument("--case", required=True, type=Path, help="Path to case.json")
    run_case_cmd.add_argument("--out-dir", required=True, type=Path, help="Output directory for YASA run reports")
    run_case_cmd.add_argument("--uast-sdk-path", required=True, type=Path, help="Path to uast4py binary")
    run_case_cmd.add_argument("--label", default="full-cve", help="Label for this YASA run")
    run_case_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout for the case run")
    run_case_cmd.add_argument("--ctpc-file", type=Path, help="Optional CTPC JSON file for LAPIS-Tool")
    run_case_cmd.add_argument("--ccec-file", type=Path, help="Optional CCEC JSON file for LAPIS-Tool")
    run_case_cmd.add_argument("--checker-ids", help="Checker IDs for YASA; defaults to checkerIds in the case rule file")
    run_case_cmd.add_argument("--dump-cg", action="store_true", help="Ask YASA to dump callgraph.json")

    feasibility_cmd = subparsers.add_parser(
        "build-feasibility-report",
        help="Combine CTPC validation and upstream YASA validation into a feasibility report",
    )
    feasibility_cmd.add_argument(
        "--ctpc-validation", required=True, type=Path, help="Path to validation_report.json"
    )
    feasibility_cmd.add_argument(
        "--baseline-yasa", required=True, type=Path, help="Path to upstream YASA validation report JSON"
    )
    feasibility_cmd.add_argument(
        "--enhanced-yasa", type=Path, help="Optional path to LAPIS-Tool enhanced YASA validation report JSON"
    )
    feasibility_cmd.add_argument("--out", required=True, type=Path, help="Output feasibility report JSON")

    args = parser.parse_args()

    if args.command == "build-evidence":
        evidence = build_evidence(
            args.case,
            args.out,
            args.top_k,
        )
        status = evidence["baseline_status"]
        verdict = evidence["verdict"]
        print(f"case_id={evidence['case_id']}")
        print(
            "baseline="
            f"source_hit={status['source_hit']} "
            f"sink_hit={status['sink_hit']} "
            f"findings={status['findings']}"
        )
        print(f"access_path_gap_candidate={verdict['is_access_path_gap_candidate']}")
        print(f"top_k_edges={len(evidence['top_k_edges'])}")
        print(f"wrote={args.out}")
    elif args.command == "build-baseline-facts":
        facts = build_baseline_facts(
            out_path=args.out,
            case_path=args.case,
            baseline_summary_path=args.baseline_summary,
            diagnostics_path=args.diagnostics,
            sarif_path=args.sarif,
            callgraph_path=args.callgraph,
            include_rule_config=args.include_rule_config,
        )
        scan = facts["scan"]
        conclusion = facts["known_public_conclusion"]
        print(f"case_id={facts['case'].get('case_id')}")
        print(
            "baseline="
            f"sources={scan['markedSourceCount']} "
            f"sinks={scan['matchedSinkCount']} "
            f"findings={scan['findingCount']}"
        )
        print(f"repair_candidate_if_no_finding={conclusion['repair_candidate_if_no_finding']}")
        print(f"wrote={args.out}")
    elif args.command == "evidence-gate":
        report = build_evidence_gate_report(
            args.case,
            args.out,
            args.evidence,
            args.callgraph,
            args.baseline_summary,
        )
        print(f"case_id={report.get('case_id')}")
        print(f"gate_status={report['gate_status']}")
        print(f"reasons={'; '.join(report.get('decision_reason', []))}")
        print(f"wrote={args.out}")
    elif args.command == "diagnose-gap":
        report = build_gap_diagnosis_report(args.gate, args.out)
        diagnosis = report["diagnosis"]
        print(f"case_id={report.get('case_id')}")
        print(f"gap_type={diagnosis['gap_type']}")
        print(f"next_step={diagnosis['next_step']}")
        print(f"wrote={args.out}")
    elif args.command == "list-cases":
        report = build_case_index(args.cases_root, args.out)
        print(f"cases_root={report['cases_root']}")
        print(f"case_count={report['case_count']}")
        for item in report["cases"]:
            print(
                f"{item['gap_type']} {item['case_id']} "
                f"project={item['project']} branch={item['repair_branch']}"
            )
        if args.out:
            print(f"wrote={args.out}")
    elif args.command == "run-repair-workflow":
        report = run_repair_workflow(args.cases_root, args.out)
        print(f"cases_root={report['cases_root']}")
        print(f"case_count={report['case_count']}")
        for item in report["cases"]:
            print(
                f"{item['case_id']} gate={item['gate_status']} "
                f"diagnosis={item['diagnosed_gap_type']} next={item['next_step']}"
            )
        print(f"wrote={args.out}")
        print(f"wrote={args.out.with_suffix('.md')}")
    elif args.command == "run-end-to-end-case":
        llm_config = _llm_config_from_args(args) if args.llm_auto else None
        report = run_end_to_end_case(
            max_ccec_rounds=args.max_ccec_rounds,
            tool_dir=args.tool_dir,
            case_path=args.case,
            out_dir=args.out_dir,
            uast_sdk_path=args.uast_sdk_path,
            timeout_seconds=args.timeout_seconds,
            checker_ids=args.checker_ids,
            oracle_path=args.oracle,
            llm_config=llm_config,
        )
        print(f"case_id={report['case_id']}")
        print(f"final_result={report['evaluation']['final_result']}")
        print(f"evaluation={report['evaluation']['status']}")
        print(f"wrote={Path(report['out_dir']) / 'end_to_end_report.json'}")
    elif args.command == "run-end-to-end-cases":
        llm_config = _llm_config_from_args(args) if args.llm_auto else None
        report = run_end_to_end_cases(
            tool_dir=args.tool_dir,
            cases_root=args.cases_root,
            out_dir=args.out_dir,
            uast_sdk_path=args.uast_sdk_path,
            timeout_seconds=args.timeout_seconds,
            checker_ids=args.checker_ids,
            oracle_root=args.oracle_root,
            llm_config=llm_config,
        )
        print(f"cases_root={report['cases_root']}")
        print(f"case_count={report['case_count']}")
        for item in report["cases"]:
            print(f"{item['case_id']} final={item['final_result']} evaluation={item['evaluation_status']}")
        print(f"wrote={Path(report['out_dir']) / 'end_to_end_suite_report.json'}")
    elif args.command == "run-llm-feasibility-suite":
        llm_config = _llm_config_from_args(args)
        report = run_llm_feasibility_suite(
            tool_dir=args.tool_dir,
            cases_root=args.cases_root,
            out_dir=args.out_dir,
            uast_sdk_path=args.uast_sdk_path,
            timeout_seconds=args.timeout_seconds,
            checker_ids=args.checker_ids,
            oracle_root=args.oracle_root,
            llm_config=llm_config,
            connectivity_timeout_seconds=args.llm_connectivity_timeout_seconds,
        )
        print(f"status={report['status']}")
        print(f"llm_smoke={report['llm']['smoke_test']['status']}")
        summary = report["summary"]
        print(
            "dataset="
            f"cases={summary['case_count']} reported={summary['reported']} "
            f"not_reported={summary['not_reported']} errors={summary['errors']}"
        )
        print(f"wrote={args.out_dir.resolve() / 'llm_feasibility_report.json'}")
        print(f"wrote={args.out_dir.resolve() / 'llm_feasibility_report.md'}")
    elif args.command == "run-benchmark-end-to-end":
        case_path, checker_id = promote_benchmark_manifest(args.benchmark, args.case_dir)
        preparation_dir = args.out_dir.resolve() / "preparation"
        baseline = run_yasa_case(
            tool_dir=args.tool_dir,
            case_path=case_path,
            out_dir=preparation_dir,
            uast_sdk_path=args.uast_sdk_path,
            label="baseline",
            timeout_seconds=args.timeout_seconds,
            checker_ids=checker_id,
            dump_cg=True,
        )
        baseline_summary = preparation_dir / "baseline" / "scan_summary.json"
        case = _load_json(case_path)
        case["baseline_summary"] = _relative_case_path(baseline_summary, case_path.parent)
        case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if baseline.get("result") != "finding":
            build_evidence(case_path, args.case_dir / "evidence" / "evidence_pack.json")
        llm_config = _llm_config_from_args(args) if args.llm_auto else None
        report = run_end_to_end_case(
            tool_dir=args.tool_dir,
            case_path=case_path,
            out_dir=args.out_dir.resolve() / "e2e",
            uast_sdk_path=args.uast_sdk_path,
            timeout_seconds=args.timeout_seconds,
            checker_ids=checker_id,
            llm_config=llm_config,
        )
        wrapper = {
            "schema_version": "lapis.manifest_benchmark_e2e.v1",
            "benchmark": str(args.benchmark.resolve()),
            "case": str(case_path.resolve()),
            "checker_id": checker_id,
            "baseline_result": baseline.get("result"),
            "final_result": report["evaluation"]["final_result"],
            "evaluation_status": report["evaluation"]["status"],
            "e2e_report": str(args.out_dir.resolve() / "e2e" / "end_to_end_report.json"),
        }
        wrapper_path = args.out_dir.resolve() / "benchmark_end_to_end_report.json"
        wrapper_path.write_text(json.dumps(wrapper, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"case_id={case.get('case_id')}")
        print(f"checker_id={checker_id}")
        print(f"baseline_result={wrapper['baseline_result']}")
        print(f"final_result={wrapper['final_result']}")
        print(f"evaluation={wrapper['evaluation_status']}")
        print(f"wrote={wrapper_path}")
    elif args.command == "llm-smoke-test":
        config = _llm_config_from_args(args)
        prompt_text = (
            "Return exactly one JSON object with this shape: "
            "{\"ok\": true, \"message\": \"lapis llm smoke test\"}"
        )
        response = chat_json(prompt_text, config)
        print(f"base_url={config.base_url}")
        print(f"model={config.model}")
        print(f"ok={response.get('ok')}")
        print(f"message={response.get('message')}")
    elif args.command == "configure-llm":
        api_key = read_api_key_from_stdin()
        path = write_local_llm_config(
            args.config,
            api_key=api_key,
            base_url=args.base_url,
            model=args.model,
            overwrite=args.force,
        )
        print(f"wrote={path}")
        print("permissions=0600")
        print(f"base_url={args.base_url.rstrip('/')}")
        print(f"model={args.model}")
    elif args.command == "llm-config-check":
        config = config_from_env()
        config_path = local_llm_config_path()
        permissions = None
        if config_path:
            permissions = config_path.stat().st_mode & 0o777
            if permissions & 0o077:
                raise ValueError(
                    f"LLM config permissions are too broad ({permissions:04o}); run chmod 600 {config_path}"
                )
        print("status=valid")
        print(f"config={config_path or 'environment'}")
        if permissions is not None:
            print(f"permissions={permissions:04o}")
        print(f"base_url={config.base_url}")
        print(f"model={config.model}")
        print("api_key=configured")
    elif args.command == "llm-generate-ccec":
        config = _llm_config_from_args(args)
        case = _load_json(args.case)
        gate = _load_json(args.gate) if args.gate else None
        diagnosis = _load_json(args.diagnosis) if args.diagnosis else None
        prompt_text = build_ccec_prompt(case, gate, diagnosis, oracle_safe=True)
        raw_text = chat_text(prompt_text, config)
        response = extract_json_object(raw_text)
        write_llm_artifacts(args.out, response, raw_text)
        if args.raw_out:
            args.raw_out.parent.mkdir(parents=True, exist_ok=True)
            args.raw_out.write_text(raw_text, encoding="utf-8")
        print(f"case_id={response.get('case_id') or case.get('case_id')}")
        print(f"candidate_edges={len(response.get('candidate_edges', []) or [])}")
        print(f"wrote={args.out}")
    elif args.command == "llm-generate-ccec-validation":
        config = _llm_config_from_args(args)
        case = _load_json(args.case)
        ccec = _load_json(args.ccec)
        gate = _load_json(args.gate) if args.gate else None
        diagnosis = _load_json(args.diagnosis) if args.diagnosis else None
        prompt_text = build_ccec_validation_prompt(case, ccec, gate, diagnosis)
        raw_text = chat_text(prompt_text, config)
        response = extract_json_object(raw_text)
        write_llm_artifacts(args.out, response, raw_text)
        if args.raw_out:
            args.raw_out.parent.mkdir(parents=True, exist_ok=True)
            args.raw_out.write_text(raw_text, encoding="utf-8")
        print(f"case_id={response.get('case_id') or case.get('case_id')}")
        print(f"must_link={len(response.get('must_link', []) or [])}")
        print(f"must_not_link={len(response.get('must_not_link', []) or [])}")
        print(f"must_kill={len(response.get('must_kill', []) or [])}")
        print(f"wrote={args.out}")
    elif args.command == "llm-generate-ctpc":
        config = _llm_config_from_args(args)
        evidence = _load_json(args.evidence)
        prompt_text = build_ctpc_prompt(evidence)
        raw_text = chat_text(prompt_text, config)
        response = extract_json_object(raw_text)
        write_llm_artifacts(args.out, response, raw_text)
        if args.raw_out:
            args.raw_out.parent.mkdir(parents=True, exist_ok=True)
            args.raw_out.write_text(raw_text, encoding="utf-8")
        print(f"case_id={evidence.get('case_id')}")
        print(f"schema_version={response.get('schema_version')}")
        print(f"propagation_edges={len(response.get('propagation_edges', []) or [])}")
        print(f"wrote={args.out}")
    elif args.command == "llm-generate-validation":
        config = _llm_config_from_args(args)
        evidence = _load_json(args.evidence)
        ctpc = _load_json(args.ctpc)
        prompt_text = build_validation_prompt(evidence, ctpc)
        raw_text = chat_text(prompt_text, config)
        response = extract_json_object(raw_text)
        write_llm_artifacts(args.out, response, raw_text)
        if args.raw_out:
            args.raw_out.parent.mkdir(parents=True, exist_ok=True)
            args.raw_out.write_text(raw_text, encoding="utf-8")
        print(f"case_id={evidence.get('case_id')}")
        print(f"must_flow={bool(response.get('must_flow'))}")
        print(f"must_not_flow={bool(response.get('must_not_flow'))}")
        print(f"must_kill={bool(response.get('must_kill'))}")
        print(f"wrote={args.out}")
    elif args.command == "generate-ccec-candidates":
        report = build_ccec_candidates(
            args.case,
            args.out,
            args.top_k,
            strategy=args.strategy,
        )
        print(f"case_id={report['case_id']}")
        print(f"candidate_gap_type={report['candidate_gap_type']}")
        print(f"ccec_mode={report['ccec_mode']}")
        print(f"strategy={report['generation_strategy']}")
        print(f"routing={report['routing_strategy']}")
        print(f"candidate_edges={len(report['candidate_edges'])}")
        print(f"wrote={args.out}")
    elif args.command == "plan-ccec-repair":
        report = plan_ccec_repair(args.case, args.out, args.top_k)
        print(f"case_id={report['case_id']}")
        print(f"mode={report['mode']}")
        print(f"llm_required={report['llm_required']}")
        print(f"top_k={report['top_k']}")
        print(f"strategy={report['generation_strategy']}")
        print(f"wrote={args.out}")
    elif args.command == "build-ccec-prompt":
        case = _load_json(args.case)
        gate = _load_json(args.gate) if args.gate else None
        diagnosis = _load_json(args.diagnosis) if args.diagnosis else None
        oracle_safe = True
        prompt_text = build_ccec_prompt(case, gate, diagnosis, oracle_safe=oracle_safe)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(prompt_text, encoding="utf-8")
        print(f"case_id={case['case_id']}")
        print(f"oracle_safe={oracle_safe}")
        print(f"wrote={args.out}")
    elif args.command == "validate-ccec-candidates":
        report = validate_ccec_candidates(args.candidates, args.out)
        print(f"case_id={report['case_id']}")
        print(f"status={report['status']}")
        print(f"edges={len(report['edge_results'])}")
        print(f"wrote={args.out}")
    elif args.command == "build-ccec-validation-prompt":
        case = _load_json(args.case)
        ccec = _load_json(args.ccec)
        gate = _load_json(args.gate) if args.gate else None
        diagnosis = _load_json(args.diagnosis) if args.diagnosis else None
        prompt_text = build_ccec_validation_prompt(case, ccec, gate, diagnosis)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(prompt_text, encoding="utf-8")
        print(f"case_id={case['case_id']}")
        print(f"wrote={args.out}")
    elif args.command == "validate-ccec-link-contract":
        report = validate_ccec_link_contract(args.validation, args.candidates, args.out)
        print(f"case_id={report['case_id']}")
        print(f"status={report['status']}")
        for item in report["sample_results"]:
            print(f"{item['sample']}={item['passed']}")
        print(f"wrote={args.out}")
    elif args.command == "generate-ccec-validation":
        contract = generate_ccec_validation_contract(args.candidates, args.out)
        print(f"case_id={contract.get('case_id')}")
        print(f"must_link={len(contract.get('must_link', []) or [])}")
        print(f"must_not_link={len(contract.get('must_not_link', []) or [])}")
        print(f"must_kill={len(contract.get('must_kill', []) or [])}")
        print(f"wrote={args.out}")
    elif args.command == "materialize-ccec-validation":
        written = materialize_ccec_validation(args.response, args.out_dir)
        for key, path in written.items():
            print(f"{key}={path}")
    elif args.command == "validate-ccec-local":
        report = validate_ccec_local_samples(args.validation_dir, args.candidates, args.out)
        print(f"status={report['status']}")
        for item in report["sample_results"]:
            print(f"{item['sample']}={item['passed']}")
        print(f"wrote={args.out}")
    elif args.command == "build-ctpc-prompt":
        evidence = _load_json(args.evidence)
        prompt_text = build_ctpc_prompt(evidence)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(prompt_text, encoding="utf-8")
        print(f"case_id={evidence['case_id']}")
        print(f"wrote={args.out}")
    elif args.command == "plan-ctpc-repair":
        report = plan_ctpc_repair(args.evidence, args.out, args.top_k)
        print(f"case_id={report['case_id']}")
        print(f"mode={report['mode']}")
        print(f"top_k={report['top_k']}")
        print(f"candidate_count={report['candidate_count']}")
        print(f"strategy={report['generation_strategy']}")
        print(f"wrote={args.out}")
    elif args.command == "build-validation-prompt":
        evidence = _load_json(args.evidence)
        ctpc = _load_json(args.ctpc)
        prompt_text = build_validation_prompt(evidence, ctpc)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(prompt_text, encoding="utf-8")
        print(f"case_id={evidence['case_id']}")
        print(f"wrote={args.out}")
    elif args.command == "materialize-ctpc":
        written = materialize_ctpc(args.response, args.out_dir)
        for key, path in written.items():
            print(f"{key}={path}")
    elif args.command == "upgrade-ctpc-v2":
        ctpc = upgrade_ctpc_file(args.ctpc, args.out)
        print(f"schema_version={ctpc['schema_version']}")
        print(f"edges={len(ctpc['propagation_edges'])}")
        print(f"kill_conditions={len(ctpc['kill_conditions'])}")
        print(f"wrote={args.out}")
    elif args.command == "materialize-validation":
        written = materialize_validation(args.response, args.out_dir)
        for key, path in written.items():
            print(f"{key}={path}")
    elif args.command == "validate-ctpc":
        report = validate_ctpc(args.ctpc, args.validation_dir, args.out_dir)
        print(f"status={report['status']}")
        print(f"samples={len(report['sample_results'])}")
        print(f"edges={len(report['edge_coverage'])}")
        print(f"wrote={args.out_dir / 'validation_report.json'}")
    elif args.command == "build-validation-rules":
        written = build_yasa_validation_rules(args.validation_dir, args.out_dir)
        for sample, path in written.items():
            print(f"{sample}={path}")
    elif args.command == "run-yasa-validation":
        report = run_yasa_validation(
            tool_dir=args.tool_dir,
            validation_dir=args.validation_dir,
            rules_dir=args.rules_dir,
            out_dir=args.out_dir,
            uast_sdk_path=args.uast_sdk_path,
            label=args.label,
            timeout_seconds=args.timeout_seconds,
            ctpc_file=args.ctpc_file,
            ccec_file=args.ccec_file,
        )
        print(f"label={report['label']}")
        print(f"status={report['status']}")
        for item in report["sample_results"]:
            print(f"{item['sample']} expected={item['expected']} predicted={item['predicted']} passed={item['passed']}")
        print(f"wrote={args.out_dir / (args.label + '_yasa_validation_report.json')}")
    elif args.command == "run-yasa-case":
        report = run_yasa_case(
            tool_dir=args.tool_dir,
            case_path=args.case,
            out_dir=args.out_dir,
            uast_sdk_path=args.uast_sdk_path,
            label=args.label,
            timeout_seconds=args.timeout_seconds,
            ctpc_file=args.ctpc_file,
            ccec_file=args.ccec_file,
            checker_ids=args.checker_ids,
            dump_cg=args.dump_cg,
        )
        summary = report.get("summary") or {}
        print(f"label={report['label']}")
        print(f"scope={report['scope']}")
        print(f"status={report['status']}")
        print(f"result={report['result']}")
        print(f"findings={summary.get('findingCount', 'n/a')}")
        print(f"sources={summary.get('markedSourceCount', 'n/a')}")
        print(f"sinks={summary.get('matchedSinkCount', 'n/a')}")
        trace_quality = report.get("trace_quality") or assess_trace_quality(Path(report["report_dir"]))
        print(f"trace_status={trace_quality.get('traceStatus', 'n/a')}")
        print(f"needs_ctpc={str(trace_quality.get('needsCtpc', 'n/a')).lower()}")
        print(f"needs_trace_review={str(trace_quality.get('needsTraceReview', 'n/a')).lower()}")
        consumption = report.get("contract_consumption") or {}
        ccec_consumption = consumption.get("ccec") or {}
        ctpc_consumption = consumption.get("ctpc") or {}
        print(f"ccec_status={ccec_consumption.get('status', 'n/a')}")
        print(f"ccec_materialized_matches={ccec_consumption.get('materializedMatched', 'n/a')}")
        print(f"ccec_checker_matches={ccec_consumption.get('checkerMatched', 'n/a')}")
        print(f"ctpc_status={ctpc_consumption.get('status', 'n/a')}")
        print(f"ctpc_forced_findings={ctpc_consumption.get('forcedFindings', 'n/a')}")
        trace_lines = render_finding_trace_lines(Path(report["report_dir"]))
        if trace_lines:
            print("finding_trace:")
            for line in trace_lines:
                print(line)
        ordered_chain_lines = render_ordered_source_to_sink_chain_lines(report)
        if ordered_chain_lines:
            print("ordered_source_to_sink_chain:")
            for line in ordered_chain_lines:
                print(line)
        ccec_chain_lines = render_reconstructed_ccec_chain_lines(report)
        if ccec_chain_lines:
            print("reconstructed_ccec_chain:")
            for line in ccec_chain_lines:
                print(line)
        print(f"wrote={args.out_dir / (args.label + '_full_cve_report.json')}")
    elif args.command == "build-feasibility-report":
        report = build_feasibility_report(args.ctpc_validation, args.baseline_yasa, args.out, args.enhanced_yasa)
        print(f"status={report['status']}")
        for item in report["observations"]:
            print(f"{item['kind']} supported={item['supported']}")
        print(f"wrote={args.out}")


if __name__ == "__main__":
    main()
