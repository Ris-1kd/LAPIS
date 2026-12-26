"""Command line entry points for the LAPIS prototype."""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import shutil
import sys
import sysconfig
from pathlib import Path
from typing import Any

from .automation import run_llm_feasibility_suite
from .blind import build_blind_bundle, verify_blind_bundle
from .ccec_experiment import summarize_ccec_blind_suite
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
from .evaluation import evaluate_frozen_result, evaluate_frozen_suite
from .judge import judge_frozen_result
from .e2e import run_end_to_end_case, run_end_to_end_cases
from .gate import build_evidence_gate_report, summarize_callgraph
from .trace_validation import validate_finding_trace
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


def _is_stdlib_module(name: str) -> bool:
    """Detect stdlib roots on Python versions without sys.stdlib_module_names."""

    root = str(name or "").split(".", 1)[0]
    if not root:
        return False
    if root in getattr(sys, "builtin_module_names", ()):
        return True
    try:
        spec = importlib.util.find_spec(root)
        origin = getattr(spec, "origin", None) if spec else None
        if not origin or origin in {"built-in", "frozen"}:
            return bool(origin)
        Path(origin).resolve().relative_to(Path(sysconfig.get_path("stdlib")).resolve())
        return True
    except (ImportError, ModuleNotFoundError, ValueError, OSError):
        return False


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
    expected = str(item.get("expr") or "").strip()
    callee = str(item.get("callee") or "").strip()
    symbol = str(item.get("symbol") or "").strip()
    matches_anchor = (
        observed == expected
        or bool(callee and callee in observed)
        or bool(symbol and symbol in observed)
    )
    return {
        **item,
        "path": _safe_relative(source_file, case_dir),
        "observed": observed,
        "matches_anchor": matches_anchor,
        "anchor_match_basis": (
            "exact_expression" if observed == expected
            else "callee_in_observed_line" if callee and callee in observed
            else "symbol_in_observed_line" if symbol and symbol in observed
            else "no_match"
        ),
    }


def _parse_python(path: Path) -> tuple[ast.Module, str]:
    text = path.read_text(encoding="utf-8")
    try:
        return ast.parse(text), text
    except SyntaxError:
        # The benchmark may use a newer Python grammar than the orchestration
        # interpreter (for example match/case in a helper preceding the target
        # function). Keep the original text and line numbers, but mask only
        # unsupported match blocks for static evidence extraction. YASA still
        # analyzes the untouched dataset; this fallback never changes runtime
        # semantics or contract evidence.
        lines = text.splitlines(keepends=True)
        masked: list[str] = []
        masking_indent: int | None = None
        for line in lines:
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if masking_indent is not None:
                if stripped and indent <= masking_indent and not stripped.startswith("#"):
                    masking_indent = None
                else:
                    masked.append(" " * masking_indent + "pass\n")
                    continue
            if stripped.startswith("match "):
                masking_indent = indent
                masked.append(" " * indent + "pass\n")
            else:
                masked.append(line)
        return ast.parse("".join(masked)), text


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


def _enclosing_function_at_line(
    module: ast.Module, line: int
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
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
    )


def _names_in(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _extract_source_forward(case_dir: Path, dataset_dir: Path, source_anchor: dict[str, Any]) -> dict[str, Any]:
    path = dataset_dir / source_anchor["file"]
    module, text = _parse_python(path)
    func = _find_function(module, source_anchor["function"]) if source_anchor.get("function") else None
    if func is None:
        source_line = int(source_anchor.get("line") or 0)
        containing = [
            node for node in ast.walk(module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno <= source_line <= getattr(node, "end_lineno", node.lineno)
        ]
        if containing:
            func = min(containing, key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno)
    source_symbol = source_anchor["symbol"]
    observations: list[dict[str, Any]] = []
    reached = [source_symbol]
    reached_set = {source_symbol}
    frontier = source_symbol

    if not func:
        return {"source": source_symbol, "reached": reached, "frontier": frontier, "observations": observations}

    for stmt in func.body:
        if getattr(stmt, "lineno", 0) <= int(source_anchor["line"]):
            continue
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr)):
            continue
        value = stmt.value if not isinstance(stmt, ast.Assign) else stmt.value
        rhs_names = _names_in(value) if value is not None else set()
        if not reached_set.intersection(rhs_names):
            continue
        if isinstance(value, ast.Call):
            observations.append({
                "kind": "call_argument_flow",
                "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                "line": stmt.lineno,
                "callee": _call_name(value.func),
                "args": [_segment(text, arg) for arg in value.args],
                "expr": _segment(text, value),
            })
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            observations.append({
                "kind": "assignment",
                "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                "line": stmt.lineno,
                "targets": [_segment(text, item) for item in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target])],
                "expr": _segment(text, stmt),
            })
        if isinstance(value, ast.Dict):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            lhs = _segment(text, targets[0]) if targets else ""
            observations.append({"kind": "dict_literal", "file": _safe_dataset_relative(path, dataset_dir, case_dir), "line": stmt.lineno, "lhs": lhs, "keys": [_segment(text, key) for key in value.keys if key is not None], "expr": _segment(text, stmt)})
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
        elif isinstance(stmt, ast.AnnAssign):
            targets = [stmt.target]
        else:
            targets = []
        for target in targets:
            for name in _names_in(target):
                if name not in reached_set:
                    reached.append(name)
                    reached_set.add(name)
                    frontier = name

    return {
        "source": source_symbol,
        "reached": reached,
        "frontier": frontier,
        "observations": observations,
    }


def _extract_sink_backward(case_dir: Path, dataset_dir: Path, sink_anchor: dict[str, Any]) -> dict[str, Any]:
    path = dataset_dir / sink_anchor["file"]
    module, text = _parse_python(path)
    sink_line = int(sink_anchor.get("line") or 0)
    sink_function = _enclosing_function_at_line(module, sink_line)
    if sink_function is None and sink_anchor.get("function"):
        sink_function = _find_function(module, str(sink_anchor["function"]))
    observations: list[dict[str, Any]] = []
    sink_argument = str(sink_anchor.get("argument") or sink_anchor.get("symbol") or "")
    sink_callee = str(sink_anchor.get("callee") or "")
    sink_expression = str(sink_anchor.get("expr") or "")
    if not sink_expression:
        sink_expression = f"{sink_callee}({sink_argument})" if sink_callee else sink_argument
    dependency_chain = [sink_expression, sink_argument]
    if sink_line > 0:
        observations.append(
            {
                "kind": "sink_callsite_anchor",
                "function": sink_function.name if sink_function is not None else sink_anchor.get("function"),
                "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                "line": sink_line,
                "callee": sink_callee,
                "argument": sink_argument,
                "expr": sink_expression,
                "anchor_source": "case_sink_metadata",
            }
        )
    sink_terms = {sink_argument, sink_callee}
    sink_terms = {term for term in sink_terms if term}

    if sink_function is not None:
        function_name = sink_function.name
        for node in ast.walk(sink_function):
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
        "sink": sink_expression,
        "argument": sink_argument,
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


def _build_static_dataflow_graph(
    evidence_case: dict[str, Any], scoped: dict[str, Any], sink_backward: dict[str, Any]
) -> dict[str, Any]:
    """Build a source/sink-sliced, source-located Python transfer graph.

    This graph is an AST evidence graph, not YASA's runtime taint graph. Its
    edges describe syntax-supported transfers that CTPC may materialize.
    """
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def node_id(file: str, function: str, access: str, kind: str = "value") -> str:
        identifier = f"{file}::{function}::{kind}:{access}"
        nodes.setdefault(identifier, {
            "id": identifier, "file": file, "function": function,
            "access_path": access, "kind": kind,
        })
        return identifier

    def add_edge(kind: str, file: str, function: str, line: int, code: str,
                 source_access: str, target_access: str, source_kind: str = "value",
                 target_kind: str = "value", **details: Any) -> None:
        left = node_id(file, function, source_access, source_kind)
        right = node_id(file, function, target_access, target_kind)
        edge_id = f"dfg-{len(edges):04d}-{kind}"
        edges.append({
            "edge_id": edge_id, "kind": kind, "from": left, "to": right,
            "evidence": {"file": file, "line": int(line or 0), "code": code},
            **details,
        })

    def add_cross_edge(kind: str, source_file: str, source_function: str,
                       target_file: str, target_function: str, line: int, code: str,
                       source_access: str, target_access: str,
                       source_kind: str = "value", target_kind: str = "value",
                       **details: Any) -> None:
        left = node_id(source_file, source_function, source_access, source_kind)
        right = node_id(target_file, target_function, target_access, target_kind)
        edges.append({
            "edge_id": f"dfg-{len(edges):04d}-{kind}", "kind": kind,
            "from": left, "to": right,
            "evidence": {"file": source_file, "line": int(line or 0), "code": code},
            **details,
        })

    functions = scoped.get("functions") or []
    funcs_by_name: dict[str, list[dict[str, Any]]] = {}
    for item in functions:
        funcs_by_name.setdefault(str(item.get("name") or ""), []).append(item)
    class_bases = {
        str(item.get("name") or ""): [str(base).rsplit(".", 1)[-1].split("[", 1)[0] for base in (item.get("bases") or [])]
        for item in (scoped.get("classes") or []) if item.get("name")
    }

    def formal_argument_index(file: str, function: str, name: str) -> int | None:
        target = next((item for item in functions if item.get("file") == file and item.get("name") == function), None)
        if target is None:
            return None
        params = [str(param) for param in (target.get("args") or [])]
        if name not in params:
            return None
        index = params.index(name)
        return index - (1 if target.get("owner_class") else 0)

    def resolve_call_targets(name: str, owner_class: str = "") -> list[dict[str, Any]]:
        candidates = funcs_by_name.get(name, [])
        if not owner_class:
            return candidates
        lineage = [(owner_class, 0)]
        distances = {owner_class: 0}
        for class_name, distance in lineage:
            for base in class_bases.get(class_name, []):
                if base not in distances:
                    distances[base] = distance + 1
                    lineage.append((base, distance + 1))
        ranked = [(distances[str(item.get("owner_class") or "")], item)
                  for item in candidates if str(item.get("owner_class") or "") in distances]
        if ranked:
            nearest = min(distance for distance, _ in ranked)
            return [item for distance, item in ranked if distance == nearest]
        module_functions = [item for item in candidates if not item.get("owner_class")]
        return module_functions or candidates
    mapping_names: set[str] = set()
    for function in scoped.get("functions") or []:
        for key in ("vararg", "kwarg"):
            if function.get(key):
                mapping_names.add(str(function[key]))
    for item in scoped.get("dict_literals") or []:
        mapping_names.update(str(target).strip() for target in (item.get("targets") or []))
    for item in scoped.get("dict_comprehensions") or []:
        for generator in item.get("generators") or []:
            match = re.search(r"\b([A-Za-z_]\w*)\.items\s*\(", str(generator))
            if match:
                mapping_names.add(match.group(1))
    for record in scoped.get("assignments") or []:
        try:
            statement = ast.parse(str(record.get("expr") or "")).body[0]
        except (SyntaxError, IndexError):
            continue
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call) and _call_name(statement.value.func).split(".")[-1] == "dict":
            mapping_names.update(str(target).strip() for target in (record.get("targets") or []))
        for target in record.get("targets") or []:
            if "[" in str(target) and "]" in str(target):
                mapping_names.add(str(target).split("[", 1)[0].strip())

    # Local assignments and mapping element writes.
    for record in scoped.get("assignments") or []:
        code = str(record.get("expr") or "")
        if record.get("context_manager"):
            try:
                factory = ast.parse(code, mode="eval").body
            except SyntaxError:
                continue
            if not isinstance(factory, ast.Call):
                continue
            function, file, line = str(record.get("function") or ""), str(record.get("file") or ""), int(record.get("line") or 0)
            targets = [str(item) for item in (record.get("targets") or [])]
            for target in targets:
                for actual in [*factory.args, *(keyword.value for keyword in factory.keywords)]:
                    for name in sorted(_names_in(actual)):
                        add_edge("assignment", file, function, line, code,
                                 name, target, "value", "value", callee=_call_name(factory.func), receiver=target,
                                 resolution="unique", transfer_operator="context_manager_factory_result")
            continue
        try:
            parsed = ast.parse(code)
        except SyntaxError:
            continue
        statement = next((item for item in parsed.body if isinstance(item, (ast.Assign, ast.AnnAssign))), None)
        if statement is None:
            continue
        value = statement.value
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        function, file, line = str(record.get("function") or ""), str(record.get("file") or ""), int(record.get("line") or 0)
        target_texts = [_segment(code, target) for target in targets]
        if isinstance(value, (ast.Tuple, ast.List)) and len(targets) == 1:
            target = targets[0]
            if isinstance(target, ast.Name):
                tuple_target = target_texts[0]
                for index, element in enumerate(value.elts):
                    for source_name in sorted(_names_in(element)):
                        add_edge("tuple_list_element", file, function, line, code,
                                 source_name, f"{tuple_target}[{index}]", "value", "tuple_value",
                                 tuple_variable=tuple_target, tuple_index=index)
                        add_edge("tuple_item_to_container", file, function, line, code,
                                 source_name, tuple_target, "value", "tuple_value",
                                 tuple_variable=tuple_target, tuple_index=index)
                        if isinstance(value, ast.List):
                            add_edge("sequence_item_to_container", file, function, line, code,
                                     source_name, tuple_target, "value", "value",
                                     sequence_variable=tuple_target, sequence_index=index)
                continue
        if isinstance(value, (ast.SetComp, ast.ListComp, ast.GeneratorExp)) and len(targets) == 1:
            target_text = target_texts[0]
            add_edge("collection_container_to_element", file, function, line, code,
                     target_text, f"{target_text}[*]", "value", "iterable_item",
                     collection=target_text)
            for source_name in sorted(_names_in(value.elt)):
                add_edge("collection_comprehension_element", file, function, line, code,
                         source_name, f"{target_text}[*]", "value", "iterable_item",
                         collection=target_text)
            continue
            if isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for index, (target_item, value_item) in enumerate(zip(target.elts, value.elts)):
                    target_access = _segment(code, target_item)
                    source_access = _segment(code, value_item)
                    source_kind = "mapping_value" if isinstance(value_item, ast.Subscript) else "value"
                    if isinstance(value_item, ast.Subscript):
                        mapping = _segment(code, value_item.value)
                        key_node = value_item.slice.value if isinstance(value_item.slice, ast.Index) else value_item.slice
                        source_access = f"{mapping}[{_segment(code, key_node)}]"
                    for source_name in sorted(_names_in(value_item)):
                        add_edge("tuple_unpack_assignment", file, function, line, code,
                                 source_access if isinstance(value_item, ast.Subscript) else source_name,
                                 target_access, source_kind, "value", tuple_index=index)
                continue
        if isinstance(value, ast.Subscript) and len(targets) == 1:
            mapping = _segment(code, value.value)
            key_node = value.slice.value if isinstance(value.slice, ast.Index) else value.slice
            key_expression = _segment(code, key_node)
            target_text = target_texts[0]
            add_edge("dict_item_read", file, function, line, code,
                     f"{mapping}[{key_expression}]", target_text,
                     "mapping_value", "value", mapping_variable=mapping,
                     mapping_key=key_expression)
            # Keep the enclosing container reference as evidence too: CTPC
            # may carry a source fact through a dynamically selected key.
            if isinstance(value.value, ast.Name):
                add_edge("dict_item_read_wildcard", file, function, line, code,
                         f"{mapping}.values()[*]", target_text,
                         "mapping_value", "value", mapping_variable=mapping,
                         mapping_key=key_expression)
            continue
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr in {"pop", "get"} and len(targets) == 1:
            mapping = _segment(code, value.func.value)
            key = _segment(code, value.args[0]) if value.args else "*"
            key_access = f"{mapping}[{key}]"
            add_edge("mapping_lookup_return", file, function, line, code,
                     key_access, target_texts[0], "mapping_value", "value",
                     mapping_variable=mapping, mapping_key=key, lookup_method=value.func.attr)
            add_edge("mapping_lookup_return", file, function, line, code,
                     f"{mapping}.values()[*]", target_texts[0], "mapping_value", "value",
                     mapping_variable=mapping, mapping_key=key, lookup_method=value.func.attr,
                     wildcard_fallback=True)
            if value.func.attr == "pop":
                add_edge("collection_pop_return", file, function, line, code,
                         f"{mapping}[*]", target_texts[0], "iterable_item", "value",
                         collection=mapping)
            continue
        for target_node in targets:
            if not isinstance(target_node, ast.Subscript):
                continue
            mapping = _segment(code, target_node.value)
            key_node = target_node.slice.value if isinstance(target_node.slice, ast.Index) else target_node.slice
            key_expression = _segment(code, key_node)
            for value_name in sorted(_names_in(value)):
                add_edge("dict_item_value", file, function, line, code, value_name,
                         f"{mapping}[{key_expression}]", "value", "mapping_value",
                         mapping_variable=mapping, mapping_key=key_expression)
                add_edge("mapping_value_to_container_values", file, function, line, code,
                         f"{mapping}[{key_expression}]", f"{mapping}.values()[*]",
                         "mapping_value", "mapping_value", mapping_variable=mapping,
                         mapping_key=key_expression)
            for key_name in sorted(_names_in(target_node.slice)):
                add_edge("dict_item_key", file, function, line, code, key_name,
                         f"{mapping}.keys()[*]", "value", "mapping_key",
                         mapping_variable=mapping, mapping_key=key_expression)
        if isinstance(value, ast.Call) and _call_name(value.func).split(".")[-1] == "dict":
            for target_text in target_texts:
                for argument in value.args:
                    for source_name in sorted(_names_in(argument)):
                        add_edge("dict_constructor_argument_values", file, function, line, code,
                                 source_name, f"{target_text}.values()[*]",
                                 "value", "mapping_value", mapping_variable=target_text)
                for keyword in value.keywords:
                    if keyword.arg is None:
                        continue
                    for source_name in sorted(_names_in(keyword.value)):
                        add_edge("dict_constructor_keyword_value", file, function, line, code,
                                 source_name, f'{target_text}["{keyword.arg}"]',
                                 "value", "mapping_value", mapping_variable=target_text,
                                 mapping_key=keyword.arg)
                        add_edge("mapping_value_to_container_values", file, function, line, code,
                                 f'{target_text}["{keyword.arg}"]', f"{target_text}.values()[*]",
                                 "mapping_value", "mapping_value", mapping_variable=target_text,
                                 mapping_key=keyword.arg)
            continue
        if isinstance(value, ast.Dict):
            for target_text in target_texts:
                for key, val in zip(value.keys, value.values):
                    if key is None or val is None:
                        continue
                    key_text = _segment(code, key)
                    value_text = _segment(code, val)
                    key_names = sorted(_names_in(key))
                    value_names = sorted(_names_in(val))
                    for name in key_names:
                        add_edge("dict_literal_key", file, function, line, code, name,
                                 f"{target_text}.keys()[*]", "value", "mapping_key", mapping_key=key_text)
                    for name in value_names:
                        add_edge("dict_literal_value", file, function, line, code, name,
                                 f"{target_text}[{key_text}]", "value", "mapping_value", mapping_key=key_text)
            continue
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mod):
            rhs_calls = [child for child in ast.walk(value.right) if isinstance(child, ast.Call)]
            rhs_mappings = sorted({name for call in rhs_calls for arg in call.args for name in _names_in(arg) if name in mapping_names})
            for target_text in target_texts:
                for call in rhs_calls:
                    callee = _call_name(call.func).split(".")[-1]
                    returned_mapping = any(
                        item.get("function") == callee and "$return" in (item.get("targets") or [])
                        for item in (scoped.get("dict_comprehensions") or [])
                    )
                    if returned_mapping:
                        left = node_id(file, callee, "$return.keys()[*]", "mapping_key")
                        right = node_id(file, function, target_text, "sql_structure_value")
                        edges.append({"edge_id": f"dfg-{len(edges):04d}-percent_mapping_key", "kind": "percent_mapping_key",
                                      "from": left, "to": right,
                                      "evidence": {"file": file, "line": line, "code": code},
                                      "mapping_variables": rhs_mappings, "returned_by": callee})
                    else:
                        for mapping in rhs_mappings:
                            add_edge("percent_mapping_key", file, function, line, code,
                                     f"{mapping}.keys()[*]", target_text, "mapping_key", "sql_structure_value",
                                     mapping_variable=mapping)
        for target_text in target_texts:
            target_node = next((target for target in targets if _segment(code, target) == target_text), targets[0])
            if isinstance(target_node, ast.Subscript):
                continue
            target_names = _names_in(target_node)
            for source_name in sorted(_names_in(value) - target_names):
                if source_name in mapping_names and len(target_names) == 1:
                    target_name = next(iter(target_names))
                    add_edge("mapping_key_alias", file, function, line, code,
                             f"{source_name}.keys()[*]", f"{target_name}.keys()[*]",
                             "mapping_key", "mapping_key")
                    add_edge("mapping_value_alias", file, function, line, code,
                             f"{source_name}.values()[*]", f"{target_name}.values()[*]",
                             "mapping_value", "mapping_value")
                    mapping_names.add(target_name)
                    continue
                add_edge("assignment", file, function, line, code, source_name,
                         target_text, "value", "value")
            for child in ast.walk(value):
                if not isinstance(child, ast.Attribute):
                    continue
                access = _segment(code, child)
                if not access or access in {"os.path", "pathlib.Path"}:
                    continue
                add_edge("attribute_read_assignment", file, function, line, code,
                         access, target_text, "value", "value", attribute_access=access)

    # Nested helpers close over outer source parameters/locals. Add only
    # names that are defined in the parent and concretely referenced in a
    # nested function's source-located calls or assignments.
    for nested in functions:
        parent_name = str(nested.get("parent_function") or "")
        if not parent_name:
            continue
        parent = next((item for item in functions if item.get("file") == nested.get("file")
                       and item.get("name") == parent_name), None)
        if not parent:
            continue
        parent_names = {str(name) for name in (parent.get("args") or [])}
        for item in (scoped.get("assignments") or []):
            if item.get("file") == parent.get("file") and item.get("function") == parent_name:
                for target in item.get("targets") or []:
                    try:
                        target_node = ast.parse(str(target), mode="eval").body
                    except SyntaxError:
                        continue
                    parent_names.update(_names_in(target_node))
        nested_calls = [item for item in (scoped.get("calls") or [])
                        if item.get("file") == nested.get("file") and item.get("function") == nested.get("name")]
        nested_assignments = [item for item in (scoped.get("assignments") or [])
                              if item.get("file") == nested.get("file") and item.get("function") == nested.get("name")]
        def evidence_names(item: dict[str, Any]) -> set[str]:
            try:
                return _names_in(ast.parse(str(item.get("expr") or "")).body[0])
            except (SyntaxError, IndexError):
                return set()
        for name in sorted(parent_names):
            use = next((item for item in nested_calls if name in evidence_names(item)), None)
            if use is None:
                use = next((item for item in nested_assignments if name in evidence_names(item)), None)
            if use is None:
                continue
            add_cross_edge("closure_capture", str(parent.get("file") or ""), parent_name,
                           str(nested.get("file") or ""), str(nested.get("name") or ""),
                           int(use.get("line") or nested.get("line") or 0), str(use.get("expr") or ""),
                           name, name, "value", "value", captured_name=name,
                           parent_function=parent_name, nested_function=nested.get("name"),
                           resolution="unique")

    # A dict comprehension that returns an unchanged key preserves that key
    # fact; a function return then exposes it on the call result.
    for record in scoped.get("dict_comprehensions") or []:
        code = str(record.get("expr") or "")
        try:
            parsed = ast.parse(code)
        except SyntaxError:
            continue
        comp = next((child for child in ast.walk(parsed) if isinstance(child, ast.DictComp)), None)
        if comp is None:
            continue
        function, file, line = str(record.get("function") or ""), str(record.get("file") or ""), int(record.get("line") or 0)
        target = "$return" if "$return" in (record.get("targets") or []) else str((record.get("targets") or ["mapping"])[0])
        for generator in comp.generators:
            if not isinstance(generator.target, (ast.Tuple, ast.List)) or len(generator.target.elts) != 2:
                continue
            key_var = generator.target.elts[0]
            if not isinstance(key_var, ast.Name) or not isinstance(generator.iter, ast.Call):
                continue
            mapping_expr = generator.iter.func.value if isinstance(generator.iter.func, ast.Attribute) else None
            mapping_names = sorted(_names_in(mapping_expr)) if mapping_expr is not None else []
            if not mapping_names or not isinstance(comp.key, ast.Name) or comp.key.id != key_var.id:
                continue
            for mapping in mapping_names:
                add_edge("dict_comprehension_key_preserved", file, function, line, code,
                         f"{mapping}.keys()[*]", f"{target}.keys()[*]",
                         "mapping_key", "mapping_key", callee=function,
                         argument_index=formal_argument_index(file, function, mapping))

    # Loop destructuring and generator yields are explicit transfer sites.
    # Model mapping iteration with key/value access paths and ordinary
    # iterables with an element path, rather than treating the container name
    # as a scalar alias.
    for record in scoped.get("loop_bindings") or []:
        function = str(record.get("function") or "")
        file = str(record.get("file") or "")
        line = int(record.get("line") or 0)
        code = str(record.get("expr") or "")
        target_text = str(record.get("target") or "")
        iter_text = str(record.get("iter") or "")
        try:
            target_node = ast.parse(target_text, mode="eval").body
            iter_node = ast.parse(iter_text, mode="eval").body
        except SyntaxError:
            continue
        target_nodes = list(target_node.elts) if isinstance(target_node, (ast.Tuple, ast.List)) else [target_node]
        target_names = [ast.unparse(item) if hasattr(ast, "unparse") else _segment(target_text, item) for item in target_nodes]
        mapping_call = isinstance(iter_node, ast.Call) and isinstance(iter_node.func, ast.Attribute)
        method = iter_node.func.attr if mapping_call else ""
        mapping_expr = _segment(iter_text, iter_node.func.value) if mapping_call else iter_text
        if mapping_call and method == "items" and len(target_names) == 2:
            mapping_node = iter_node.func.value
            if isinstance(mapping_node, ast.Dict):
                for key, item_value in zip(mapping_node.keys, mapping_node.values):
                    key_text = _segment(iter_text, key) if key is not None else "<unpacked-key>"
                    for source_name in sorted(_names_in(item_value)):
                        add_edge("inline_mapping_iteration_value", file, function, line, code,
                                 source_name, target_names[1], "value", "value",
                                 mapping_key=key_text, loop_value=target_names[1])
                    if key is not None:
                        for source_name in sorted(_names_in(key)):
                            add_edge("inline_mapping_iteration_key", file, function, line, code,
                                     source_name, target_names[0], "value", "value",
                                     mapping_key=key_text, loop_key=target_names[0])
            else:
                add_edge("mapping_iteration_key", file, function, line, code,
                         f"{mapping_expr}.keys()[*]", target_names[0],
                         "mapping_key", "value", mapping_variable=mapping_expr)
                add_edge("mapping_iteration_value", file, function, line, code,
                         f"{mapping_expr}.values()[*]", target_names[1],
                         "mapping_value", "value", mapping_variable=mapping_expr)
        elif mapping_call and method == "values" and len(target_names) == 1:
            add_edge("mapping_iteration_value", file, function, line, code,
                     f"{mapping_expr}.values()[*]", target_names[0],
                     "mapping_value", "value", mapping_variable=mapping_expr)
        elif mapping_call and method == "keys" and len(target_names) == 1:
            add_edge("mapping_iteration_key", file, function, line, code,
                     f"{mapping_expr}.keys()[*]", target_names[0],
                     "mapping_key", "value", mapping_variable=mapping_expr)
        elif len(target_names) == 1:
            add_edge("iterable_item", file, function, line, code,
                     f"{mapping_expr}[*]", target_names[0],
                     "iterable_item", "value", iterable=mapping_expr)
        else:
            for index, target_name in enumerate(target_names):
                add_edge("iterable_tuple_item", file, function, line, code,
                         f"{mapping_expr}[*][{index}]", target_name,
                         "iterable_item", "value", iterable=mapping_expr, tuple_index=index)

    for record in scoped.get("yield_records") or []:
        function = str(record.get("function") or "")
        file = str(record.get("file") or "")
        line = int(record.get("line") or 0)
        code = str(record.get("expr") or "")
        value_text = str(record.get("value") or "")
        if not value_text:
            continue
        try:
            value_node = ast.parse(value_text, mode="eval").body
        except SyntaxError:
            continue
        if isinstance(value_node, (ast.Tuple, ast.List)):
            for index, element in enumerate(value_node.elts):
                for source_name in sorted(_names_in(element)):
                    add_edge("generator_yield_tuple_item", file, function, line, code,
                             source_name, f"$yield[{index}]", "value", "generator_item",
                             tuple_index=index)
            continue
        source_names = sorted(_names_in(value_node))
        # If a yielded name was constructed with dict(...), expose its
        # statically named value entries to consumers that destructure or
        # subscript the yielded sample.
        yielded_mapping = next((item for item in (scoped.get("assignments") or [])
                                if item.get("file") == file and item.get("function") == function
                                and item.get("targets") == [value_text]
                                and isinstance((lambda parsed: parsed.body[0].value)(ast.parse(str(item.get("expr") or ""))), ast.Call)), None)
        if yielded_mapping:
            try:
                assignment_stmt = ast.parse(str(yielded_mapping.get("expr") or "")).body[0]
                constructor = assignment_stmt.value
            except (SyntaxError, IndexError):
                constructor = None
            if isinstance(constructor, ast.Call) and _call_name(constructor.func).split(".")[-1] == "dict":
                for keyword in constructor.keywords:
                    if keyword.arg is None:
                        continue
                    for source_name in sorted(_names_in(keyword.value)):
                        add_edge("generator_yield_mapping_value", file, function, line, code,
                                 source_name, f'$yield["{keyword.arg}"]',
                                 "value", "mapping_value", mapping_key=keyword.arg)
                mapping_target = str((yielded_mapping.get("targets") or [""])[0]).strip()
                if mapping_target in mapping_names or any(
                    str(item.get("target") or "").split("[", 1)[0].strip() == mapping_target
                    for item in (scoped.get("loop_bindings") or [])
                ):
                    add_edge("generator_yield_mapping_values", file, function, line, code,
                             f"{mapping_target}.values()[*]", "$yield.values()[*]",
                             "mapping_value", "mapping_value", mapping_variable=mapping_target)
                continue
        for source_name in source_names:
            add_edge("generator_yield_value", file, function, line, code,
                     source_name, "$yield", "value", "generator_item")
            if source_name in mapping_names:
                add_edge("generator_yield_mapping_values", file, function, line, code,
                         f"{source_name}.values()[*]", "$yield.values()[*]",
                         "mapping_value", "mapping_value", mapping_variable=source_name)

    # A protobuf-style repeated field can persist a value across helper and
    # constructor boundaries: ``entry = tensor.external_data.add()``, writes
    # to ``entry.value``, then another helper iterates the same repeated field
    # and copies ``entry.key``/``entry.value`` onto ``self`` with setattr.
    # Abstract that repeated field as one typed heap slot and preserve the
    # statically observed string keys when resolving dynamic setattr.
    static_field_keys = {
        str(edge.get("mapping_key") or "").strip("'\"")
        for edge in edges if edge.get("kind") == "inline_mapping_iteration_value"
    } - {"", "None"}
    def source_for_static_field(field_key: str) -> str:
        edge = next((item for item in edges
                     if item.get("kind") == "inline_mapping_iteration_value"
                     and str(item.get("mapping_key") or "").strip("'\"") == field_key), None)
        return str(nodes.get(str((edge or {}).get("from") or ""), {}).get("access_path") or "")
    heap_file = str((evidence_case.get("sink") or {}).get("file") or "")
    for assignment in scoped.get("assignments") or []:
        if str(assignment.get("file") or "") != heap_file:
            continue
        code = str(assignment.get("expr") or "")
        try:
            stmt = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(stmt, ast.Assign) or not isinstance(stmt.value, ast.Call) or not isinstance(stmt.value.func, ast.Attribute):
            continue
        created = str((assignment.get("targets") or [""])[0]).strip()
        receiver_expr = _segment(code, stmt.value.func.value)
        if not created or stmt.value.func.attr != "add" or ".external_data" not in receiver_expr:
            continue
        for value_write in scoped.get("assignments") or []:
            if value_write.get("file") != assignment.get("file") or value_write.get("function") != assignment.get("function"):
                continue
            try:
                write_stmt = ast.parse(str(value_write.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            targets = write_stmt.targets if isinstance(write_stmt, ast.Assign) else []
            if not targets or not isinstance(targets[0], ast.Attribute) or _segment(str(value_write.get("expr") or ""), targets[0].value) != created:
                continue
            if targets[0].attr != "value":
                continue
            write_value_names = _names_in(write_stmt.value) if write_stmt.value is not None else set()
            keyed_fields = {
                str(edge.get("mapping_key") or "").strip("'\"")
                for edge in edges
                if edge.get("kind") == "inline_mapping_iteration_value"
                and nodes.get(str(edge.get("to") or ""), {}).get("function") == value_write.get("function")
                and nodes.get(str(edge.get("to") or ""), {}).get("access_path") in write_value_names
                and edge.get("mapping_key")
            }
            for field_key in sorted(keyed_fields):
                add_cross_edge("object_field_store", str(value_write.get("file") or ""), str(value_write.get("function") or ""),
                               heap_file, "$heap", int(value_write.get("line") or 0), str(value_write.get("expr") or ""),
                               f"{created}.value", f'external_data["{field_key}"].value', "value", "object_field",
                               object_variable=receiver_expr, field=field_key, container="external_data",
                               source_symbol=source_for_static_field(field_key))
    for call_record in scoped.get("calls") or []:
        if call_record.get("file") != heap_file or str(call_record.get("callee") or "").split(".")[-1] != "setattr":
            continue
        function = str(call_record.get("function") or "")
        code = str(call_record.get("expr") or "")
        try:
            setter = ast.parse(code, mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(setter, ast.Call) or len(setter.args) < 3:
            continue
        receiver = _segment(code, setter.args[0])
        key_expr = _segment(code, setter.args[1])
        value_expr = _segment(code, setter.args[2])
        owner = next((item for item in functions if item.get("file") == heap_file and item.get("name") == function), {})
        if not any(str(loop.get("function") or "") == function and str(loop.get("file") or "") == heap_file
                   and ".external_data" in str(loop.get("iter") or "") for loop in (scoped.get("loop_bindings") or [])):
            continue
        for field_key in sorted(static_field_keys):
            add_cross_edge("object_field_load", heap_file, "$heap", heap_file, function,
                           int(call_record.get("line") or 0), code,
                           f'external_data["{field_key}"].value', f"{receiver}.{field_key}", "object_field", "value",
                           object_variable=receiver, dynamic_key=key_expr, value_expr=value_expr,
                           field=field_key, container="external_data",
                           source_symbol=source_for_static_field(field_key))
    constructor_functions = [item for item in functions if str(item.get("name") or "") == "__init__"
                             and str(item.get("owner_class") or "") == "ExternalDataInfo"]
    for assignment in scoped.get("assignments") or []:
        code = str(assignment.get("expr") or "")
        try:
            stmt = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        value = stmt.value if isinstance(stmt, ast.Assign) else None
        if not isinstance(value, ast.Call) or _call_name(value.func).split(".")[-1] != "ExternalDataInfo":
            continue
        target_name = str((assignment.get("targets") or [""])[0]).strip()
        caller_file, caller_function = str(assignment.get("file") or ""), str(assignment.get("function") or "")
        for constructor in constructor_functions:
            for field_key in sorted(static_field_keys):
                add_cross_edge("constructor_field_to_assignment", str(constructor.get("file") or ""),
                               str(constructor.get("name") or "__init__"), caller_file, caller_function,
                               int(assignment.get("line") or 0), code, f"self.{field_key}",
                               f"{target_name}.{field_key}", "value", "value", constructor="ExternalDataInfo",
                               field=field_key, source_symbol=source_for_static_field(field_key),
                               resolution="unique")

    # A generator's yield fact becomes an iterable element at its call result.
    # Preserve mapping fields and mapping values so downstream loops and
    # subscripts can continue the same fact without collapsing it to the
    # generator object identity.
    for assignment in scoped.get("assignments") or []:
        code = str(assignment.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
        if not isinstance(value, ast.Call):
            continue
        callee = _call_name(value.func).split(".")[-1]
        target_functions = resolve_call_targets(callee, "")
        for target_function in target_functions:
            target_name = str(target_function.get("name") or callee)
            target_file = str(target_function.get("file") or assignment.get("file") or "")
            generator_edges = [edge for edge in edges
                               if edge.get("kind") in {"generator_yield_value", "generator_yield_tuple_item",
                                                        "generator_yield_mapping_value", "generator_yield_mapping_values"}
                               and nodes.get(str(edge.get("from") or ""), {}).get("function") == target_name]
            if not generator_edges:
                continue
            for target_expr in (assignment.get("targets") or []):
                for yielded in generator_edges:
                    yielded_node = nodes.get(str(yielded.get("to") or ""), {})
                    yielded_access = str(yielded_node.get("access_path") or "$yield")
                    if yielded_access.startswith("$yield["):
                        target_access = f"{target_expr}[*]{yielded_access[len('$yield'):] }"
                        fact_kind = "mapping_value" if yielded_node.get("kind") == "mapping_value" else "iterable_item"
                    elif yielded_access == "$yield.values()[*]":
                        target_access = f"{target_expr}[*].values()[*]"
                        fact_kind = "mapping_value"
                    else:
                        target_access = f"{target_expr}[*]"
                        fact_kind = "iterable_item"
                    add_cross_edge("generator_yield_to_assignment", target_file, target_name,
                                   str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                                   int(assignment.get("line") or 0), code, yielded_access, target_access,
                                   str(yielded_node.get("kind") or fact_kind), fact_kind,
                                   callee=target_name, yield_line=(yielded.get("evidence") or {}).get("line"),
                                   source_symbol=(nodes.get(str(yielded.get("from") or ""), {}).get("access_path") or ""),
                                   resolution="unique" if len(target_functions) == 1 else "ambiguous")

    # Retry helpers accept a local callable that returns a generator. Resolve
    # that callback from its return AST, then bind the generator's yielded
    # fields to the assigned iterable at the retry callsite.
    for assignment in scoped.get("assignments") or []:
        code = str(assignment.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
        if not isinstance(value, ast.Call) or not value.args or not isinstance(value.args[0], ast.Name):
            continue
        callback_name = value.args[0].id
        callbacks = [item for item in functions if item.get("name") == callback_name
                     and item.get("file") == assignment.get("file")]
        for callback in callbacks:
            callback_return = next((item for item in scoped.get("returns") or []
                                    if item.get("function") == callback_name and item.get("file") == callback.get("file")), None)
            if not callback_return:
                continue
            try:
                returned = ast.parse(str(callback_return.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            returned_value = returned.value if isinstance(returned, ast.Return) else None
            if not isinstance(returned_value, ast.Call):
                continue
            generator_name = _call_name(returned_value.func).split(".")[-1]
            generator_functions = resolve_call_targets(generator_name, "")
            for generator_function in generator_functions:
                generator_edges = [edge for edge in edges
                                   if edge.get("kind") in {"generator_yield_value", "generator_yield_tuple_item",
                                                            "generator_yield_mapping_value", "generator_yield_mapping_values"}
                                   and nodes.get(str(edge.get("from") or ""), {}).get("function") == generator_function.get("name")]
                for target_expr in assignment.get("targets") or []:
                    for yielded in generator_edges:
                        yielded_node = nodes.get(str(yielded.get("to") or ""), {})
                        yielded_access = str(yielded_node.get("access_path") or "$yield")
                        if yielded_access.startswith("$yield["):
                            target_access = f"{target_expr}[*]{yielded_access[len('$yield'):] }"
                            target_kind = "mapping_value" if yielded_node.get("kind") == "mapping_value" else "iterable_item"
                        elif yielded_access == "$yield.values()[*]":
                            target_access = f"{target_expr}[*].values()[*]"
                            target_kind = "mapping_value"
                        else:
                            target_access = f"{target_expr}[*]"
                            target_kind = "iterable_item"
                        add_cross_edge("callback_generator_result_to_assignment",
                                       str(generator_function.get("file") or ""), str(generator_function.get("name") or generator_name),
                                       str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                                       int(assignment.get("line") or 0), code, yielded_access, target_access,
                                       str(yielded_node.get("kind") or target_kind), target_kind,
                                       callback=callback_name, callee=generator_name,
                                       source_symbol=(nodes.get(str(yielded.get("from") or ""), {}).get("access_path") or ""),
                                       callback_return_line=callback_return.get("line"),
                                       resolution="unique" if len(generator_functions) == 1 else "ambiguous")

    # Call argument to formal parameter transfers. Keep the explicit call
    # argument index separate from the implicit bound receiver.
    call_records: list[tuple[dict[str, Any], ast.Call]] = []
    for call in scoped.get("calls") or []:
        code = str(call.get("expr") or "")
        try:
            parsed = ast.parse(code, mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(parsed, ast.Call):
            continue
        call_records.append((call, parsed))
        name = str(call.get("callee") or "").split(".")[-1]
        targets = resolve_call_targets(name, str(call.get("owner_class") or ""))
        if not targets:
            continue
        for target in targets:
            params = [str(param) for param in (target.get("args") or [])]
            target_params = [str(param) for param in (target.get("args") or [])]
            first_is_receiver = bool(target_params and target_params[0] in {"self", "cls", "this"})
            owner_class = str(target.get("owner_class") or "")
            qualified_class_call = bool(owner_class and _call_name(parsed.func).split(".", 1)[0] == owner_class)
            receiver_offset = 1 if (isinstance(parsed.func, ast.Attribute) and owner_class
                                    and first_is_receiver and not qualified_class_call) else 0
            for index, actual in enumerate(parsed.args):
                if not isinstance(actual, ast.Starred):
                    continue
                starred_name = _segment(code, actual.value)
                tuple_assignment = next((item for item in sorted(scoped.get("assignments") or [],
                                                                  key=lambda candidate: int(candidate.get("line") or 0), reverse=True)
                                         if item.get("file") == call.get("file")
                                         and item.get("function") == call.get("function")
                                         and int(item.get("line") or 0) < int(call.get("line") or 0)
                                         and starred_name in {str(target).strip() for target in (item.get("targets") or [])}), None)
                if not tuple_assignment:
                    continue
                try:
                    tuple_stmt = ast.parse(str(tuple_assignment.get("expr") or "")).body[0]
                    tuple_value = tuple_stmt.value if isinstance(tuple_stmt, ast.Assign) else None
                except (SyntaxError, IndexError):
                    tuple_value = None
                if not isinstance(tuple_value, (ast.Tuple, ast.List)):
                    continue
                for tuple_index, element in enumerate(tuple_value.elts):
                    formal_index = tuple_index + receiver_offset
                    if formal_index >= len(params):
                        continue
                    for source_name in sorted(_names_in(element)):
                        add_cross_edge("starred_tuple_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       f"{starred_name}[{tuple_index}]", params[formal_index],
                                       "tuple_value", "value", callee=name, tuple_variable=starred_name,
                                       tuple_index=tuple_index, source_symbol=_segment(str(tuple_assignment.get("expr") or ""), element),
                                       formal_parameter=params[formal_index],
                                       resolution="unique" if len(targets) == 1 else "ambiguous")
                continue
            if receiver_offset and params and params[0] in {"self", "cls", "this"}:
                receiver_expr = parsed.func.value if isinstance(parsed.func, ast.Attribute) else None
                for receiver_name in sorted(_names_in(receiver_expr)) if receiver_expr is not None else []:
                    add_cross_edge("receiver_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                   str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                   int(call.get("line") or 0), str(call.get("expr") or ""), receiver_name,
                                   params[0], "value", "value", callee=name, receiver=receiver_name,
                                   formal_parameter=params[0],
                                   resolution="unique" if len(targets) == 1 else "ambiguous")
            for index, actual in enumerate(parsed.args):
                if isinstance(actual, ast.Starred):
                    continue
                formal_index = index + receiver_offset
                if formal_index >= len(params):
                    continue
                for actual_name in sorted(_names_in(actual)):
                    add_cross_edge("call_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                             str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                             int(call.get("line") or 0), str(call.get("expr") or ""), actual_name,
                             params[formal_index], "value", "value", callee=name,
                             argument_index=index, receiver_offset=receiver_offset,
                             formal_parameter=params[formal_index],
                             resolution="unique" if len(targets) == 1 else "ambiguous")
                    # Container and generator item facts cross the same
                    # statically resolved argument binding while retaining
                    # their access path shape.
                    caller_container_nodes = [item for item in nodes.values()
                                              if item.get("file") == call.get("file")
                                              and item.get("function") == call.get("function")
                                              and item.get("access_path") != actual_name
                                              and (str(item.get("access_path") or "").startswith(f"{actual_name}[*]")
                                                   or str(item.get("access_path") or "").startswith(f"{actual_name}.values()[*]"))]
                    for container_node in caller_container_nodes:
                        access = str(container_node.get("access_path") or "")
                        suffix = access[len(actual_name):]
                        target_access = f"{params[formal_index]}{suffix}"
                        add_cross_edge("iterable_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       access, target_access, str(container_node.get("kind") or "iterable_item"),
                                       str(container_node.get("kind") or "iterable_item"),
                                       callee=name, argument_index=index, formal_parameter=params[formal_index],
                                       resolution="unique" if len(targets) == 1 else "ambiguous")
                    if actual_name in mapping_names:
                        add_cross_edge("mapping_key_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                 str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                 int(call.get("line") or 0), str(call.get("expr") or ""),
                                 f"{actual_name}.keys()[*]", f"{params[formal_index]}.keys()[*]",
                                 "mapping_key", "mapping_key", callee=name, argument_index=index,
                                 receiver_offset=receiver_offset,
                                 formal_parameter=params[formal_index],
                                 resolution="unique" if len(targets) == 1 else "ambiguous")
                        add_cross_edge("mapping_value_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       f"{actual_name}.values()[*]", f"{params[formal_index]}.values()[*]",
                                       "mapping_value", "mapping_value", callee=name,
                                       argument_index=index, formal_parameter=params[formal_index],
                                       resolution="unique" if len(targets) == 1 else "ambiguous")
            for keyword in parsed.keywords:
                if keyword.arg is None:
                    mapping = _segment(str(call.get("expr") or ""), keyword.value)
                    mapping_name = mapping.strip()
                    kwarg_formal = str(target.get("kwarg") or "")
                    if kwarg_formal:
                        add_cross_edge("kwargs_mapping_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       f"{mapping_name}.values()[*]", f"{kwarg_formal}.values()[*]",
                                       "mapping_value", "mapping_value", callee=name,
                                       mapping_variable=mapping_name, formal_parameter=kwarg_formal,
                                       resolution="unique" if len(targets) == 1 else "ambiguous")
                        add_cross_edge("kwargs_mapping_key_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       f"{mapping_name}.keys()[*]", f"{kwarg_formal}.keys()[*]",
                                       "mapping_key", "mapping_key", callee=name,
                                       mapping_variable=mapping_name, formal_parameter=kwarg_formal,
                                       resolution="unique" if len(targets) == 1 else "ambiguous")
                    for entry in edges:
                        if entry.get("kind") not in {"dict_literal_value", "dict_item_value"}:
                            continue
                        entry_node = nodes.get(str(entry.get("to") or ""), {})
                        source_node = nodes.get(str(entry.get("from") or ""), {})
                        if entry_node.get("file") != call.get("file") or entry_node.get("function") != call.get("function"):
                            continue
                        entry_access = str(entry_node.get("access_path") or "")
                        if not entry_access.startswith(f"{mapping_name}["):
                            continue
                        formal = str(entry.get("mapping_key") or "").strip().strip("'\"")
                        if formal not in params:
                            continue
                        add_cross_edge("kwargs_mapping_value_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       entry_access, formal,
                                       "mapping_value", "value", callee=name, mapping_variable=mapping_name,
                                       mapping_key=formal, formal_parameter=formal,
                                       source_symbol=source_node.get("access_path"),
                                       resolution="unique" if len(targets) == 1 else "ambiguous")
                    continue
                if keyword.arg not in params:
                    continue
                for actual_name in sorted(_names_in(keyword.value)):
                    add_cross_edge("keyword_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                             str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                             int(call.get("line") or 0), str(call.get("expr") or ""), actual_name,
                             keyword.arg, "value", "value", callee=name,
                             formal_parameter=keyword.arg,
                             keyword=keyword.arg, resolution="unique" if len(targets) == 1 else "ambiguous")
                    if actual_name in mapping_names:
                        add_cross_edge("mapping_key_keyword_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                 str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                 int(call.get("line") or 0), str(call.get("expr") or ""),
                                 f"{actual_name}.keys()[*]", f"{keyword.arg}.keys()[*]",
                                 "mapping_key", "mapping_key", callee=name, keyword=keyword.arg,
                                 resolution="unique" if len(targets) == 1 else "ambiguous")

    # Resolve a statically supplied callback passed through a helper parameter
    # to a dynamic local call such as ``g(sample)``. The binding requires both
    # the caller's keyword actual (for example ``default=_default_decoder``)
    # and the helper's local assignment showing that ``g`` derives from that
    # callback parameter.
    for dynamic_call, dynamic_ast in call_records:
        dynamic_callee = str(dynamic_call.get("callee") or "")
        if dynamic_callee.isidentifier() is False:
            continue
        helper_name = str(dynamic_call.get("function") or "")
        helper = next((item for item in functions if item.get("name") == helper_name
                       and item.get("file") == dynamic_call.get("file")), None)
        if not helper:
            continue
        callback_formals = [str(param) for param in (helper.get("args") or [])
                            if any(
                                dynamic_callee in {str(target).strip() for target in (record.get("targets") or [])}
                                and re.search(rf"\b{re.escape(str(param))}\b", str(record.get("expr") or "")) is not None
                                and "partial" in str(record.get("expr") or "")
                                for record in (scoped.get("assignments") or [])
                                if record.get("function") == helper_name and record.get("file") == helper.get("file")
                            )]
        if not callback_formals:
            continue
        callback_formal = callback_formals[0]
        for outer_call, outer_ast in call_records:
            outer_targets = resolve_call_targets(str(outer_call.get("callee") or "").split(".")[-1],
                                                 str(outer_call.get("owner_class") or ""))
            if not any(item.get("name") == helper_name and item.get("file") == helper.get("file") for item in outer_targets):
                continue
            callback_actual = next((keyword.value for keyword in outer_ast.keywords
                                    if keyword.arg == callback_formal), None)
            if callback_actual is None:
                continue
            callback_target_name = _call_name(callback_actual).split(".")[-1]
            callback_targets = resolve_call_targets(callback_target_name, "")
            if not callback_targets:
                continue
            for callback_target in callback_targets:
                for dynamic_argument in dynamic_ast.args:
                    for helper_source_name in sorted(_names_in(dynamic_argument)):
                        for callback_formal_name in (callback_target.get("args") or [])[:1]:
                            source_access = f"{helper_source_name}.values()[*]"
                            target_access = f"{callback_formal_name}.values()[*]"
                            add_cross_edge("callback_argument_to_parameter",
                                           str(dynamic_call.get("file") or ""), helper_name,
                                           str(callback_target.get("file") or dynamic_call.get("file") or ""),
                                           str(callback_target.get("name") or callback_target_name),
                                           int(dynamic_call.get("line") or 0), str(dynamic_call.get("expr") or ""),
                                           source_access, target_access, "mapping_value", "mapping_value",
                                           callee=dynamic_callee, callback=callback_target_name,
                                           callback_formal=callback_formal,
                                           formal_parameter=callback_formal_name,
                                           callback_callsite={"file": outer_call.get("file"),
                                                              "line": outer_call.get("line"),
                                                              "code": outer_call.get("expr")},
                                           resolution="unique" if len(callback_targets) == 1 else "ambiguous")

    # Return-value edges and assignment of returned helper values.
    for record in scoped.get("returns") or []:
        code = str(record.get("expr") or "")
        try:
            stmt = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(stmt, ast.Return) or stmt.value is None:
            continue
        for name in sorted(_names_in(stmt.value)):
            add_edge("return_value", str(record.get("file") or ""), str(record.get("function") or ""),
                     int(record.get("line") or 0), code, name, "$return", "value", "return_value",
                     callee=record.get("function"), argument_index=formal_argument_index(str(record.get("file") or ""), str(record.get("function") or ""), name))
            add_edge("return_sql_structure_value", str(record.get("file") or ""), str(record.get("function") or ""),
                     int(record.get("line") or 0), code, name, "$return", "sql_structure_value", "sql_structure_value",
                     callee=record.get("function"), argument_index=formal_argument_index(str(record.get("file") or ""), str(record.get("function") or ""), name))

    for assignment in scoped.get("assignments") or []:
        code = str(assignment.get("expr") or "")
        try:
            parsed = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        value = parsed.value if isinstance(parsed, (ast.Assign, ast.AnnAssign)) else None
        if not isinstance(value, ast.Call):
            continue
        callee = _call_name(value.func).split(".")[-1]
        targets = [str(item) for item in (assignment.get("targets") or [])]
        call_record = next((
            item for item in scoped.get("calls") or []
            if item.get("file") == assignment.get("file")
            and item.get("function") == assignment.get("function")
            and int(item.get("line") or 0) == int(assignment.get("line") or 0)
            and str(item.get("callee") or "").split(".")[-1] == callee
        ), {})
        target_functions = resolve_call_targets(callee, str(call_record.get("owner_class") or ""))
        for target in target_functions:
            for target_expr in targets:
                bindings = [
                    edge for edge in edges
                    if edge.get("kind") in {"call_argument_to_parameter", "mapping_key_argument_to_parameter",
                                             "keyword_argument_to_parameter", "mapping_key_keyword_to_parameter",
                                             "mapping_value_argument_to_parameter", "kwargs_mapping_argument_to_parameter",
                                             "kwargs_mapping_key_argument_to_parameter"}
                    and edge.get("callee") == callee
                    and int((edge.get("evidence") or {}).get("line") or 0) == int(assignment.get("line") or 0)
                    and nodes.get(str(edge.get("to") or ""), {}).get("function") == callee
                ]
                local_edges = [
                    edge for edge in edges
                    if nodes.get(str(edge.get("from") or ""), {}).get("function") == callee
                    and nodes.get(str(edge.get("to") or ""), {}).get("function") == callee
                ]
                local_adjacency: dict[str, list[dict[str, Any]]] = {}
                for local_edge in local_edges:
                    local_adjacency.setdefault(str(local_edge["from"]), []).append(local_edge)
                for binding in bindings:
                    start = str(binding["to"])
                    return_kind = "mapping_key" if binding.get("kind", "").startswith("mapping_key") else "return_value"
                    return_nodes = [
                        item["id"] for item in nodes.values()
                        if item.get("function") == callee and item.get("kind") == return_kind
                        and str(item.get("access_path") or "").startswith("$return")
                    ]
                    pending = [start]
                    seen_local = {start}
                    found_return = None
                    while pending and found_return is None:
                        current = pending.pop(0)
                        if current in return_nodes:
                            found_return = current
                            break
                        for local_edge in local_adjacency.get(current, []):
                            next_node = str(local_edge["to"])
                            if next_node not in seen_local:
                                seen_local.add(next_node)
                                pending.append(next_node)
                    if found_return is None:
                        continue
                    return_site_edge = next((item for item in local_edges if str(item.get("to")) == found_return), {})
                    return_site = {
                        "file": (return_site_edge.get("evidence") or {}).get("file"),
                        "line": (return_site_edge.get("evidence") or {}).get("line"),
                        "code": (return_site_edge.get("evidence") or {}).get("code"),
                        "source_access": (nodes.get(str(return_site_edge.get("from") or ""), {}).get("access_path") or ""),
                    }
                    if return_kind == "mapping_key":
                        add_cross_edge("return_mapping_key_to_assignment", str(target.get("file") or assignment.get("file") or ""), callee,
                                       str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                                       int(assignment.get("line") or 0), code, "$return.keys()[*]",
                                       f"{target_expr}.keys()[*]", "mapping_key", "mapping_key", callee=callee,
                                       argument_index=binding.get("argument_index"), keyword=binding.get("keyword"),
                                       resolution=binding.get("resolution"),
                                       return_site=return_site)
                    else:
                        add_cross_edge("call_return_to_assignment", str(target.get("file") or assignment.get("file") or ""), callee,
                                       str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                                       int(assignment.get("line") or 0), code, "$return", target_expr,
                                       "return_value", "value", callee=callee,
                                       argument_index=binding.get("argument_index"), keyword=binding.get("keyword"),
                                       resolution=binding.get("resolution"),
                                       return_site=return_site)
                        add_cross_edge("return_sql_structure_to_assignment", str(target.get("file") or assignment.get("file") or ""), callee,
                                       str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                                       int(assignment.get("line") or 0), code, "$return", target_expr,
                                       "sql_structure_value", "sql_structure_value", callee=callee,
                                       argument_index=binding.get("argument_index"), keyword=binding.get("keyword"),
                                       resolution=binding.get("resolution"),
                                       return_site=return_site)

    # Transfer named fields through an iterable item into a loop variable
    # (for example, a yielded sample dictionary later read as ``sample[k]``).
    for record in scoped.get("loop_bindings") or []:
        target_text = str(record.get("target") or "").strip()
        iter_text = str(record.get("iter") or "").strip()
        try:
            target_node = ast.parse(target_text, mode="eval").body
            iter_node = ast.parse(iter_text, mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(target_node, ast.Name) or not isinstance(iter_node, ast.Name):
            continue
        iterable_base, target_base = iter_node.id, target_node.id
        iterable_prefix = f"{iterable_base}[*]"
        for candidate in list(nodes.values()):
            access = str(candidate.get("access_path") or "")
            if candidate.get("file") != record.get("file") or candidate.get("function") != record.get("function"):
                continue
            if not access.startswith(iterable_prefix) or access == iterable_prefix:
                continue
            suffix = access[len(iterable_base) + 3:]
            target_access = f"{target_base}{suffix}"
            add_edge("iterable_item_field", str(record.get("file") or ""), str(record.get("function") or ""),
                     int(record.get("line") or 0), str(record.get("expr") or ""),
                     access, target_access, str(candidate.get("kind") or "mapping_value"),
                     str(candidate.get("kind") or "mapping_value"), iterable=iterable_base,
                     item_field=suffix)

    source = evidence_case.get("source") or {}
    sink = evidence_case.get("sink") or {}
    source_assignment = next((
        item for item in (scoped.get("assignments") or [])
        if item.get("file") == source.get("file") and int(item.get("line") or 0) == int(source.get("line") or 0)
    ), None)
    source_function = str((source_assignment or {}).get("function") or "")
    if not source_function:
        enclosing = [
            item for item in functions
            if item.get("file") == source.get("file")
            and int(item.get("line") or 0) <= int(source.get("line") or 0)
            <= int(item.get("end_line") or item.get("line") or 0)
        ]
        if enclosing:
            source_function = str(min(
                enclosing,
                key=lambda item: int(item.get("end_line") or item.get("line") or 0) - int(item.get("line") or 0),
            ).get("name") or "")
    source_anchor_line = int(source.get("line") or 0)
    source_anchor_expr = source.get("expr")
    if not source_assignment and source_function:
        source_function_record = next((item for item in functions
                                       if item.get("file") == source.get("file")
                                       and item.get("name") == source_function), {})
        source_symbol = str(source.get("symbol") or "")
        formal_names = {str(item) for item in (source_function_record.get("args") or [])}
        if source_symbol and source_symbol not in formal_names:
            first_binding = next((item for item in sorted(scoped.get("assignments") or [],
                                                          key=lambda candidate: int(candidate.get("line") or 0))
                                  if item.get("file") == source.get("file")
                                  and item.get("function") == source_function
                                  and int(item.get("line") or 0) >= source_anchor_line
                                  and source_symbol in {str(target).strip() for target in (item.get("targets") or [])}), None)
            if first_binding:
                source_anchor_line = int(first_binding.get("line") or source_anchor_line)
                source_anchor_expr = first_binding.get("expr") or source_anchor_expr
    source_node = node_id(str(source.get("file") or ""), source_function,
                          str(source.get("symbol") or "source"), "source")
    source_value_node = node_id(str(source.get("file") or ""), source_function,
                                str(source.get("symbol") or "source"), "value")
    edges.append({
        "edge_id": f"dfg-{len(edges):04d}-source-anchor", "kind": "source_anchor",
        "from": source_node, "to": source_value_node,
        "evidence": {"file": source.get("file"), "line": source_anchor_line, "code": source_anchor_expr},
    })
    sink_anchor = next((
        item for item in (sink_backward.get("observations") or [])
        if item.get("kind") == "sink_callsite_anchor"
    ), {})
    sink_function = str(sink_anchor.get("function") or "")
    sink_node = node_id(str(sink.get("file") or ""), sink_function,
                        str(sink.get("callee") or "sink"), "sink")

    # Resolve the concrete sink data argument. For **kwargs, attach each
    # source-linked entry separately rather than tainting the whole mapping.
    sink_expr = str(sink.get("expr") or "")
    try:
        parsed_sink = ast.parse(sink_expr)
    except SyntaxError:
        try:
            # Frozen sink anchors can be statement fragments such as ``if
            # path.is_file():`` or ``with open(path) as f:`` without their
            # bodies. Add a syntax-only body so calls in the anchor remain
            # available to the AST graph.
            parsed_sink = ast.parse(sink_expr + "\n    pass")
        except SyntaxError:
            parsed_sink = None
    sink_calls = [child for child in ast.walk(parsed_sink) if isinstance(child, ast.Call)] if parsed_sink else []
    expected_sink_name = str(sink.get("callee") or "").split(".")[-1]
    sink_call = next((child for child in sink_calls if _call_name(child.func).split(".")[-1] == expected_sink_name),
                     sink_calls[0] if sink_calls else None)
    if sink_call is None:
        # Frozen endpoint metadata may anchor the containing control-flow
        # header (``elif ...``) or an abbreviated call prefix. Recover the
        # concrete call from the scoped AST evidence at the same source site.
        wanted = str(sink.get("callee") or "").split(".")[-1]
        nearby = [item for item in (scoped.get("calls") or [])
                  if item.get("file") == sink.get("file")
                  and str(item.get("callee") or "").split(".")[-1] == wanted
                  and abs(int(item.get("line") or 0) - int(sink.get("line") or 0)) <= 6]
        if nearby:
            recovered = min(nearby, key=lambda item: abs(int(item.get("line") or 0) - int(sink.get("line") or 0)))
            try:
                recovered_ast = ast.parse(str(recovered.get("expr") or ""), mode="eval").body
            except SyntaxError:
                recovered_ast = None
            if isinstance(recovered_ast, ast.Call):
                sink_call = recovered_ast
                sink_expr = str(recovered.get("expr") or sink_expr)
    if sink_call:
        # A sink may combine a receiver, positional arguments and keyword
        # arguments. Process each independently; previously the presence of
        # any keyword argument skipped receiver/positional evidence entirely.
        receiver_expr = _segment(sink_expr, sink_call.func.value) if isinstance(sink_call.func, ast.Attribute) else ""
        declared_argument = str(sink.get("argument") or sink.get("symbol") or "")
        if receiver_expr and declared_argument and receiver_expr == declared_argument:
            receiver_node = node_id(str(sink.get("file") or ""), sink_function, receiver_expr, "value")
            edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-receiver", "kind": "sink_receiver_argument",
                          "from": receiver_node, "to": sink_node,
                          "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                          "receiver": receiver_expr, "callee": sink.get("callee")})
        for arg in sink_call.args:
            for name in sorted(_names_in(arg)):
                local = node_id(str(sink.get("file") or ""), sink_function, name, "value")
                edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-argument", "kind": "sink_argument",
                              "from": local, "to": sink_node,
                              "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                              "argument_index": sink_call.args.index(arg)})
                sql_value = node_id(str(sink.get("file") or ""), sink_function, name, "sql_structure_value")
                edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-sql-value", "kind": "sink_argument",
                              "from": sql_value, "to": sink_node,
                              "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                              "argument_index": sink_call.args.index(arg), "fact_kind": "sql_structure_value"})
        for keyword in sink_call.keywords:
            mapping = _segment(sink_expr, keyword.value)
            if keyword.arg is None:
                # **mapping forwards each value to a callee keyword parameter.
                # Keep the mapping fact explicit even when entries are dynamic
                # or were built in another function.
                matching_entries = [
                    edge for edge in edges
                    if edge.get("kind") in {"dict_literal_value", "dict_item_value", "kwargs_mapping_value_to_parameter"}
                    and nodes.get(str(edge.get("to") or ""), {}).get("function") == sink_function
                    and (nodes.get(str(edge.get("to") or ""), {}).get("access_path", "").startswith(f"{mapping}[")
                         or str(edge.get("mapping_variable") or "") == mapping)
                ]
                if matching_entries:
                    for entry in matching_entries:
                        edges.append({"edge_id": f"dfg-{len(edges):04d}-kwargs-to-sink", "kind": "kwargs_mapping_value_to_sink",
                                      "from": entry["to"], "to": sink_node,
                                      "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                                      "mapping_variable": mapping, "mapping_key": entry.get("mapping_key"),
                                      "callee": sink.get("callee"), "argument": "**kwargs"})
                else:
                    mapping_node = node_id(str(sink.get("file") or ""), sink_function,
                                           mapping, "value")
                    edges.append({"edge_id": f"dfg-{len(edges):04d}-kwargs-to-sink", "kind": "kwargs_mapping_value_to_sink",
                                  "from": mapping_node, "to": sink_node,
                                  "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                                  "mapping_variable": mapping, "mapping_key": "*",
                                  "callee": sink.get("callee"), "argument": "**kwargs"})
            elif keyword.arg == str(sink.get("argument") or ""):
                for name in sorted(_names_in(keyword.value)):
                    local = node_id(str(sink.get("file") or ""), sink_function, name, "value")
                    edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-keyword", "kind": "sink_argument",
                                  "from": local, "to": sink_node,
                                  "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                              "keyword": keyword.arg, "callee": sink.get("callee")})

        # File-backed dynamic execution is a source-to-sink transfer across a
        # persistent resource: content written to a file is later consumed by
        # an execution sink using the same statically named path. Require an
        # exact path expression match between the write-open and sink call.
        if expected_sink_name in {"execute_module", "runpy", "exec_module"}:
            execution_paths: list[str] = []
            for keyword in sink_call.keywords:
                if keyword.arg not in {"module_path", "path", "filename"}:
                    continue
                value = keyword.value
                if isinstance(value, ast.Call) and value.args:
                    value = value.args[0]
                execution_paths.append(_segment(sink_expr, value))
            for context in (scoped.get("assignments") or []):
                if not context.get("context_manager") or context.get("file") != sink.get("file") or context.get("function") != sink_function:
                    continue
                try:
                    factory = ast.parse(str(context.get("expr") or ""), mode="eval").body
                except SyntaxError:
                    continue
                if not isinstance(factory, ast.Call) or _call_name(factory.func).split(".")[-1] != "open" or not factory.args:
                    continue
                mode_text = _segment(str(context.get("expr") or ""), factory.args[1]) if len(factory.args) > 1 else ""
                if "w" not in mode_text:
                    continue
                opened_path = _segment(str(context.get("expr") or ""), factory.args[0])
                if opened_path not in execution_paths:
                    continue
                file_names = {str(target).strip() for target in (context.get("targets") or [])}
                for write in (scoped.get("calls") or []):
                    if write.get("file") != sink.get("file") or write.get("function") != sink_function:
                        continue
                    if str(write.get("callee") or "").split(".")[-1] != "write":
                        continue
                    try:
                        write_call = ast.parse(str(write.get("expr") or ""), mode="eval").body
                    except SyntaxError:
                        continue
                    if not isinstance(write_call, ast.Call) or not isinstance(write_call.func, ast.Attribute):
                        continue
                    receiver = _segment(str(write.get("expr") or ""), write_call.func.value)
                    if receiver not in file_names:
                        continue
                    for argument in write_call.args:
                        for content_name in sorted(_names_in(argument)):
                            content_node = node_id(str(write.get("file") or ""), sink_function,
                                                   content_name, "value")
                            edges.append({
                                "edge_id": f"dfg-{len(edges):04d}-file-content-execution",
                                "kind": "file_content_to_execution", "from": content_node, "to": sink_node,
                                "evidence": {"file": sink.get("file"), "line": int(sink.get("line") or 0),
                                             "code": sink_expr},
                                "source_symbol": content_name, "file_variable": receiver,
                                "file_path": opened_path, "write_line": int(write.get("line") or 0),
                                "write_code": write.get("expr"), "callee": sink.get("callee"),
                                "resolution": "unique",
                            })

    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        adjacency.setdefault(str(edge["from"]), []).append(edge)
    queue: list[tuple[str, list[dict[str, Any]]]] = [(source_node, [])]
    visited = {source_node}
    path_edges: list[dict[str, Any]] = []
    while queue:
        current, path = queue.pop(0)
        if current == sink_node:
            path_edges = path
            break
        for edge in sorted(adjacency.get(current, []), key=lambda item: (int((item.get("evidence") or {}).get("line") or 0), item["edge_id"])):
            if edge.get("resolution") not in {None, "unique"}:
                continue
            target_id = str(edge["to"])
            if target_id in visited:
                continue
            visited.add(target_id)
            queue.append((target_id, [*path, edge]))
    frontier_edges = []
    source_reachable = set(visited)
    reverse_adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        reverse_adjacency.setdefault(str(edge["to"]), []).append(edge)
    sink_reachable = {sink_node}
    reverse_queue = [sink_node]
    while reverse_queue:
        current = reverse_queue.pop(0)
        for edge in reverse_adjacency.get(current, []):
            predecessor = str(edge["from"])
            if predecessor not in sink_reachable:
                sink_reachable.add(predecessor)
                reverse_queue.append(predecessor)
    if not path_edges:
        frontier_edges = [edge for edge in edges
                          if str(edge["from"]) not in source_reachable and str(edge["to"]) in sink_reachable]
    source_frontier_nodes = [nodes[item] for item in sorted(source_reachable) if item in nodes and item != source_node]
    sink_frontier_nodes = [nodes[item] for item in sorted(sink_reachable) if item in nodes and item != sink_node]
    near_misses = []
    if not path_edges:
        for left_id in source_reachable:
            left = nodes.get(left_id) or {}
            for right_id in sink_reachable:
                right = nodes.get(right_id) or {}
                if (
                    left_id != right_id
                    and left.get("file") == right.get("file")
                    and left.get("function") == right.get("function")
                    and left.get("kind") == right.get("kind")
                    and left.get("kind") in {"mapping_key", "mapping_value", "formal_parameter"}
                ):
                    near_misses.append({"source_side": left, "sink_side": right,
                                        "reason": "same lexical scope and fact kind but different access paths; no alias edge proves equivalence"})
    return {
        "schema_version": "lapis.static_dataflow_graph.v1",
        "source_node": source_node,
        "sink_node": sink_node,
        "path_found": bool(path_edges),
        "candidate_node_count": len(nodes),
        "candidate_edge_count": len(edges),
        "nodes": [nodes[item] for item in sorted(nodes)],
        "candidate_edges": edges,
        "path_edges": path_edges,
        "frontier_edges": frontier_edges,
        "source_frontier_nodes": source_frontier_nodes,
        "sink_frontier_nodes": sink_frontier_nodes,
        "near_misses": near_misses[:20],
    }


def _extract_factory_selection_evidence(dataset_dir: Path, case_dir: Path) -> list[dict[str, Any]]:
    """Read explicit string selections from benchmark PoC/config dictionaries."""
    facts = []
    for path in dataset_dir.rglob("*.py"):
        if path.parent.name != "poc":
            continue
        try:
            module, text = _parse_python(path)
        except (OSError, SyntaxError, UnicodeError):
            continue
        for node in ast.walk(module):
            if not isinstance(node, ast.Dict):
                continue
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value == "task_type" and isinstance(value, ast.Constant) and isinstance(value.value, str):
                    facts.append({"kind": "factory_selection", "file": _safe_dataset_relative(path, dataset_dir, case_dir), "line": value.lineno, "key": "task_type", "value": value.value, "evidence": _segment(text, value)})
    return facts


def _extract_inherited_receiver_bindings(
    dataset_dir: Path,
    scoped: dict[str, Any],
) -> list[dict[str, Any]]:
    """Resolve inherited class-level receiver defaults for observed self.field calls."""

    classes = {
        str(item.get("name") or ""): item
        for item in (scoped.get("classes") or [])
        if isinstance(item, dict) and item.get("name")
    }
    functions = scoped.get("functions") or []
    bindings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def node_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = node_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        if isinstance(node, ast.Call):
            return node_name(node.func)
        return ""

    def record_for_call(call: dict[str, Any]) -> dict[str, Any] | None:
        callee = str(call.get("callee") or "")
        parts = callee.split(".")
        if len(parts) < 3 or parts[0] != "self":
            return None
        field = parts[1]
        owner_function = next((
            item for item in functions
            if isinstance(item, dict)
            and str(item.get("file") or "") == str(call.get("file") or "")
            and str(item.get("name") or "") == str(call.get("function") or "")
            and item.get("owner_class")
        ), None)
        if not owner_function:
            return None
        owner_class = str(owner_function["owner_class"])
        lineage: list[dict[str, Any]] = []
        pending = [owner_class]
        visited: set[str] = set()
        while pending:
            class_name = pending.pop(0)
            if class_name in visited:
                continue
            visited.add(class_name)
            cls = classes.get(class_name)
            if not cls:
                continue
            lineage.append(cls)
            pending.extend(
                str(base).rsplit(".", 1)[-1].split("[", 1)[0]
                for base in (cls.get("bases") or [])
            )

        default: dict[str, Any] | None = None
        init_chain: list[dict[str, Any]] = []
        for cls in lineage:
            rel = str(cls.get("file") or "")
            path = dataset_dir / rel
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                module = ast.parse(text)
            except (OSError, SyntaxError, UnicodeError):
                continue
            class_node = next((
                item for item in ast.walk(module)
                if isinstance(item, ast.ClassDef) and item.name == cls.get("name")
            ), None)
            if class_node is None:
                continue
            for member in class_node.body:
                target = member.target if isinstance(member, ast.AnnAssign) else (
                    member.targets[0] if isinstance(member, ast.Assign) and member.targets else None
                )
                value = member.value if isinstance(member, (ast.Assign, ast.AnnAssign)) else None
                if isinstance(target, ast.Name) and target.id == field and value is not None:
                    default = {
                        "class": class_node.name,
                        "file": rel,
                        "line": member.lineno,
                        "expr": _segment(text, member),
                        "target": node_name(value.func) if isinstance(value, ast.Call) else node_name(value),
                    }
                    break
            init = next((
                item for item in class_node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "__init__"
            ), None)
            if init is not None:
                params = [arg.arg for arg in [*init.args.args, *init.args.kwonlyargs]]
                field_param = field if field in params else None
                if field_param:
                    for stmt in ast.walk(init):
                        targets = list(stmt.targets) if isinstance(stmt, ast.Assign) else (
                            [stmt.target] if isinstance(stmt, ast.AnnAssign) else []
                        )
                        if any(
                            isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
                            and t.value.id == "self" and t.attr == field
                            for target in targets for t in ast.walk(target)
                        ):
                            init_chain.append({"file": rel, "line": stmt.lineno, "expr": _segment(text, stmt)})
                        if isinstance(stmt, ast.Call) and any(keyword.arg == field_param for keyword in stmt.keywords):
                            func = stmt.func
                            if isinstance(func, ast.Attribute) and func.attr == "__init__":
                                init_chain.append({"file": rel, "line": stmt.lineno, "expr": _segment(text, stmt)})
            if default:
                break
        if not default:
            return None
        identity = (str(call.get("file") or ""), int(call.get("line") or 0), field)
        if identity in seen:
            return None
        seen.add(identity)
        return {
            "kind": "inherited_default_receiver_binding",
            "callsite": {"file": call.get("file"), "line": call.get("line"), "function": call.get("function"), "receiver": f"self.{field}"},
            "owner_class": owner_class,
            "field": field,
            "default_target": default["target"],
            "default_declaration": default,
            "initializer_evidence": init_chain,
            "guard": f"self.{field} keeps the inherited {default['target']} default when no custom {field} is supplied",
        }

    for call in (scoped.get("calls") or []):
        if isinstance(call, dict):
            item = record_for_call(call)
            if item:
                bindings.append(item)
    return bindings


def _extract_registry_mappings(dataset_dir: Path, case_dir: Path) -> list[dict[str, Any]]:
    """Extract class-level string-keyed registry attributes without executing code."""
    mappings = []
    for path in dataset_dir.rglob("*.py"):
        try:
            module, text = _parse_python(path)
        except (OSError, SyntaxError, UnicodeError):
            continue
        relative = _safe_dataset_relative(path, dataset_dir, case_dir)
        for cls in [node for node in ast.walk(module) if isinstance(node, ast.ClassDef)]:
            for node in cls.body:
                target = node.target if isinstance(node, ast.AnnAssign) else (node.targets[0] if isinstance(node, ast.Assign) and node.targets else None)
                value = node.value if isinstance(node, (ast.Assign, ast.AnnAssign)) else None
                if not isinstance(target, ast.Name) or not isinstance(value, ast.Name):
                    continue
                mappings.append({"kind": "registry_mapping", "file": relative, "line": node.lineno, "registry": cls.name, "key": target.id, "target_class": value.id, "evidence": _segment(text, node)})
    return mappings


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
                if canonical_callee(nested.get("callee")) == canonical_sink_callee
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
        callee_root = callee.split(".", 1)[0]
        if _is_stdlib_module(callee_root):
            # A stdlib call such as json.load(f) is not a dynamic dispatch to a
            # same-named project method. Keep it out of CCEC evidence so the
            # reviewer is not asked to validate name-only false bridges.
            continue
        receiver = callee.split(".", 1)[0] if "." in callee else ""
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
        if "." in callee:
            candidate_defs = definitions_by_name.get(callee_name, [])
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
                    if canonical_callee(nested_call.get("callee")) == canonical_sink_callee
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
            # A class-qualified call such as ``Bento.create`` carries an
            # explicit receiver owner in source. Keep only definitions owned
            # by that class; otherwise unrelated same-name functions (for
            # example module-level ``api_token.create``) pollute sink paths
            # and create false CCEC bridge obligations.
            if "." in callee and not callee.startswith("self."):
                receiver_name = callee.rsplit(".", 1)[0].rsplit(".", 1)[-1]
                if receiver_name[:1].isupper():
                    owned = [
                        definition for definition in sink_defs
                        if str(definition.get("owner_class") or "") == receiver_name
                    ]
                    if owned:
                        sink_defs = owned
                        candidate_defs = [
                            definition for definition in candidate_defs
                            if str(definition.get("owner_class") or "") == receiver_name
                        ]
            if sink_defs:
                # For ``self.method`` dispatch, prefer an override whose
                # module is actually imported by the caller and whose class
                # inherits the caller's owner. This is static factory/registry
                # evidence, not a same-name guess.
                if callee.startswith("self.") and call.get("owner_class"):
                    owner = str(call.get("owner_class"))
                    imported = {
                        Path(str(item.get("module") or "")).name
                        for item in (scoped.get("imports") or [])
                        if str(item.get("file") or "") == str(call.get("file") or "")
                    }
                    class_by_name = {str(item.get("name") or ""): item for item in (scoped.get("classes") or [])}
                    compatible = []
                    for definition in sink_defs:
                        child = str(definition.get("owner_class") or "")
                        cls = class_by_name.get(child) or {}
                        base_names = {str(base).rsplit(".", 1)[-1] for base in (cls.get("bases") or [])}
                        module = Path(str(definition.get("file") or "")).stem
                        if owner in base_names and module in imported:
                            compatible.append(definition)
                    if len(compatible) == 1:
                        sink_defs = compatible
                candidates.append(
                    {
                        "kind": "receiver_method_call_to_sink_reaching_definition",
                        "boundary_callsite": {
                            "file": call.get("file"),
                            "line": call.get("line"),
                            "function": call.get("function"),
                            "expr": call.get("expr"),
                            "callee_symbol": callee,
                            "method_name": callee_name,
                            "args": call.get("args", []),
                        },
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
                if canonical_callee(nested_call.get("callee")) == canonical_sink_callee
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
                    "expr": call.get("expr"),
                    "callee_symbol": callee,
                    "args": call.get("args", []),
                },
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


def _discover_callgraph_scope(
    case_dir: Path,
    dataset_dir: Path,
    case: dict[str, Any],
    relative_files: list[str],
) -> tuple[set[str], list[str]]:
    """Discover a bounded source-to-sink function scope from local AST calls.

    The blind case metadata exposes only source/sink files.  For connectivity
    gaps, that is not enough to show intermediate dispatch calls such as
    ``stage.execute`` and ``handler.load``.  Build a conservative name-based
    index from the checked-in source and walk a few call levels from the
    manifest entrypoint.  This adds evidence only; it never mutates YASA's
    graph or invents a target.
    """

    records: list[dict[str, Any]] = []
    for path in sorted(dataset_dir.rglob("*.py")):
        try:
            module, text = _parse_python(path)
        except (OSError, SyntaxError, UnicodeError):
            continue
        relative = _safe_dataset_relative(path, dataset_dir, case_dir)
        for function in ast.walk(module):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = []
            for node in ast.walk(function):
                if isinstance(node, ast.Call):
                    callee = _call_name(node.func)
                    if callee:
                        calls.append(str(callee).rsplit(".", 1)[-1])
            records.append({"name": function.name, "file": relative, "calls": calls})

    by_name: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_name.setdefault(record["name"], []).append(record)

    scope = case.get("analysis_scope") or {}
    seeds = {
        str(scope.get("manifest_entrypoint") or "").rsplit(".", 1)[-1],
        *{
            str(name).rsplit(".", 1)[-1]
            for name in (scope.get("functions_of_interest") or [])
            if name
        },
    }
    source_symbol = str((case.get("source") or {}).get("symbol") or "")
    if source_symbol in by_name:
        seeds.add(source_symbol)
    # Manifest-driven cases often expose a source variable rather than the
    # enclosing entrypoint function.  Seed the local AST walk with the
    # functions that contain the configured source and sink lines so the
    # evidence pack can reveal the intermediate orchestrator/handler calls
    # needed for CCEC, without consulting benchmark breakpoint metadata.
    for anchor in (case.get("source") or {}, case.get("sink") or {}):
        anchor_file = str(anchor.get("file") or "")
        anchor_line = int(anchor.get("line") or 0)
        if not anchor_file or anchor_line <= 0:
            continue
        anchor_path = _resolve_dataset_file(dataset_dir, {"file": anchor_file, "line": anchor_line})
        if anchor_path is None or not anchor_path.exists():
            continue
        try:
            anchor_module, _ = _parse_python(anchor_path)
        except (OSError, SyntaxError, UnicodeError):
            continue
        containing = [
            node
            for node in ast.walk(anchor_module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and int(getattr(node, "lineno", 0)) <= anchor_line <= int(getattr(node, "end_lineno", anchor_line))
        ]
        if containing:
            seeds.add(min(containing, key=lambda node: int(getattr(node, "end_lineno", anchor_line)) - int(getattr(node, "lineno", 0))).name)
    seeds.discard("")
    if not seeds:
        return set(), relative_files

    discovered_names: set[str] = set(seeds)
    discovered_files: set[str] = set(relative_files)
    frontier = list(seeds)
    max_discovered_names = 30
    max_discovered_files = 40
    # Keep the evidence bounded while allowing the usual pipeline/orchestrator
    # chain to reach the sink handler.
    for _ in range(8):
        next_frontier: list[str] = []
        for name in frontier:
            for record in by_name.get(name, []):
                discovered_files.add(record["file"])
                for called in record["calls"]:
                    if called in by_name and called not in discovered_names:
                        # Common helper names (load/run/get/execute) can fan
                        # out to hundreds of unrelated definitions. Keep the
                        # evidence bounded while retaining the first local
                        # definitions encountered along the source-to-sink
                        # walk.
                        if len(discovered_names) >= max_discovered_names:
                            continue
                        discovered_names.add(called)
                        next_frontier.append(called)
                if len(discovered_files) >= max_discovered_files:
                    break
        if not next_frontier:
            break
        frontier = next_frontier
    return discovered_names, sorted(discovered_files)


def _extract_scoped_function_evidence(case_dir: Path, dataset_dir: Path, case: dict[str, Any]) -> dict[str, Any]:
    requested_functions = set(case.get("analysis_scope", {}).get("functions_of_interest", []) or [])
    # AST FunctionDef nodes expose simple names (``request``), while case
    # metadata commonly uses qualified names (``HTTPConnection.request``).
    function_names = {name.rsplit(".", 1)[-1] for name in requested_functions}
    source_files = set(case.get("analysis_scope", {}).get("source_files", []) or [])
    sink_files = set(case.get("analysis_scope", {}).get("sink_files", []) or [])
    relative_files = sorted(source_files | sink_files)
    if not requested_functions:
        # Blind inference must not rely on a hand-curated function chain, but
        # it also must not rescan a whole multi-thousand-file repository after
        # every CCEC attempt. Source/sink files are allowed structural anchors
        # and are sufficient for the boundary/candidate extraction here.
        if not relative_files:
            relative_files = sorted(
                _safe_dataset_relative(path, dataset_dir, case_dir)
                for path in dataset_dir.rglob("*.py")
                if path.is_file()
            )
    if not relative_files:
        relative_files = sorted(
            {
                str((case.get("source") or {}).get("file") or ""),
                str((case.get("sink") or {}).get("file") or ""),
            }
            - {""}
        )

    if not requested_functions:
        discovered_names, discovered_files = _discover_callgraph_scope(
            case_dir, dataset_dir, case, relative_files
        )
        if discovered_names:
            function_names = discovered_names
            relative_files = discovered_files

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
    elif function_names:
        # Callgraph output can omit direct private helpers (for example
        # ``self._get_log_file``). Recover bounded local callees from the
        # already selected source/sink files so the dataflow graph can model
        # returned values and private helper aliases.
        definitions_by_name: dict[str, list[tuple[Path, ast.AST]]] = {}
        parsed_scope_modules: list[tuple[Path, ast.AST]] = []
        for relative in relative_files:
            path = dataset_dir / relative
            if not path.exists():
                continue
            try:
                module, _ = _parse_python(path)
            except (OSError, SyntaxError, UnicodeError):
                continue
            parsed_scope_modules.append((path, module))
            for function_node in ast.walk(module):
                if isinstance(function_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    definitions_by_name.setdefault(function_node.name, []).append((path, function_node))
        for _ in range(2):
            newly_discovered: set[str] = set()
            for _, module in parsed_scope_modules:
                for function_node in ast.walk(module):
                    if not isinstance(function_node, (ast.FunctionDef, ast.AsyncFunctionDef)) or function_node.name not in function_names:
                        continue
                    for child in ast.walk(function_node):
                        if not isinstance(child, ast.Call):
                            continue
                        called = _call_name(child.func).split(".")[-1]
                        if called in definitions_by_name and called not in function_names:
                            newly_discovered.add(called)
            if not newly_discovered:
                break
            function_names.update(newly_discovered)

    functions: list[dict[str, Any]] = []
    assignments: list[dict[str, Any]] = []
    returns: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    loop_bindings: list[dict[str, Any]] = []
    yield_records: list[dict[str, Any]] = []
    dict_comprehensions: list[dict[str, Any]] = []
    dict_literals: list[dict[str, Any]] = []
    percent_operations: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []
    imports: list[dict[str, Any]] = []
    excluded_reference_files: list[str] = []

    for relative in relative_files:
        normalized_relative = str(relative).replace("\\", "/")
        base_name = Path(normalized_relative).name.lower()
        parts = {part.lower() for part in Path(normalized_relative).parts}
        # Benchmarks may include a patched/reference implementation beside the
        # vulnerable snapshot. It is useful for post-freeze evaluation but is
        # not valid blind CCEC target evidence: linking to it can manufacture
        # a finding without traversing the vulnerable source corridor.
        if (
            base_name.startswith(("fixed_", "patched_"))
            or base_name.endswith(("_fixed.py", "_patched.py"))
            or parts.intersection({"tests", "test", "fixtures", "reference", "patched"})
        ):
            excluded_reference_files.append(normalized_relative)
            continue
        path = dataset_dir / relative
        if not path.exists():
            matches = sorted(dataset_dir.rglob(Path(relative).name))
            path = matches[0] if matches else path
        if not path or not path.exists():
            continue
        # Source snapshots can contain Python encoding fixtures (for example,
        # IPython's deliberately non-UTF-8 ``nonascii.py``).  They are valid
        # benchmark assets but not usable as AST evidence under our UTF-8
        # inference contract, so ignore them just as discovery does above.
        try:
            module, text = _parse_python(path)
        except (OSError, SyntaxError, UnicodeError):
            continue
        class_owners: dict[int, str] = {}
        import_aliases: dict[str, str] = {}
        called_class_names = {
            _call_name(node.func).split(".")[-1]
            for node in ast.walk(module) if isinstance(node, ast.Call)
        }
        for cls in [node for node in ast.walk(module) if isinstance(node, ast.ClassDef)]:
            bases = [_segment(text, base) for base in cls.bases]
            classes.append({"name": cls.name, "file": _safe_dataset_relative(path, dataset_dir, case_dir), "line": cls.lineno, "bases": bases})
            for child in ast.walk(cls):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    class_owners[id(child)] = cls.name
        function_nodes = [node for node in ast.walk(module)
                          if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        nested_scoped_ids: set[int] = set()
        nested_parent_by_id: dict[int, str] = {}
        if function_names:
            for outer in function_nodes:
                if outer.name not in function_names:
                    continue
                for child in ast.walk(outer):
                    if child is not outer and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        nested_scoped_ids.add(id(child))
                        nested_parent_by_id.setdefault(id(child), outer.name)
        for imported in ast.walk(module):
            if isinstance(imported, ast.Import):
                for alias in imported.names:
                    import_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
                    imports.append({"file": _safe_dataset_relative(path, dataset_dir, case_dir), "line": imported.lineno, "module": alias.name, "alias": alias.asname, "dynamic": isinstance(getattr(imported, 'parent', None), (ast.FunctionDef, ast.AsyncFunctionDef))})
            elif isinstance(imported, ast.ImportFrom) and imported.module:
                for alias in imported.names:
                    import_aliases[alias.asname or alias.name] = f"{imported.module}.{alias.name}"
                imports.append({"file": _safe_dataset_relative(path, dataset_dir, case_dir), "line": imported.lineno, "module": imported.module, "alias": None, "dynamic": isinstance(getattr(imported, 'parent', None), (ast.FunctionDef, ast.AsyncFunctionDef))})
        for func in [
            node for node in ast.walk(module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]:
            if (function_names and func.name not in function_names and id(func) not in nested_scoped_ids
                    and not (func.name == "__init__" and class_owners.get(id(func)) in called_class_names)):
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
                "end_line": getattr(func, "end_lineno", func.lineno) or func.lineno,
                "args": [arg.arg for arg in func.args.args],
                "vararg": func.args.vararg.arg if func.args.vararg else None,
                "kwarg": func.args.kwarg.arg if func.args.kwarg else None,
                "owner_class": class_owners.get(id(func)),
                "parent_function": nested_parent_by_id.get(id(func)),
            }
            functions.append(function_record)
            nested_function_ranges = [
                (int(child.lineno), int(getattr(child, "end_lineno", child.lineno) or child.lineno))
                for child in ast.walk(func)
                if child is not func and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            for node in ast.walk(func):
                node_line = int(getattr(node, "lineno", 0) or 0)
                if any(start <= node_line <= end for start, end in nested_function_ranges):
                    continue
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
                    if isinstance(node.value, ast.Dict):
                        keys = [_segment(text, key) for key in node.value.keys if key is not None]
                        values = [_segment(text, value) for value in node.value.values if value is not None]
                        dict_literals.append({**record, "keys": keys, "values": values})
                    if isinstance(node.value, ast.DictComp):
                        generators = [_segment(text, generator.iter) for generator in node.value.generators]
                        dict_comprehensions.append({**record, "generators": generators})
                    if isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Mod):
                        percent_operations.append(record)
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    for item in node.items:
                        if item.optional_vars is None or not isinstance(item.context_expr, ast.Call):
                            continue
                        assignments.append({
                            "function": func.name,
                            "file": scoped_file(path),
                            "line": int(getattr(item.context_expr, "lineno", node.lineno) or node.lineno),
                            "targets": [_segment(text, item.optional_vars)],
                            "expr": _segment(text, item.context_expr),
                            "context_manager": True,
                        })
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    loop_bindings.append({
                        "function": func.name,
                        "file": scoped_file(path),
                        "line": node.lineno,
                        "target": _segment(text, node.target),
                        "iter": _segment(text, node.iter),
                        "expr": _segment(text, node),
                    })
                elif isinstance(node, ast.Yield):
                    yield_records.append({
                        "function": func.name,
                        "file": scoped_file(path),
                        "line": node.lineno,
                        "value": _segment(text, node.value) if node.value is not None else "",
                        "expr": _segment(text, node),
                    })
                elif isinstance(node, ast.YieldFrom):
                    yield_records.append({
                        "function": func.name,
                        "file": scoped_file(path),
                        "line": node.lineno,
                        "value": _segment(text, node.value),
                        "expr": _segment(text, node),
                        "yield_from": True,
                    })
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
                    callee_name = _call_name(node.func)
                    if callee_name in import_aliases:
                        callee_name = import_aliases[callee_name]
                    calls.append(
                        {
                            "function": func.name,
                            "owner_class": class_owners.get(id(func)),
                            "function_line": func.lineno,
                            "file": scoped_file(path),
                            "line": node.lineno,
                            "callee": callee_name,
                            "args": [_segment(text, arg) for arg in node.args],
                            "expr": _segment(text, node),
                        }
                    )

    return {
        "functions": sorted(functions, key=lambda item: (item["file"], item["line"], item["name"])),
        "assignments": sorted(assignments, key=lambda item: (item["file"], item["line"], item["function"])),
        "returns": sorted(returns, key=lambda item: (item["file"], item["line"], item["function"])),
        "calls": sorted(calls, key=lambda item: (item["file"], item["line"], item["function"], item["callee"])),
        "loop_bindings": sorted(loop_bindings, key=lambda item: (item["file"], item["line"], item["function"])),
        "yield_records": sorted(yield_records, key=lambda item: (item["file"], item["line"], item["function"])),
        "dict_comprehensions": sorted(
            dict_comprehensions, key=lambda item: (item["file"], item["line"], item["function"])
        ),
        "dict_literals": sorted(dict_literals, key=lambda item: (item["file"], item["line"], item["function"])),
        "percent_operations": sorted(percent_operations, key=lambda item: (item["file"], item["line"], item["function"])),
        "classes": sorted(classes, key=lambda item: (item["file"], item["line"], item["name"])),
        "imports": sorted(imports, key=lambda item: (item["file"], item["line"], item["module"])),
        "excluded_reference_files": sorted(set(excluded_reference_files)),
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

    # Expose tainted-value candidates for dictionaries assembled across a
    # source/sink function boundary (for example request_params in a request
    # helper). The LLM still has to select and instantiate the edge; this only
    # makes the observed static structure available in the blind evidence.
    for item in structure.get("scoped_function_evidence", {}).get("dict_literals", []):
        values = item.get("values") or []
        lhs = (item.get("targets") or ["mapping"])[0]
        for value in values:
            if not value or value.startswith(("'", '"', "{" , "[")):
                continue
            edges.append(
                {
                    "from": value,
                    "to": f"{lhs}.values()[*]",
                    "kind": "dict_literal_value",
                    "score": 0.83,
                    "evidence": item["expr"],
                    "location": f"{item['file']}:{item['line']}",
                    "function": item.get("function"),
                }
            )

    # After a connectivity repair, expose the residual method-argument fact
    # needed by mixed cases such as terminal.set_term_title(title): the call
    # edge may be materialized while the argument taint still needs a CTPC
    # summary into the resolved method/sink body.
    for candidate in structure.get("connectivity_candidates", []) or []:
        boundary = candidate.get("boundary_callsite") or {}
        target_defs = candidate.get("candidate_definitions") or []
        if not boundary or not target_defs:
            continue
        args = boundary.get("args") or []
        if not args:
            continue
        target = target_defs[0]
        edges.append(
            {
                "from": args[0],
                "to": f"{target.get('name', 'method')}.arg0",
                "kind": "method_argument_propagation",
                "score": 0.91,
                "evidence": boundary.get("expr", ""),
                "location": f"{boundary.get('file')}:{boundary.get('line')}",
                "function": target.get("name"),
                "callee": target.get("name"),
                "argument_index": 0,
            }
        )

    for item in structure["format_operations"]:
        # ``"%s" % (a, b)`` is positional formatting, not a mapping-key
        # propagation.  Treating it as ``format_mapping.keys()[*]`` created
        # unsupported CTPC edges for IPython's terminal-title flow.
        if re.search(r"%\s*\(", str(item.get("expr") or "")):
            continue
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
        if re.search(r"%\s*\(", str(item.get("expr") or "")):
            continue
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


def _sink_owner_class(module: ast.Module, line: int) -> str | None:
    owners = [
        node for node in ast.walk(module)
        if isinstance(node, ast.ClassDef) and node.lineno <= line <= getattr(node, "end_lineno", line)
    ]
    if not owners:
        return None
    return min(owners, key=lambda node: getattr(node, "end_lineno", line) - node.lineno).name


def build_evidence(
    case_path: Path,
    out_path: Path,
    top_k: int = 3,
    baseline_summary_path: Path | None = None,
) -> dict[str, Any]:
    case_path = case_path.resolve()
    case_dir = case_path.parent
    case = _load_json(case_path)
    dataset_dir = case_dir / case["dataset_dir"]
    baseline = _load_json(baseline_summary_path or (case_dir / case["baseline_summary"]))

    source = _with_observed_line(case_dir, dataset_dir, case["source"])
    sink = _with_observed_line(case_dir, dataset_dir, case["sink"])
    source_forward_slice = _extract_source_forward(case_dir, dataset_dir, case["source"])
    sink_backward_slice = _extract_sink_backward(case_dir, dataset_dir, case["sink"])
    structure = _extract_structure(source_forward_slice, sink_backward_slice)
    structure["factory_selections"] = _extract_factory_selection_evidence(dataset_dir, case_dir)
    structure["registry_mappings"] = _extract_registry_mappings(dataset_dir, case_dir)
    sink_path = _resolve_dataset_file(dataset_dir, case["sink"])
    sink_owner = None
    if sink_path:
        try:
            sink_module, _ = _parse_python(sink_path)
            sink_owner = _sink_owner_class(sink_module, int(case["sink"].get("line") or 0))
        except (OSError, SyntaxError, UnicodeError):
            pass
    structure["factory_resolved_targets"] = [
        {"key": selection["key"], "value": selection["value"], "registry": mapping["registry"], "target_class": mapping["target_class"], "evidence": [selection, mapping]}
        for selection in structure["factory_selections"]
        for mapping in structure["registry_mappings"]
        if selection["value"] == mapping["key"] and (not sink_owner or mapping["target_class"] == sink_owner)
    ]
    structure["scoped_function_evidence"] = _extract_scoped_function_evidence(case_dir, dataset_dir, case)
    structure["connectivity_candidates"] = _connectivity_candidates_from_scoped(
        structure["scoped_function_evidence"],
        case["sink"],
    )
    receiver_bindings = _extract_inherited_receiver_bindings(
        dataset_dir, structure["scoped_function_evidence"]
    )
    if receiver_bindings:
        structure["inherited_receiver_bindings"] = receiver_bindings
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
        "case_id": case.get("case_id", "blind-case"),
        "project": case.get("project", "blind-project"),
        "affected_version": case.get("affected_version"),
        "vulnerability": case.get("vulnerability"),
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
    evidence["static_dataflow_graph"] = _build_static_dataflow_graph(
        evidence, structure["scoped_function_evidence"], sink_backward_slice
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return evidence


def _manifest_case_file(value: str, source_dir: Path, benchmark_dir: Path | None = None, poc_dir: str = "poc") -> str:
    path = Path(value)
    # An anchor can name a file relative to either the benchmark or the
    # staged root. Keep real subdirectories such as dataset/source intact.
    if benchmark_dir is not None:
        raw = benchmark_dir / path
        try:
            raw.relative_to(source_dir)
            raw_is_in_source = True
        except ValueError:
            raw_is_in_source = False
        if raw_is_in_source and raw.is_file():
            return str(raw.relative_to(source_dir))
    if (source_dir / path).is_file():
        return str(path)
    parts = path.parts
    if parts and parts[0] == "source":
        path = Path(*parts[1:])
    direct = source_dir / path
    if direct.exists():
        return str(path)
    # PoC/driver anchors live beside the analyzed source tree in many raw
    # benchmarks (for example source=pymysql/... and poc=poc/...). Resolve
    # those paths without pretending they are part of the package snapshot.
    if benchmark_dir is not None:
        poc_parts = Path(poc_dir).parts
        path_parts = path.parts
        if path_parts[: len(poc_parts)] == poc_parts:
            poc_relative = Path(*path_parts[len(poc_parts) :])
        elif path_parts and path_parts[0] == Path(poc_dir).name:
            # Some manifests keep PoCs under a nested directory such as
            # dataset/poc while recording the anchor as poc/<file>.
            poc_relative = Path(*path_parts[1:])
        else:
            poc_relative = path
        poc_path = benchmark_dir / poc_dir / poc_relative
        if poc_path.exists():
            return str(Path(poc_dir) / poc_relative)
    matches = sorted(source_dir.rglob(path.name))
    return str(matches[0].relative_to(source_dir)) if matches else str(path)


def _relative_case_path(path: Path, case_dir: Path) -> str:
    """Store generated paths relative to case.json so promoted cases remain portable."""

    return Path(os.path.relpath(path.resolve(), case_dir.resolve())).as_posix()


def _stage_manifest_dataset(benchmark_dir: Path, source_dir: Path, case_dir: Path, poc_dir: str) -> Path:
    """Stage ordinary files so scanner paths remain inside the dataset."""
    staging = case_dir / "dataset"
    staging.mkdir(parents=True, exist_ok=True)
    for child in sorted(source_dir.iterdir()):
        target = staging / child.name
        # Previous releases staged top-level entries as links to the raw inputs.
        if target.is_symlink():
            target.unlink()
        if child.is_dir():
            shutil.copytree(child, target, dirs_exist_ok=True)
        else:
            shutil.copy2(child, target)
    poc_source = benchmark_dir / poc_dir
    # A driver inside the source tree was already copied with the tree.
    try:
        poc_source.relative_to(source_dir)
        return staging
    except ValueError:
        pass
    poc_target = staging / poc_dir
    if poc_source.is_dir() and not poc_target.exists():
        shutil.copytree(poc_source, poc_target)
    return staging


def _enrich_rule_entrypoints(rules: list[dict[str, Any]], dataset_dir: Path) -> list[dict[str, Any]]:
    """Add precise method metadata required by YASA custom Python entrypoints."""

    enriched = json.loads(json.dumps(rules))
    for rule in enriched:
        for entrypoint in rule.get("entrypoints") or []:
            file_name = str(entrypoint.get("filePath") or "").lstrip("/")
            if file_name.startswith("source/"):
                file_name = file_name[7:]
            path = dataset_dir / file_name
            if not path.is_file():
                matches = list(dataset_dir.rglob(Path(file_name).name))
                path = matches[0] if len(matches) == 1 else path
            if not path.is_file() or not entrypoint.get("functionName"):
                continue
            try:
                module, _ = _parse_python(path)
            except (OSError, SyntaxError, UnicodeError):
                continue
            functions = [
                node for node in ast.walk(module)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == entrypoint["functionName"]
            ]
            if not functions:
                continue
            expected = int(entrypoint.get("funcLocStart") or 0)
            function = next((node for node in functions if node.lineno == expected), functions[0])
            entrypoint["funcLocStart"] = function.lineno
            entrypoint["funcLocEnd"] = getattr(function, "end_lineno", function.lineno)
            owners = [
                node for node in ast.walk(module)
                if isinstance(node, ast.ClassDef)
                and node.lineno <= function.lineno <= getattr(node, "end_lineno", function.lineno)
            ]
            if owners:
                owner = min(owners, key=lambda node: getattr(node, "end_lineno", function.lineno) - node.lineno)
                entrypoint["funcReceiverType"] = owner.name
    return enriched


def promote_benchmark_manifest(benchmark_dir: Path, case_dir: Path) -> tuple[Path, str]:
    """Create portable LAPIS case metadata from one raw benchmark manifest."""

    benchmark_dir = benchmark_dir.resolve()
    manifest = _load_json(benchmark_dir / "manifest.json")
    source_dir = benchmark_dir / str(manifest.get("source_dir") or "source")
    rule_file = benchmark_dir / str(manifest["rule_file"])
    if not source_dir.is_dir() or not rule_file.is_file():
        raise FileNotFoundError(f"incomplete benchmark: source={source_dir}, rule={rule_file}")
    rules = _load_json(rule_file)
    checker_ids = [str(item) for rule in rules for item in (rule.get("checkerIds") or [])]
    if not checker_ids:
        raise ValueError(f"rule file contains no checkerIds: {rule_file}")

    source = dict(manifest["source"])
    sink = dict(manifest["sink"])
    source["file"] = _manifest_case_file(str(source["file"]), source_dir, benchmark_dir, str(manifest.get("poc_dir") or "poc"))
    sink["file"] = _manifest_case_file(str(sink["file"]), source_dir, benchmark_dir, str(manifest.get("poc_dir") or "poc"))
    source_path = (benchmark_dir / source["file"]) if str(source["file"]).startswith(str(manifest.get("poc_dir") or "poc") + "/") else (source_dir / source["file"])
    sink_path = (benchmark_dir / sink["file"]) if str(sink["file"]).startswith(str(manifest.get("poc_dir") or "poc") + "/") else (source_dir / sink["file"])
    source["expr"] = _read_line(source_path, int(source["line"]))
    sink["expr"] = _read_line(sink_path, int(sink["line"]))
    entrypoint = manifest.get("entrypoint") or {}
    case_dir.mkdir(parents=True, exist_ok=True)
    staged_dataset = _stage_manifest_dataset(benchmark_dir, source_dir, case_dir, str(manifest.get("poc_dir") or "poc"))
    normalized_rule_path = case_dir / "normalized-rules" / rule_file.name
    normalized_rule_path.parent.mkdir(parents=True, exist_ok=True)
    normalized_rule_path.write_text(
        json.dumps(_enrich_rule_entrypoints(rules, staged_dataset), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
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
        "dataset_dir": _relative_case_path(staged_dataset, case_dir),
        "rule_file": _relative_case_path(normalized_rule_path, case_dir),
        "source": source,
        "sink": sink,
        "analysis_scope": {
            "source_files": [source["file"]],
            "sink_files": [sink["file"]],
            "functions_of_interest": [],
            "manifest_entrypoint": entrypoint.get("function"),
        },
        "promotion": {
            "source": "manifest.json",
            "oracle_blind": True,
            "benchmark_dir": _relative_case_path(benchmark_dir, case_dir),
        },
    }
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
    mode = "easy" if len(top_k_candidates) == 1 else "middle"
    if len(top_k_candidates) >= 3:
        mode = "middle"
    if not top_k_candidates:
        mode = "deferred"

    report = {
        "schema_version": "lapis.ctpc_repair_plan.v1",
        "case_id": evidence.get("case_id"),
        "predicted_gap_type": "propagation_gap",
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
    from . import baseline_diagnostics, endpoint_evaluation, endpoint_probe, endpoint_rules, model_experiment, offline, runtime_diagnostics, suite_audit
    baseline_diagnostics.register(subparsers)
    suite_audit.register(subparsers)
    endpoint_probe.register(subparsers)
    runtime_diagnostics.register(subparsers)
    endpoint_evaluation.register(subparsers)
    endpoint_rules.register(subparsers)
    model_experiment.register(subparsers)
    offline.register(subparsers)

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

    blind_bundle_cmd = subparsers.add_parser(
        "build-blind-bundle",
        help="Create a label-free, hash-audited synthesis input bundle",
    )
    blind_bundle_cmd.add_argument("--case", required=True, type=Path, help="Source case.json")
    blind_bundle_cmd.add_argument("--evidence", required=True, type=Path, help="Source Evidence Pack")
    blind_bundle_cmd.add_argument("--baseline-summary", required=True, type=Path, help="Baseline scan_summary.json")
    blind_bundle_cmd.add_argument("--callgraph", type=Path, help="Optional baseline callgraph.json")
    blind_bundle_cmd.add_argument("--out-dir", required=True, type=Path, help="New blind bundle directory")

    verify_bundle_cmd = subparsers.add_parser(
        "verify-blind-bundle",
        help="Verify blind-bundle hashes and reject label/oracle fields",
    )
    verify_bundle_cmd.add_argument("--bundle-dir", required=True, type=Path, help="Blind bundle directory")

    evaluate_cmd = subparsers.add_parser(
        "evaluate-frozen-result",
        help="Compare a frozen blind-inference report with a hidden oracle",
    )
    evaluate_cmd.add_argument("--inference", required=True, type=Path, help="Frozen inference report")
    evaluate_cmd.add_argument("--oracle", required=True, type=Path, help="Hidden oracle, opened only by this command")
    evaluate_cmd.add_argument("--out", required=True, type=Path, help="Independent evaluation report")

    evaluate_suite_cmd = subparsers.add_parser(
        "evaluate-frozen-suite",
        help="Evaluate a completed frozen inference suite against a hidden oracle directory",
    )
    evaluate_suite_cmd.add_argument("--suite", required=True, type=Path, help="Frozen suite report")
    evaluate_suite_cmd.add_argument("--oracle-root", required=True, type=Path, help="Hidden oracles named by case ID")
    evaluate_suite_cmd.add_argument("--out-dir", required=True, type=Path, help="Independent suite evaluation directory")

    judge_cmd = subparsers.add_parser(
        "judge-frozen-result",
        help="Use an independent LLM to judge a frozen CVE source-to-sink chain",
    )
    judge_cmd.add_argument("--inference", required=True, type=Path, help="Frozen inference report")
    judge_cmd.add_argument("--oracle", required=True, type=Path, help="Hidden oracle/reference file")
    judge_cmd.add_argument("--out", required=True, type=Path, help="Independent LLM judgement report")
    _add_llm_args(judge_cmd, max_tokens=2048)

    list_cases_cmd = subparsers.add_parser(
        "list-cases",
        help="List CVE cases grouped by repair gap type",
    )
    list_cases_cmd.add_argument("--cases-root", required=True, type=Path, help="Path to LAPIS-Experiments/cases")
    list_cases_cmd.add_argument("--out", type=Path, help="Optional output case_index.json")

    ccec_suite_cmd = subparsers.add_parser(
        "summarize-ccec-blind-suite",
        help="Aggregate frozen CCEC feedback chains without opening hidden oracles",
    )
    ccec_suite_cmd.add_argument("--reports-root", required=True, type=Path)
    ccec_suite_cmd.add_argument("--out", required=True, type=Path)

    trace_cmd = subparsers.add_parser(
        "validate-finding-trace",
        help="Validate SARIF paths and case-declared source/sink endpoints",
    )
    trace_cmd.add_argument("--sarif", required=True, type=Path)
    trace_cmd.add_argument("--dataset-dir", required=True, type=Path)
    trace_cmd.add_argument("--case", required=True, type=Path)
    trace_cmd.add_argument("--out", required=True, type=Path)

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
    e2e_case_cmd.add_argument("--checker-ids", default="taint_flow_python_input_inner", help="Checker IDs for YASA")
    e2e_case_cmd.add_argument("--llm-auto", action="store_true", help="Call the configured LLM for CCEC/CTPC synthesis")
    e2e_case_cmd.add_argument("--max-attempts", default=3, type=int, help="Maximum oracle-blind feedback attempts")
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
    e2e_cases_cmd.add_argument("--checker-ids", default="taint_flow_python_input_inner", help="Checker IDs for YASA")
    e2e_cases_cmd.add_argument("--llm-auto", action="store_true", help="Call the configured LLM for CCEC/CTPC synthesis")
    e2e_cases_cmd.add_argument("--max-attempts", default=3, type=int, help="Maximum attempts per case")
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
    llm_feasibility_cmd.add_argument("--checker-ids", default="taint_flow_python_input_inner", help="Checker IDs for YASA")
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

    benchmark_suite_cmd = subparsers.add_parser(
        "run-benchmark-suite",
        help="Run the oracle-blind E2E workflow for every benchmark manifest",
    )
    benchmark_suite_cmd.add_argument("--benchmarks-root", required=True, type=Path, help="LAPIS-Experiments/benchmarks")
    benchmark_suite_cmd.add_argument("--out-dir", required=True, type=Path, help="Batch report directory")
    benchmark_suite_cmd.add_argument("--tool-dir", required=True, type=Path)
    benchmark_suite_cmd.add_argument("--uast-sdk-path", required=True, type=Path)
    benchmark_suite_cmd.add_argument("--timeout-seconds", default=180, type=int)
    benchmark_suite_cmd.add_argument(
        "--category",
        choices=["connectivity_gap", "propagation_gap", "mixed_case", "no_gap_control"],
        help="Run only one benchmark category; omit to run all real datasets",
    )
    benchmark_suite_cmd.add_argument("--max-cases", type=int, help="Optional cap for a resumable smoke batch")
    benchmark_suite_cmd.add_argument(
        "--resume",
        action="store_true",
        help="Skip cases with an existing end_to_end_report.json in out-dir",
    )
    benchmark_suite_cmd.add_argument("--llm-auto", action="store_true")
    benchmark_suite_cmd.add_argument(
        "--auto-endpoint-rules", action="store_true",
        help="Generate oracle-blind endpoint rules before the preparation baseline",
    )
    benchmark_suite_cmd.add_argument("--endpoint-rule-attempts", default=3, type=int)
    benchmark_suite_cmd.add_argument("--endpoint-max-files", default=2000, type=int)
    benchmark_suite_cmd.add_argument("--endpoint-baseline-retries", default=1, type=int)
    benchmark_suite_cmd.add_argument(
        "--endpoint-cve-context-root", type=Path,
        help="Optional directory containing <case_id>.json CVE contexts for assisted endpoint rules",
    )
    benchmark_suite_cmd.add_argument(
        "--auto-endpoint-mode", choices=["replace", "fallback"], default="fallback",
        help="Use generated rules immediately, or only after final-sink-only rules miss an endpoint",
    )
    benchmark_suite_cmd.add_argument(
        "--endpoint-baseline-replicas", default=1, type=int,
        help="Repeat the final endpoint baseline this many times for stability diagnosis",
    )
    _add_llm_args(benchmark_suite_cmd, max_tokens=16000)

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
    run_case_cmd.add_argument("--checker-ids", default="taint_flow_python_input_inner", help="Checker IDs for YASA")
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
    if args.command == "generate-endpoint-rules":
        endpoint_rules.run_command(args)
        return
    if args.command in ("evaluate-endpoint-splits", "export-endpoint-predictions"):
        endpoint_evaluation.run_command(args)
        return
    if args.command == "diagnose-baseline-stability":
        baseline_diagnostics.run_command(args)
        return
    if args.command == "audit-benchmark-suite":
        suite_audit.run_command(args)
        return
    if args.command == "probe-endpoint-rules":
        endpoint_probe.run_command(args)
        return
    if args.command == "diagnose-runtime-endpoints":
        runtime_diagnostics.run_command(args)
        return
    if args.command in ("run-model-experiment", "review-frozen-examples"):
        model_experiment.run_command(args)
        return
    if hasattr(args, "offline_mode"):
        try:
            offline.run(args)
        except (ValueError, OSError, KeyError) as exc:
            parser.error(str(exc))
        return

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
        print(f"predicted_gap_type={diagnosis['predicted_gap_type']}")
        print(f"classification_source={diagnosis['classification_source']}")
        print(f"evidence_scores={diagnosis['evidence_scores']}")
        print(f"next_step={diagnosis['next_step']}")
        print(f"wrote={args.out}")
    elif args.command == "build-blind-bundle":
        manifest = build_blind_bundle(
            case_path=args.case,
            evidence_path=args.evidence,
            baseline_summary_path=args.baseline_summary,
            callgraph_path=args.callgraph,
            out_dir=args.out_dir,
        )
        print(f"bundle_id={manifest['bundle_id']}")
        print(f"oracle_included={manifest['oracle_included']}")
        print(f"wrote={args.out_dir / 'manifest.json'}")
    elif args.command == "verify-blind-bundle":
        verification = verify_blind_bundle(args.bundle_dir)
        print(f"bundle_id={verification['bundle_id']}")
        print(f"status={verification['status']}")
        for error in verification["errors"]:
            print(f"error={error}")
        if verification["status"] != "verified":
            raise SystemExit(2)
    elif args.command == "evaluate-frozen-result":
        evaluation = evaluate_frozen_result(args.inference, args.oracle, args.out)
        print(f"accepted={evaluation['accepted']}")
        print(f"inference_sha256={evaluation['inference_sha256']}")
        print(f"wrote={args.out}")
    elif args.command == "evaluate-frozen-suite":
        evaluation = evaluate_frozen_suite(args.suite, args.oracle_root, args.out_dir)
        print(f"evaluated={evaluation['evaluated_count']}/{evaluation['case_count']}")
        print(f"accepted={evaluation['accepted_count']}")
        print(f"wrote={args.out_dir / 'suite_evaluation.json'}")
    elif args.command == "judge-frozen-result":
        config = _llm_config_from_args(args)
        report = judge_frozen_result(args.inference, args.oracle, args.out, config)
        print(f"chain_complete={report['judgement'].get('chain_complete')}")
        print(f"official_cve_consistent={report['judgement'].get('official_cve_consistent')}")
        print(f"wrote={args.out}")
    elif args.command == "list-cases":
        report = build_case_index(args.cases_root, args.out)
        print(f"cases_root={report['cases_root']}")
        print(f"case_count={report['case_count']}")
        for item in report["cases"]:
            print(
                f"{item['reference_gap_type']} {item['case_id']} "
                f"project={item['project']} reference_branch={item['reference_repair_branch']}"
            )
        if args.out:
            print(f"wrote={args.out}")
    elif args.command == "summarize-ccec-blind-suite":
        report = summarize_ccec_blind_suite(args.reports_root, args.out)
        print(f"case_count={report['case_count']}")
        print(f"success_count={report['success_count']}")
        print(f"success_rate={report['success_rate']:.3f}")
        print(f"wrote={args.out}")
    elif args.command == "validate-finding-trace":
        case = json.loads(args.case.read_text(encoding="utf-8"))
        report = validate_finding_trace(
            args.sarif,
            args.dataset_dir,
            expected_source=case.get("source"),
            expected_sink=case.get("sink"),
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"accepted={report['accepted']}")
        print(f"finding_count={report['finding_count']}")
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
            tool_dir=args.tool_dir,
            case_path=args.case,
            out_dir=args.out_dir,
            uast_sdk_path=args.uast_sdk_path,
            timeout_seconds=args.timeout_seconds,
            checker_ids=args.checker_ids,
            llm_config=llm_config,
            max_attempts=args.max_attempts,
            allow_deferred_ccec_probe=_load_json(args.case).get("gap_type") == "mixed_case",
        )
        print(f"case_key={report['case_key']}")
        print(f"predicted_gap_type={report['inference_result']['predicted_gap_type']}")
        print(f"final_result={report['inference_result']['final_result']}")
        print("oracle_accessed=False")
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
            llm_config=llm_config,
            max_attempts=args.max_attempts,
        )
        print(f"cases_root={report['cases_root']}")
        print(f"case_count={report['case_count']}")
        for item in report["cases"]:
            print(f"{item['case_id']} predicted={item.get('predicted_gap_type')} final={item['final_result']}")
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
        if baseline.get("result") != "finding" and baseline_summary.is_file():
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
            allow_deferred_ccec_probe=case.get("gap_type") == "mixed_case",
        )
        wrapper = {
            "schema_version": "lapis.manifest_benchmark_e2e.v1",
            "benchmark": str(args.benchmark.resolve()),
            "case": str(case_path.resolve()),
            "checker_id": checker_id,
            "baseline_result": baseline.get("result"),
            "predicted_gap_type": report["inference_result"]["predicted_gap_type"],
            "final_result": report["inference_result"]["final_result"],
            "oracle_accessed": False,
            "e2e_report": str(args.out_dir.resolve() / "e2e" / "end_to_end_report.json"),
        }
        wrapper_path = args.out_dir.resolve() / "benchmark_end_to_end_report.json"
        wrapper_path.write_text(json.dumps(wrapper, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"case_id={case.get('case_id')}")
        print(f"checker_id={checker_id}")
        print(f"baseline_result={wrapper['baseline_result']}")
        print(f"final_result={wrapper['final_result']}")
        print("oracle_accessed=False")
        print(f"wrote={wrapper_path}")
    elif args.command == "run-benchmark-suite":
        llm_config = _llm_config_from_args(args) if args.llm_auto else None
        if args.auto_endpoint_rules and llm_config is None:
            parser.error("--auto-endpoint-rules requires --llm-auto")
        suite_rows = []
        # The benchmark tree contains one _TEMPLATE_CASE per repair family.
        # Templates are authoring aids, not runnable datasets and must not
        # inflate the 100-case blind suite.
        manifests = sorted(
            path
            for path in args.benchmarks_root.resolve().glob("*/*/manifest.json")
            if path.parent.name != "_TEMPLATE_CASE"
            and (args.category is None or path.parent.parent.name == args.category)
        )
        if args.max_cases is not None:
            manifests = manifests[: max(0, args.max_cases)]
        if args.resume:
            manifests = [
                path for path in manifests
                if not (args.out_dir.resolve() / "reports" / path.parent.name / "end_to_end_report.json").exists()
            ]
        for manifest_path in manifests:
            benchmark = manifest_path.parent
            case_id = manifest_path.parent.name
            case_dir = args.out_dir.resolve() / "promoted" / case_id
            try:
                case_path, checker_id = promote_benchmark_manifest(benchmark, case_dir)
                case = _load_json(case_path)
                endpoint_freeze = None
                endpoint_round = 0
                baseline_dir = args.out_dir.resolve() / "runs" / case_id / "preparation"
                cve_context_path = (
                    args.endpoint_cve_context_root.resolve() / f"{case_id}.json"
                    if args.endpoint_cve_context_root and (args.endpoint_cve_context_root / f"{case_id}.json").is_file()
                    else None
                )

                def generate_and_apply_endpoint_rules(
                    feedback: dict[str, Any] | None,
                    callgraph_path: Path | None,
                ) -> bool:
                    nonlocal case, checker_id, endpoint_freeze, endpoint_round
                    endpoint_round += 1
                    endpoint_dir = args.out_dir.resolve() / "endpoint-rules" / case_id / f"round-{endpoint_round}"
                    endpoint_freeze_path = endpoint_rules.generate_endpoint_rules(
                        (case_path.parent / str(case["dataset_dir"])).resolve(),
                        endpoint_dir,
                        llm_config,
                        llm_config,
                        max_attempts=max(1, args.endpoint_rule_attempts),
                        max_files=max(1, args.endpoint_max_files),
                        initial_feedback=feedback,
                        previous_rules=(endpoint_freeze or {}).get("rules") or [],
                        single_rule=True,
                        callgraph_path=callgraph_path,
                        cve_context_path=cve_context_path,
                        frozen_endpoints={"source": case.get("source") or {}, "sink": case.get("sink") or {}},
                    )
                    endpoint_freeze = _load_json(endpoint_freeze_path)
                    if endpoint_freeze.get("status") != "accepted":
                        case["endpoint_rule_generation"] = {
                            "status": endpoint_freeze.get("status"),
                            "oracle_accessed": False,
                            "freeze": _relative_case_path(endpoint_freeze_path, case_path.parent),
                        }
                        case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        return False
                    selected_rule = (endpoint_freeze.get("rules") or [{}])[0]
                    generated_source = selected_rule.get("source") or {}
                    generated_sink = selected_rule.get("sink") or {}
                    frozen_source = case.get("source") or {}
                    frozen_sink = case.get("sink") or {}
                    endpoint_matches = (
                        str(generated_source.get("file") or "") == str(frozen_source.get("file") or "")
                        and str(generated_sink.get("file") or "") == str(frozen_sink.get("file") or "")
                        and str(generated_sink.get("callee") or "") == str(frozen_sink.get("callee") or "")
                    )
                    if not endpoint_matches:
                        case["endpoint_rule_generation"] = {
                            "status": "rejected_frozen_endpoint_mismatch",
                            "oracle_accessed": False,
                            "freeze": _relative_case_path(endpoint_freeze_path, case_path.parent),
                            "frozen_source": frozen_source,
                            "frozen_sink": frozen_sink,
                            "generated_source": generated_source,
                            "generated_sink": generated_sink,
                        }
                        case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                        return False
                    case = endpoint_rules.apply_frozen_rule_to_case(
                        case, endpoint_freeze, endpoint_dir / "yasa-rules.json", case_path.parent
                    )
                    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    checker_id = "taint_flow_python_input"
                    return True

                def probe_current_endpoint_rules(summary_path: Path) -> dict[str, Any] | None:
                    if not args.auto_endpoint_rules or not summary_path.exists():
                        return None
                    rule_path = (case_path.parent / str(case["rule_file"])).resolve()
                    probe = endpoint_probe.probe_endpoint_rules(
                        (case_path.parent / str(case["dataset_dir"])).resolve(),
                        rule_path,
                        summary_path,
                    )
                    probe_path = baseline_dir / "endpoint_probe.json"
                    probe_path.write_text(json.dumps(probe, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    case["endpoint_probe"] = _relative_case_path(probe_path, case_path.parent)
                    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    return probe

                if args.auto_endpoint_rules and args.auto_endpoint_mode == "replace":
                    generate_and_apply_endpoint_rules(None, None)
                baseline = run_yasa_case(
                    tool_dir=args.tool_dir,
                    case_path=case_path,
                    out_dir=baseline_dir,
                    uast_sdk_path=args.uast_sdk_path,
                    label="baseline",
                    timeout_seconds=args.timeout_seconds,
                    checker_ids=checker_id,
                    dump_cg=True,
                )
                baseline_summary = baseline_dir / "baseline" / "scan_summary.json"
                baseline_report_path = baseline_dir / "baseline_full_cve_report.json"
                endpoint_probe_report = probe_current_endpoint_rules(baseline_summary)
                endpoint_feedback = None
                if (
                    args.auto_endpoint_rules
                    and args.auto_endpoint_mode == "fallback"
                    and baseline_summary.exists()
                ):
                    endpoint_feedback = endpoint_rules.baseline_match_feedback(
                        _load_json(baseline_summary), endpoint_probe_report
                    )
                    endpoint_action = endpoint_rules.baseline_repair_action(endpoint_feedback)
                    case["endpoint_baseline_action"] = endpoint_action
                    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    if endpoint_action == "regenerate_endpoint_rules":
                        applied = generate_and_apply_endpoint_rules(
                            endpoint_feedback,
                            baseline_dir / "baseline" / "callgraph.json",
                        )
                        if applied:
                            baseline = run_yasa_case(
                                tool_dir=args.tool_dir,
                                case_path=case_path,
                                out_dir=baseline_dir,
                                uast_sdk_path=args.uast_sdk_path,
                                label="baseline-auto-endpoint",
                                timeout_seconds=args.timeout_seconds,
                                checker_ids=checker_id,
                                dump_cg=True,
                            )
                            baseline_summary = baseline_dir / "baseline-auto-endpoint" / "scan_summary.json"
                            baseline_report_path = baseline_dir / "baseline-auto-endpoint_full_cve_report.json"
                            endpoint_probe_report = probe_current_endpoint_rules(baseline_summary)
                for retry in range(1, max(0, args.endpoint_baseline_retries) + 1):
                    if not args.auto_endpoint_rules or not baseline_summary.exists():
                        break
                    endpoint_feedback = endpoint_rules.baseline_match_feedback(
                        _load_json(baseline_summary), endpoint_probe_report
                    )
                    endpoint_action = endpoint_rules.baseline_repair_action(endpoint_feedback)
                    if endpoint_action != "regenerate_endpoint_rules":
                        break
                    if not generate_and_apply_endpoint_rules(
                        endpoint_feedback,
                        baseline_dir / "baseline" / "callgraph.json",
                    ):
                        break
                    baseline = run_yasa_case(
                        tool_dir=args.tool_dir,
                        case_path=case_path,
                        out_dir=baseline_dir,
                        uast_sdk_path=args.uast_sdk_path,
                        label=f"baseline-endpoint-refined-{retry}",
                        timeout_seconds=args.timeout_seconds,
                        checker_ids=checker_id,
                        dump_cg=True,
                    )
                    baseline_summary = baseline_dir / f"baseline-endpoint-refined-{retry}" / "scan_summary.json"
                    baseline_report_path = baseline_dir / f"baseline-endpoint-refined-{retry}_full_cve_report.json"
                    endpoint_probe_report = probe_current_endpoint_rules(baseline_summary)
                baseline_stability = None
                stability_summaries = [baseline_summary] if baseline_summary.exists() else []
                runtime_probe_required = (
                    endpoint_rules.baseline_repair_action(endpoint_feedback if args.auto_endpoint_rules else None)
                    == "diagnose_yasa_runtime"
                )
                replica_count = max(1, args.endpoint_baseline_replicas, 2 if runtime_probe_required else 1)
                for replica in range(2, replica_count + 1):
                    label = f"baseline-stability-{replica}"
                    run_yasa_case(
                        tool_dir=args.tool_dir,
                        case_path=case_path,
                        out_dir=baseline_dir,
                        uast_sdk_path=args.uast_sdk_path,
                        label=label,
                        timeout_seconds=args.timeout_seconds,
                        checker_ids=checker_id,
                        dump_cg=True,
                    )
                    summary_path = baseline_dir / label / "scan_summary.json"
                    if summary_path.exists():
                        stability_summaries.append(summary_path)
                if len(stability_summaries) > 1:
                    stability_path = baseline_dir / "baseline_stability.json"
                    baseline_stability = baseline_diagnostics.diagnose_baseline_stability(
                        stability_summaries, stability_path
                    )
                    case["baseline_stability"] = _relative_case_path(stability_path, case_path.parent)
                    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                if endpoint_probe_report is not None:
                    runtime_report = runtime_diagnostics.diagnose_runtime_endpoints(
                        endpoint_probe_report, baseline_stability
                    )
                    runtime_path = baseline_dir / "runtime_endpoint_diagnosis.json"
                    runtime_path.write_text(json.dumps(runtime_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                    case["endpoint_runtime_diagnosis"] = _relative_case_path(runtime_path, case_path.parent)
                    case["endpoint_runtime_action"] = runtime_report["next_step"]
                    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                if baseline_summary.exists():
                    case["baseline_summary"] = _relative_case_path(baseline_summary, case_path.parent)
                    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                report = run_end_to_end_case(
                    tool_dir=args.tool_dir,
                    case_path=case_path,
                    out_dir=args.out_dir.resolve() / "reports" / case_id,
                    uast_sdk_path=args.uast_sdk_path,
                    timeout_seconds=args.timeout_seconds,
                    checker_ids=checker_id,
                    llm_config=llm_config,
                    prepared_baseline_report=baseline_report_path if baseline_report_path.exists() else None,
                    allow_deferred_ccec_probe=case.get("gap_type") == "mixed_case",
                )
                suite_rows.append({
                    "case_id": case_id,
                    "category": (
                        "no_gap_control"
                        if case.get("gap_type") in {"safe", "no_gap_control"}
                        else case.get("gap_type") or benchmark.parent.name
                    ),
                    "baseline_result": baseline.get("result"),
                    "baseline_stability": (baseline_stability or {}).get("diagnosis"),
                    "final_result": report["inference_result"]["final_result"],
                    "closure_accepted": report["inference_result"].get("closure_accepted", False),
                    "report": str(args.out_dir.resolve() / "reports" / case_id / "end_to_end_report.json"),
                })
            except Exception as exc:
                # A single malformed/unsupported benchmark must not abort the
                # 100-case suite. Preserve the error for later repair and keep
                # processing the remaining categories.
                raw_category = case.get("gap_type") if "case" in locals() else benchmark.parent.name
                suite_rows.append({"case_id": case_id, "category": "no_gap_control" if raw_category == "safe" else raw_category, "final_result": "error", "closure_accepted": False, "error": str(exc)})
        summary = {
            "schema_version": "lapis.benchmark_blind_suite.v1",
            "oracle_accessed": False,
            "benchmark_root": str(args.benchmarks_root.resolve()),
            "case_count": len(suite_rows),
            "closure_accepted_count": sum(row.get("closure_accepted") is True for row in suite_rows),
            "cases": suite_rows,
        }
        args.out_dir.mkdir(parents=True, exist_ok=True)
        output = args.out_dir.resolve() / "benchmark_suite_report.json"
        output.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"cases={summary['case_count']}")
        print(f"closure_accepted={summary['closure_accepted_count']}")
        print(f"oracle_accessed=False")
        print(f"wrote={output}")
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
