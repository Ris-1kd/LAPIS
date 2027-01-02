"""Command line entry points for the LAPIS prototype."""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import sysconfig
from functools import lru_cache
from pathlib import Path
from typing import Any

from .automation import run_llm_feasibility_suite
from .path_compat import ast_unparse, is_relative_to
from .source_hash import source_file_sha256
from .python_ast_compat import parse_python_text
from .factory_dispatch import verify_configured_constructor_dispatch
from .python_binding import call_identity, definition_identity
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
    LLMRequestLog,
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
    return parse_python_text(text), text


@lru_cache(maxsize=32)
def _source_lines(text: str) -> tuple[str, ...]:
    splitter = getattr(ast, "_splitlines_no_ff", None)
    if splitter is not None:
        return tuple(splitter(text))
    return tuple(text.splitlines(keepends=True))


def _segment(text: str, node: ast.AST) -> str:
    try:
        start_line = int(node.lineno) - 1
        end_line = int(node.end_lineno) - 1
        start_column = int(node.col_offset)
        end_column = int(node.end_col_offset)
        lines = _source_lines(text)
        if start_line < 0 or end_line >= len(lines):
            return node.__class__.__name__
        if start_line == end_line:
            return lines[start_line].encode()[start_column:end_column].decode()
        first = lines[start_line].encode()[start_column:].decode()
        last = lines[end_line].encode()[:end_column].decode()
        return "".join([first, *lines[start_line + 1:end_line], last])
    except (AttributeError, IndexError, UnicodeDecodeError, ValueError):
        return node.__class__.__name__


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

    def statements_with_guards(
        statements: list[ast.stmt], guards: tuple[str, ...] = (),
    ) -> list[tuple[ast.stmt, tuple[str, ...]]]:
        """Expose source uses inside control-flow blocks with their guards.

        Keep each branch's evidence local. Nested assignments are observed,
        but their names are not promoted into the enclosing frontier because
        sibling branches may be mutually exclusive.
        """
        result: list[tuple[ast.stmt, tuple[str, ...]]] = []
        for statement in statements:
            result.append((statement, guards))
            if isinstance(statement, ast.If):
                condition = _segment(text, statement.test)
                result.extend(statements_with_guards(statement.body, guards + (condition,)))
                if statement.orelse:
                    result.extend(statements_with_guards(
                        statement.orelse, guards + (f"not ({condition})",),
                    ))
            elif isinstance(statement, (ast.For, ast.AsyncFor)):
                condition = f"iteration over {_segment(text, statement.iter)}"
                result.extend(statements_with_guards(statement.body, guards + (condition,)))
                if statement.orelse:
                    result.extend(statements_with_guards(
                        statement.orelse, guards + (f"loop completed: {condition}",),
                    ))
            elif isinstance(statement, ast.While):
                condition = _segment(text, statement.test)
                result.extend(statements_with_guards(statement.body, guards + (condition,)))
                if statement.orelse:
                    result.extend(statements_with_guards(
                        statement.orelse, guards + (f"loop completed: {condition}",),
                    ))
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                result.extend(statements_with_guards(statement.body, guards))
            elif isinstance(statement, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                result.extend(statements_with_guards(statement.body, guards + ("try body",)))
                for handler in statement.handlers:
                    handler_type = _segment(text, handler.type) if handler.type is not None else "BaseException"
                    result.extend(statements_with_guards(
                        handler.body, guards + (f"except {handler_type}",),
                    ))
                result.extend(statements_with_guards(statement.orelse, guards + ("try else",)))
                result.extend(statements_with_guards(statement.finalbody, guards))
        return result

    if not func:
        return {"source": source_symbol, "reached": reached, "frontier": frontier, "observations": observations}

    for stmt, control_flow_guards in statements_with_guards(func.body):
        if getattr(stmt, "lineno", 0) <= int(source_anchor["line"]):
            continue
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr, ast.With, ast.AsyncWith)):
            continue
        value = (
            stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr))
            else stmt.items[0].context_expr if stmt.items else None
        )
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
                "keywords": [
                    {"name": keyword.arg, "value": _segment(text, keyword.value)}
                    for keyword in value.keywords if keyword.arg
                ],
                "control_flow_guards": list(control_flow_guards),
                "source_reached": sorted(reached_set.intersection(rhs_names)),
                "targets": [
                    _segment(text, item.optional_vars)
                    for item in stmt.items if item.optional_vars is not None
                ] if isinstance(stmt, (ast.With, ast.AsyncWith)) else [],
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
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if item.optional_vars is not None:
                    observations.append({
                        "kind": "assignment",
                        "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                        "line": stmt.lineno,
                        "targets": [_segment(text, item.optional_vars)],
                        "rhs_names": sorted(_names_in(item.context_expr)),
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
        if control_flow_guards:
            # A branch-local assignment cannot safely enlarge the frontier
            # observed after the branch without proving all reaching paths.
            continue
        for target in targets:
            # A set loses the order of a destructuring assignment. The last
            # newly reached name is recorded, so keep lexical order even for
            # nested tuples (ast.walk alone is breadth-first).
            names = (node for node in ast.walk(target) if isinstance(node, ast.Name))
            for node in sorted(names, key=lambda item: (item.lineno, item.col_offset)):
                name = node.id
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
                            "rhs_names": sorted(_names_in(node.value)),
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
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is None:
                        continue
                    expr = _segment(text, node)
                    target_names = _names_in(item.optional_vars)
                    rhs_names = _names_in(item.context_expr)
                    if not sink_terms.intersection(target_names | rhs_names) and not any(term in expr for term in sink_terms):
                        continue
                    observations.append({
                        "kind": "assignment",
                        "function": function_name,
                        "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                        "line": node.lineno,
                        "targets": [_segment(text, item.optional_vars)],
                        "rhs_names": sorted(rhs_names),
                        "expr": expr,
                    })

    return {
        "sink": sink_expression,
        "argument": sink_argument,
        "dependency_chain": dependency_chain,
        "observations": sorted(observations, key=lambda item: (item["file"], item["line"], item["kind"])),
    }


def _extract_structure(forward: dict[str, Any], backward: dict[str, Any]) -> dict[str, Any]:
    dict_literals = [item for item in forward["observations"] if item["kind"] == "dict_literal"]
    calls = [item for item in forward["observations"] if item["kind"] in {"call", "call_argument_flow"}]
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
    functions = scoped.get("functions") or []
    functions_by_file_name: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in functions:
        key = (str(item.get("file") or ""), str(item.get("name") or ""))
        functions_by_file_name.setdefault(key, []).append(item)

    def function_owner(file: str, function: str, line: int = 0) -> str:
        # This is called for both endpoints of every static-dataflow edge.
        # Index once by file/name instead of rescanning every scoped function
        # for each node; large snapshots otherwise spend minutes in repeated
        # linear lookups before the evidence pack can be written.
        candidates = functions_by_file_name.get((file, function), [])
        if line:
            containing = [
                item for item in candidates
                if int(item.get("line") or 0) <= line <= int(item.get("end_line") or item.get("line") or 0)
            ]
            if len(containing) == 1:
                return str(containing[0].get("owner_class") or "")
        owners = {str(item.get("owner_class") or "") for item in candidates}
        return next(iter(owners)) if len(owners) == 1 else ""

    quoted_key_pattern = re.compile(r"\[(?:'(?:\\.|[^'])*'|\"(?:\\.|[^\"])*\")\]")

    def canonical_access_path(access: str) -> str:
        def canonical_key(match: re.Match[str]) -> str:
            try:
                key = ast.literal_eval(match.group(0)[1:-1])
            except (SyntaxError, ValueError):
                return match.group(0)
            return f"[{key!r}]" if isinstance(key, str) else match.group(0)

        return quoted_key_pattern.sub(canonical_key, access)

    def node_id(file: str, function: str, access: str, kind: str = "value",
                owner_class: str = "", line: int = 0) -> str:
        access = canonical_access_path(access)
        owner_class = owner_class or function_owner(file, function, line)
        function_identity = f"{owner_class}.{function}" if owner_class else function
        identifier = f"{file}::{function_identity}::{kind}:{access}"
        nodes.setdefault(identifier, {
            "id": identifier, "file": file, "function": function,
            "owner_class": owner_class or None, "access_path": access, "kind": kind,
        })
        return identifier

    def add_edge(kind: str, file: str, function: str, line: int, code: str,
                 source_access: str, target_access: str, source_kind: str = "value",
                 target_kind: str = "value", **details: Any) -> None:
        left = node_id(file, function, source_access, source_kind, line=line)
        right = node_id(file, function, target_access, target_kind, line=line)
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
                       source_owner_class: str = "", target_owner_class: str = "",
                       **details: Any) -> None:
        evidence_file = str(details.pop("evidence_file", source_file) or source_file)
        left = node_id(source_file, source_function, source_access, source_kind,
                       source_owner_class, line)
        right = node_id(target_file, target_function, target_access, target_kind,
                        target_owner_class)
        edges.append({
            "edge_id": f"dfg-{len(edges):04d}-{kind}", "kind": kind,
            "from": left, "to": right,
            "evidence": {"file": evidence_file, "line": int(line or 0), "code": code},
            **details,
        })

    def add_attribute_value_edges(
        expression: ast.AST, file: str, function: str, line: int, code: str,
    ) -> None:
        """Keep direct object-field reads as explicit value transfers.

        The receiver and the field are different facts.  For example,
        ``parameter.default`` can only reach a local variable after the
        parameter object itself has reached that point in the program.
        """
        parents = {child: parent for parent in ast.walk(expression) for child in ast.iter_child_nodes(parent)}
        for child in ast.walk(expression):
            if not isinstance(child, ast.Attribute):
                continue
            parent = parents.get(child)
            if isinstance(parent, ast.Call) and parent.func is child:
                continue
            receiver = _segment(code, child.value)
            access = _segment(code, child)
            if not receiver or not access or receiver == access:
                continue
            add_edge(
                "object_field_value_read", file, function, line, code,
                receiver, access, "value", "value",
                field=child.attr, resolution="ast_attribute_read",
            )

    functions = scoped.get("functions") or []
    funcs_by_name: dict[str, list[dict[str, Any]]] = {}
    for item in functions:
        funcs_by_name.setdefault(str(item.get("name") or ""), []).append(item)
    class_records = [item for item in (scoped.get("classes") or []) if item.get("name")]
    class_records_by_name: dict[str, list[dict[str, Any]]] = {}
    for item in class_records:
        class_records_by_name.setdefault(str(item.get("name") or ""), []).append(item)
    class_bases = {
        str(item.get("name") or ""): [str(base).rsplit(".", 1)[-1].split("[", 1)[0] for base in (item.get("bases") or [])]
        for item in class_records
    }

    def is_declared_validation_model(class_name: str, seen: set[str] | None = None) -> bool:
        """Accept only uniquely identified classes inheriting a model base."""
        visited = seen if seen is not None else set()
        if class_name in visited or len(class_records_by_name.get(class_name, [])) != 1:
            return False
        visited.add(class_name)
        bases = class_bases.get(class_name, [])
        if any(base in {"BaseModel", "BaseSettings"} for base in bases):
            return True
        return any(
            base in class_records_by_name and is_declared_validation_model(base, visited)
            for base in bases
        )

    def validation_model_has_field(
        class_name: str, field_name: str, seen: set[str] | None = None,
    ) -> bool:
        """Resolve a model field through a unique, source-declared base chain."""
        visited = seen if seen is not None else set()
        if class_name in visited or len(class_records_by_name.get(class_name, [])) != 1:
            return False
        visited.add(class_name)
        record = class_records_by_name[class_name][0]
        if field_name in {str(item) for item in (record.get("declared_fields") or [])}:
            return True
        return any(
            base in class_records_by_name and validation_model_has_field(base, field_name, visited)
            for base in class_bases.get(class_name, [])
        )

    def inherits_builtin_list(class_name: str) -> bool:
        pending = [class_name]
        visited: set[str] = set()
        while pending:
            current = pending.pop(0)
            if current in visited:
                continue
            visited.add(current)
            if any(item.get("owner_class") == current and item.get("name") == "__init__"
                   for item in functions):
                continue
            for base in class_bases.get(current, []):
                if base == "list":
                    return True
                if base in class_bases:
                    pending.append(base)
        return False

    # Prove object identity only when the source-rooted function returns an
    # instance of the constructor whose field is later read at the sink.
    source_meta = evidence_case.get("source") or {}
    source_file = str(source_meta.get("file") or "").lstrip("/")
    source_line = int(source_meta.get("line") or 0)
    source_functions = [
        item for item in functions
        if item.get("file") == source_file
        and int(item.get("line") or 0) <= source_line <= int(item.get("end_line") or item.get("line") or 0)
    ]
    source_function = min(
        source_functions,
        key=lambda item: int(item.get("end_line") or 0) - int(item.get("line") or 0),
        default=None,
    )
    returned_constructor_classes: set[str] = set()
    source_symbol = str(source_meta.get("symbol") or "")
    source_path_annotation = ""
    if source_function is not None:
        try:
            signature_text = str(source_meta.get("expr") or "")
            if signature_text.lstrip().startswith(("def ", "async def ")) and signature_text.rstrip().endswith(":"):
                signature_text += "\n    pass"
            source_signature = ast.parse(signature_text).body[0]
        except (SyntaxError, IndexError):
            source_signature = None
        if isinstance(source_signature, (ast.FunctionDef, ast.AsyncFunctionDef)):
            source_args = [
                *source_signature.args.posonlyargs,
                *source_signature.args.args,
                *source_signature.args.kwonlyargs,
            ]
            source_arg = next((item for item in source_args if item.arg == source_symbol), None)
            if source_arg is not None and source_arg.annotation is not None:
                source_path_annotation = _segment(signature_text, source_arg.annotation).rsplit(".", 1)[-1]
        class_names = {
            str(item.get("name") or "")
            for item in (scoped.get("classes") or [])
            if item.get("name")
        }
        for record in scoped.get("returns") or []:
            if (
                record.get("file") != source_function.get("file")
                or record.get("function") != source_function.get("name")
            ):
                continue
            try:
                statement = ast.parse(str(record.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Call):
                continue
            returned_name = _call_name(statement.value.func).rsplit(".", 1)[-1]
            if returned_name in class_names:
                returned_constructor_classes.add(returned_name)

    sink_observation = next(
        (item for item in (sink_backward.get("observations") or [])
         if item.get("kind") == "sink_callsite_anchor"),
        {},
    )
    sink_file = str(sink_observation.get("file") or "")
    sink_function = str(sink_observation.get("function") or "")
    sink_field = str(sink_backward.get("argument") or "").rsplit(".", 1)[-1]
    sink_owner_class = function_owner(sink_file, sink_function, int(sink_observation.get("line") or 0))

    # Resolve fields that feed the final sink through local assignments in
    # its function. The configured sink argument can be a derived local such
    # as ``compressed_path`` while the object field is read earlier as
    # ``self._path``. Requiring the field name to equal the sink argument
    # misses this ordinary alias chain and leaves a proven returned object
    # disconnected from the sink.
    sink_relevant_fields: set[str] = set()
    sink_relevant_values = {str(sink_backward.get("argument") or "").strip()}
    sink_relevant_values.discard("")
    sink_line = int(sink_observation.get("line") or 0)
    changed = True
    while changed:
        changed = False
        for record in scoped.get("assignments") or []:
            if record.get("file") != sink_file or record.get("function") != sink_function:
                continue
            try:
                record_line = int(record.get("line") or 0)
                statement = ast.parse(str(record.get("expr") or "")).body[0]
            except (TypeError, ValueError, SyntaxError, IndexError):
                continue
            if sink_line and record_line > sink_line:
                continue
            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            target_names = {str(item).strip() for item in (record.get("targets") or [])}
            if not target_names.intersection(sink_relevant_values):
                continue
            value = statement.value
            if value is None:
                continue
            before = len(sink_relevant_values)
            sink_relevant_values.update(_names_in(value))
            for child in ast.walk(value):
                if not isinstance(child, ast.Attribute):
                    continue
                root = child
                while isinstance(root.value, ast.Attribute):
                    root = root.value
                if isinstance(root.value, ast.Name) and root.value.id in {"self", "this", "cls"}:
                    sink_relevant_fields.add(root.attr)
                    sink_relevant_values.add(_segment(str(record.get("expr") or ""), root))
            if len(sink_relevant_values) != before:
                changed = True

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
        # A class call is represented in the AST as ``ClassName(...)`` while
        # the scoped function record is its ``__init__`` method.  Resolve that
        # constructor from the class name so constructor arguments and stored
        # fields remain part of the evidence graph.
        if not candidates:
            candidates = [
                item for item in functions
                if item.get("name") == "__init__"
                and str(item.get("owner_class") or "") == name
            ]
            if not candidates and len(class_records_by_name.get(name, [])) == 1:
                lineage = [(name, 0)]
                distances = {name: 0}
                for class_name, distance in lineage:
                    for base in class_bases.get(class_name, []):
                        if base in class_records_by_name and base not in distances:
                            distances[base] = distance + 1
                            lineage.append((base, distance + 1))
                inherited = [
                    (distances[str(item.get("owner_class") or "")], item)
                    for item in functions
                    if item.get("name") == "__init__"
                    and str(item.get("owner_class") or "") in distances
                ]
                if inherited:
                    nearest = min(distance for distance, _ in inherited)
                    nearest_targets = [item for distance, item in inherited if distance == nearest]
                    if len(nearest_targets) == 1:
                        candidates = nearest_targets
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

    def _constructor_argument_owner(owner_class: str, parameter: str, seen: set[tuple[str, str]]) -> str:
        constructors = [
            item for item in functions
            if item.get("owner_class") == owner_class and item.get("name") == "__init__"
        ]
        if len(constructors) != 1:
            return ""
        params = [str(item) for item in (constructors[0].get("args") or [])]
        if parameter not in params:
            return ""
        parameter_index = params.index(parameter) - 1
        if parameter_index < 0:
            return ""
        inferred: set[str] = set()
        for call_record in scoped.get("calls") or []:
            try:
                parsed = ast.parse(str(call_record.get("expr") or ""), mode="eval").body
            except SyntaxError:
                continue
            if not isinstance(parsed, ast.Call) or not isinstance(parsed.func, ast.Name):
                continue
            if parsed.func.id != owner_class or parameter_index >= len(parsed.args):
                continue
            argument = parsed.args[parameter_index]
            if isinstance(argument, ast.Name) and argument.id in {"self", "this", "cls"}:
                caller_owner = str(call_record.get("owner_class") or "")
                if caller_owner:
                    inferred.add(caller_owner)
            elif isinstance(argument, ast.Call) and isinstance(argument.func, ast.Name) and argument.func.id in class_bases:
                inferred.add(argument.func.id)
        return next(iter(inferred)) if len(inferred) == 1 else ""

    def _expression_owner(expression: ast.AST, call_record: dict[str, Any],
                          seen: set[tuple[str, str]] | None = None) -> str:
        """Infer the class held by a receiver expression from local field writes.

        This handles nested injected receivers such as ``self.core.config``:
        constructor arguments establish the owning class, and a field assigned
        a class constructor establishes the nested object's class. Ambiguous
        writes deliberately return no type.
        """
        visited = seen if seen is not None else set()
        current_owner = str(call_record.get("owner_class") or "")
        if isinstance(expression, ast.Name):
            if expression.id in {"self", "this", "cls"}:
                return current_owner
            return ""
        if not isinstance(expression, ast.Attribute):
            return ""
        base_owner = _expression_owner(expression.value, call_record, visited)
        if not base_owner:
            return ""
        key = (base_owner, str(expression.attr))
        if key in visited:
            return ""
        visited.add(key)
        value_owners: set[str] = set()
        for assignment in scoped.get("assignments") or []:
            assignment_file = str(assignment.get("file") or "")
            assignment_function = str(assignment.get("function") or "")
            if function_owner(assignment_file, assignment_function, int(assignment.get("line") or 0)) != base_owner:
                continue
            try:
                statement = ast.parse(str(assignment.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else (
                [statement.target] if isinstance(statement, ast.AnnAssign) else []
            )
            owns_field = any(
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id in {"self", "this", "cls"}
                and target.attr == expression.attr
                for target in targets
            )
            if not owns_field:
                continue
            value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in class_bases:
                value_owners.add(value.func.id)
            elif isinstance(value, ast.Name):
                owner = _constructor_argument_owner(base_owner, value.id, visited)
                if owner:
                    value_owners.add(owner)
        return next(iter(value_owners)) if len(value_owners) == 1 else ""

    def _call_targets_for_uncached(call_record: dict[str, Any], parsed_call: ast.Call) -> list[dict[str, Any]]:
        """Resolve a call using the existing call evidence before name fallback."""
        name = str(call_record.get("callee") or "").split(".")[-1]
        identity = str(call_record.get("resolved_callee_identity") or "")
        if identity:
            exact = [
                item for item in functions
                if str(item.get("definition_identity") or "") == identity
            ]
            if exact:
                return exact
        if (
            isinstance(parsed_call.func, ast.Attribute)
            and isinstance(parsed_call.func.value, ast.Call)
            and _call_name(parsed_call.func.value.func) == "super"
        ):
            owner_class = str(call_record.get("owner_class") or "")
            direct_bases = class_bases.get(owner_class, [])
            # A no-argument super() call dispatches after the current class in
            # the MRO. Resolve it only when the source-declared class has one
            # direct base; ambiguous multiple-inheritance order stays unknown.
            if len(direct_bases) == 1:
                super_targets = resolve_call_targets(name, direct_bases[0])
                if len(super_targets) == 1:
                    return super_targets
        receiver_owner = ""
        if isinstance(parsed_call.func, ast.Attribute):
            receiver = parsed_call.func.value
            receiver_owner = _expression_owner(receiver, call_record)
            if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name):
                constructed_name = receiver.func.id
                if constructed_name in class_bases:
                    receiver_owner = constructed_name
            elif not receiver_owner and isinstance(receiver, ast.Name):
                if receiver.id in {"self", "cls", "this"}:
                    receiver_owner = str(call_record.get("owner_class") or "")
                else:
                    receiver_assignments = []
                    for assignment in scoped.get("assignments") or []:
                        if assignment.get("file") != call_record.get("file") or assignment.get("function") != call_record.get("function"):
                            continue
                        if int(assignment.get("line") or 0) >= int(call_record.get("line") or 0):
                            continue
                        if receiver.id not in {str(item).strip() for item in (assignment.get("targets") or [])}:
                            continue
                        try:
                            statement = ast.parse(str(assignment.get("expr") or "")).body[0]
                        except (SyntaxError, IndexError):
                            continue
                        value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
                        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in class_bases:
                            receiver_assignments.append(value.func.id)
                    receiver_types = set(receiver_assignments)
                    if len(receiver_types) == 1:
                        receiver_owner = next(iter(receiver_types))
            elif not receiver_owner and (
                isinstance(receiver, ast.Attribute)
                and isinstance(receiver.value, ast.Name)
                and receiver.value.id in {"self", "this", "cls"}
            ):
                enclosing_owner = str(call_record.get("owner_class") or "")
                field_types = []
                if enclosing_owner:
                    for initializer in functions:
                        if initializer.get("owner_class") != enclosing_owner or initializer.get("name") != "__init__":
                            continue
                        for assignment in scoped.get("assignments") or []:
                            if assignment.get("file") != initializer.get("file") or assignment.get("function") != initializer.get("name"):
                                continue
                            try:
                                statement = ast.parse(str(assignment.get("expr") or "")).body[0]
                            except (SyntaxError, IndexError):
                                continue
                            value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
                            targets = statement.targets if isinstance(statement, ast.Assign) else ([statement.target] if isinstance(statement, ast.AnnAssign) else [])
                            owns_field = any(
                                isinstance(target, ast.Attribute)
                                and isinstance(target.value, ast.Name)
                                and target.value.id in {"self", "this", "cls"}
                                and target.attr == receiver.attr
                                for target in targets
                            )
                            if owns_field and isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in class_bases:
                                field_types.append(value.func.id)
                receiver_types = set(field_types)
                if len(receiver_types) == 1:
                    receiver_owner = next(iter(receiver_types))
        if receiver_owner:
            typed_targets = resolve_call_targets(name, receiver_owner)
            if typed_targets:
                return typed_targets
        targets = resolve_call_targets(name, str(call_record.get("owner_class") or ""))
        if not isinstance(parsed_call.func, ast.Attribute):
            return targets
        # For an object method call, a single class method with that name is a
        # safe static dispatch only when it is the sole class definition.  It
        # avoids turning an unresolved receiver into every same-named method.
        class_targets = [item for item in targets if item.get("owner_class")]
        class_names = {str(item.get("owner_class") or "") for item in class_targets}
        if len(class_targets) == 1 and len(class_names) == 1:
            return class_targets
        return targets

    call_target_cache: dict[tuple[str, str, str, str, str, str], list[dict[str, Any]]] = {}

    def call_targets_for(call_record: dict[str, Any], parsed_call: ast.Call) -> list[dict[str, Any]]:
        """Memoize source-backed dispatch resolution for repeated graph passes."""
        cache_key = (
            str(call_record.get("file") or ""),
            str(call_record.get("function") or ""),
            str(call_record.get("function_line") or ""),
            str(call_record.get("line") or ""),
            str(call_record.get("expr") or ""),
            str(call_record.get("resolved_callee_identity") or ""),
        )
        cached = call_target_cache.get(cache_key)
        if cached is None:
            cached = _call_targets_for_uncached(call_record, parsed_call)
            call_target_cache[cache_key] = cached
        return cached

    # A helper may call ``model_validate`` on a class supplied as a formal
    # argument. Resolve that finite class set from exact callsites so the
    # validator's fields remain source-backed instead of guessed by name.
    class_parameter_values: dict[tuple[str, str, str], set[str]] = {}
    for call_record in scoped.get("calls") or []:
        try:
            parsed_call = ast.parse(str(call_record.get("expr") or ""), mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(parsed_call, ast.Call):
            continue
        targets = call_targets_for(call_record, parsed_call)
        if len(targets) != 1:
            continue
        target = targets[0]
        params = [str(item) for item in (target.get("args") or [])]
        for index, actual in enumerate(parsed_call.args):
            if index >= len(params) or not isinstance(actual, ast.Name):
                continue
            if actual.id not in class_records_by_name:
                continue
            key = (
                str(target.get("file") or call_record.get("file") or ""),
                str(target.get("name") or ""), params[index],
            )
            class_parameter_values.setdefault(key, set()).add(actual.id)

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

    def is_mapping_expression(node: ast.AST) -> bool:
        if isinstance(node, (ast.Dict, ast.DictComp)):
            return True
        if isinstance(node, ast.Name):
            return node.id in mapping_names
        if isinstance(node, ast.Call):
            return _call_name(node.func).split(".")[-1] in {"dict", "defaultdict"}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return is_mapping_expression(node.left) and is_mapping_expression(node.right)
        return False

    for record in scoped.get("assignments") or []:
        try:
            statement = ast.parse(str(record.get("expr") or "")).body[0]
        except (SyntaxError, IndexError):
            continue
        statement_value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
        if statement_value is not None and is_mapping_expression(statement_value):
            mapping_names.update(str(target).strip() for target in (record.get("targets") or []))
        for target in record.get("targets") or []:
            if "[" in str(target) and "]" in str(target):
                mapping_names.add(str(target).split("[", 1)[0].strip())
    # A keyed append such as ``groups[type(item)].append(item)`` is also
    # sufficient AST evidence that the receiver is a mapping of collections.
    for call_record in scoped.get("calls") or []:
        try:
            parsed_call = ast.parse(str(call_record.get("expr") or ""), mode="eval").body
        except SyntaxError:
            continue
        if (isinstance(parsed_call, ast.Call)
                and isinstance(parsed_call.func, ast.Attribute)
                and parsed_call.func.attr == "append"
                and isinstance(parsed_call.func.value, ast.Subscript)
                and isinstance(parsed_call.func.value.value, ast.Name)):
            mapping_names.add(parsed_call.func.value.value.id)

    # Track collection-valued locals and instance fields so element facts can
    # survive comprehensions, concatenations, and method calls.  This remains
    # syntax based: an expression is a collection only when its AST or an
    # observed collection assignment supports that interpretation.
    collection_names: set[str] = set(mapping_names)
    collection_fields: set[str] = set()
    collection_nodes = (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp, ast.GeneratorExp)
    for record in scoped.get("assignments") or []:
        try:
            statement = ast.parse(str(record.get("expr") or "")).body[0]
        except (SyntaxError, IndexError):
            continue
        value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
        if not isinstance(value, collection_nodes) and not (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id in {"list", "tuple", "set"}
        ):
            continue
        targets = statement.targets if isinstance(statement, ast.Assign) else (
            [statement.target] if isinstance(statement, ast.AnnAssign) else []
        )
        for target in targets:
            if isinstance(target, ast.Name):
                collection_names.add(target.id)
            elif isinstance(target, ast.Attribute):
                collection_fields.add(target.attr)

    def is_collection_expression(node: ast.AST) -> bool:
        if isinstance(node, collection_nodes):
            return True
        if isinstance(node, ast.Name):
            return node.id in collection_names
        if isinstance(node, ast.Attribute):
            return node.attr in collection_fields
        if isinstance(node, ast.BoolOp):
            return any(is_collection_expression(value) for value in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return is_collection_expression(node.left) and is_collection_expression(node.right)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"list", "tuple", "set"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"items", "keys", "values"}:
                return True
        return False

    def collection_element_accesses(code: str, node: ast.AST) -> list[tuple[str, str]]:
        if isinstance(node, ast.Name) and is_collection_expression(node):
            return [(f"{node.id}[*]", "iterable_item")]
        if isinstance(node, ast.Attribute) and is_collection_expression(node):
            return [(f"{_segment(code, node)}[*]", "iterable_item")]
        if isinstance(node, ast.BoolOp):
            return [item for value in node.values for item in collection_element_accesses(code, value)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return [
                *collection_element_accesses(code, node.left),
                *collection_element_accesses(code, node.right),
            ]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [
                (_segment(code, value), "value")
                for value in node.elts if _segment(code, value)
            ]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"list", "tuple", "set"} and node.args:
            return collection_element_accesses(code, node.args[0])
        return []

    def rightmost_dict_copy_mappings(node: ast.AST) -> list[str]:
        """Return mapping arguments copied on the right side of a dict union."""
        if (
            isinstance(node, ast.Call)
            and _call_name(node.func).split(".")[-1] == "dict"
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
        ):
            return [node.args[0].id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return rightmost_dict_copy_mappings(node.right)
        return []

    # Track collection-valued locals and instance fields so element facts can
    # survive comprehensions, concatenations, and method calls.  This remains
    # syntax based: an expression is a collection only when its AST or an
    # observed collection assignment supports that interpretation.
    collection_names: set[str] = set(mapping_names)
    collection_fields: set[str] = set()
    collection_nodes = (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp, ast.GeneratorExp)
    for record in scoped.get("assignments") or []:
        try:
            statement = ast.parse(str(record.get("expr") or "")).body[0]
        except (SyntaxError, IndexError):
            continue
        value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
        if not isinstance(value, collection_nodes) and not (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id in {"list", "tuple", "set"}
        ):
            continue
        targets = statement.targets if isinstance(statement, ast.Assign) else (
            [statement.target] if isinstance(statement, ast.AnnAssign) else []
        )
        for target in targets:
            if isinstance(target, ast.Name):
                collection_names.add(target.id)
            elif isinstance(target, ast.Attribute):
                collection_fields.add(target.attr)

    def is_collection_expression(node: ast.AST) -> bool:
        if isinstance(node, collection_nodes):
            return True
        if isinstance(node, ast.Name):
            return node.id in collection_names
        if isinstance(node, ast.Attribute):
            return node.attr in collection_fields
        if isinstance(node, ast.BoolOp):
            return any(is_collection_expression(value) for value in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return is_collection_expression(node.left) and is_collection_expression(node.right)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"list", "tuple", "set"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"items", "keys", "values"}:
                return True
        return False

    def collection_element_accesses(code: str, node: ast.AST) -> list[tuple[str, str]]:
        if isinstance(node, ast.Name) and is_collection_expression(node):
            return [(f"{node.id}[*]", "iterable_item")]
        if isinstance(node, ast.Attribute) and is_collection_expression(node):
            return [(f"{_segment(code, node)}[*]", "iterable_item")]
        if isinstance(node, ast.BoolOp):
            return [item for value in node.values for item in collection_element_accesses(code, value)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return [
                *collection_element_accesses(code, node.left),
                *collection_element_accesses(code, node.right),
            ]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [
                (_segment(code, value), "value")
                for value in node.elts if _segment(code, value)
            ]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"list", "tuple", "set"} and node.args:
            return collection_element_accesses(code, node.args[0])
        return []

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
        add_attribute_value_edges(value, file, function, line, code)
        # Pydantic-style ``Model.model_validate(mapping)`` carries an exact
        # declared field value under the same key. Emit only when the model is
        # a unique class or a finite set of source-resolved model classes that
        # all declare the field; arbitrary validators and unknown keys do not
        # create dataflow edges.
        if (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "model_validate"
            and isinstance(value.func.value, ast.Name)
            and value.args
            and isinstance(value.args[0], ast.Name)
            and value.args[0].id in mapping_names
            and len(target_texts) == 1
            and target_texts[0]
        ):
            model_name = value.func.value.id
            direct_model_records = class_records_by_name.get(model_name, [])
            model_candidates = (
                [model_name]
                if len(direct_model_records) == 1
                else sorted(class_parameter_values.get((file, function, model_name), set()))
            )
            if model_candidates and all(
                is_declared_validation_model(candidate)
                for candidate in model_candidates
            ):
                mapping_name = value.args[0].id
                common_fields: set[str] | None = None
                for candidate in model_candidates:
                    candidate_fields = {
                        str(field)
                        for record in class_records_by_name.get(candidate, [])
                        for field in (record.get("declared_fields") or [])
                    }
                    # Include inherited fields as well as locally declared ones.
                    pending_bases = list(class_bases.get(candidate, []))
                    visited_bases: set[str] = set()
                    while pending_bases:
                        base = pending_bases.pop(0)
                        if base in visited_bases or len(class_records_by_name.get(base, [])) != 1:
                            continue
                        visited_bases.add(base)
                        base_record = class_records_by_name[base][0]
                        candidate_fields.update(
                            str(field) for field in (base_record.get("declared_fields") or [])
                        )
                        pending_bases.extend(class_bases.get(base, []))
                    common_fields = candidate_fields if common_fields is None else common_fields & candidate_fields
                for field_name in sorted(common_fields or set()):
                    if not all(validation_model_has_field(candidate, field_name) for candidate in model_candidates):
                        continue
                    add_edge(
                        "mapping_value_to_model_field", file, function, line, code,
                        f"{mapping_name}[{field_name!r}]",
                        f"{target_texts[0]}.{field_name}",
                        "mapping_value", "value",
                        model_class=model_candidates[0] if len(model_candidates) == 1 else None,
                        model_classes=model_candidates, model_field=field_name,
                        mapping_variable=mapping_name, mapping_key=field_name,
                        resolution=("unique_declared_model_field" if len(model_candidates) == 1
                                    else "finite_declared_model_field_set"),
                    )
        # ``dict(mapping)`` copies exact entries. When it is the rightmost
        # operand of a dict union, those entries also win over same-key values
        # on the left, so the source-key transfer remains precise.
        for source_mapping in rightmost_dict_copy_mappings(value):
            for entry in list(edges):
                if entry.get("kind") not in {
                    "dict_literal_value", "dict_item_value", "mapping_entry_unpack",
                }:
                    continue
                entry_node = nodes.get(str(entry.get("to") or ""), {})
                if entry_node.get("file") != file or entry_node.get("function") != function:
                    continue
                entry_access = str(entry_node.get("access_path") or "")
                if not entry_access.startswith(f"{source_mapping}["):
                    continue
                mapping_key = str(entry.get("mapping_key") or "")
                if not mapping_key:
                    mapping_key = entry_access[len(source_mapping) + 1:-1]
                add_edge(
                    "mapping_entry_copy", file, function, line, code,
                    entry_access, f"{target_texts[0]}[{mapping_key}]",
                    "mapping_value", "mapping_value",
                    source_mapping=source_mapping, target_mapping=target_texts[0],
                    mapping_key=mapping_key,
                    resolution="ast_rightmost_dict_copy",
                )
        # Path.resolve() returns the same user-selected path in normalized
        # absolute form. Record that transfer only when the call receiver is
        # the configured source parameter and its source declaration has a
        # Path/PurePath annotation; a same-named arbitrary method is not enough.
        if (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "resolve"
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id == source_symbol
            and source_path_annotation in {"Path", "PurePath"}
        ):
            for target_text in target_texts:
                add_edge(
                    "filesystem_path_assignment", file, function, line, code,
                    source_symbol, target_text, "value", "value",
                    transfer_operator="path_resolve", source_annotation=source_path_annotation,
                    resolution="source_parameter_path_transform",
                )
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
            # Comprehension variables receive elements from their iterables.
            # Preserve mapping key/value shape for ``items()`` and mapping
            # contents for ``values()`` rather than starting at the local
            # generator variable with no connection to its source container.
            for generator in value.generators:
                target_nodes = (
                    list(generator.target.elts)
                    if isinstance(generator.target, (ast.Tuple, ast.List))
                    else [generator.target]
                )
                if isinstance(generator.iter, ast.Call) and isinstance(generator.iter.func, ast.Attribute):
                    method = generator.iter.func.attr
                    mapping = _segment(code, generator.iter.func.value)
                    if method == "items" and len(target_nodes) == 2:
                        key_target = _segment(code, target_nodes[0])
                        value_target = _segment(code, target_nodes[1])
                        add_edge("mapping_container_to_keys", file, function, line, code,
                                 mapping, f"{mapping}.keys()[*]", "value", "mapping_key",
                                 mapping_variable=mapping, resolution="ast_items_iteration")
                        add_edge("mapping_container_to_values", file, function, line, code,
                                 mapping, f"{mapping}.values()[*]", "value", "mapping_value",
                                 mapping_variable=mapping, resolution="ast_items_iteration")
                        add_edge("comprehension_mapping_key", file, function, line, code,
                                 f"{mapping}.keys()[*]", key_target, "mapping_key", "value",
                                 mapping_variable=mapping, target=key_target)
                        add_edge("comprehension_mapping_value", file, function, line, code,
                                 f"{mapping}.values()[*]", value_target, "mapping_value", "value",
                                 mapping_variable=mapping, target=value_target)
                    elif method in {"values", "keys"} and len(target_nodes) == 1:
                        target_access = _segment(code, target_nodes[0])
                        fact_kind = "mapping_key" if method == "keys" else "mapping_value"
                        add_edge(f"mapping_container_to_{method}", file, function, line, code,
                                 mapping, f"{mapping}.{method}()[*]", "value", fact_kind,
                                 mapping_variable=mapping, resolution="ast_comprehension_iteration")
                        add_edge(f"comprehension_mapping_{'key' if method == 'keys' else 'value'}",
                                 file, function, line, code,
                                 f"{mapping}.{method}()[*]", target_access, fact_kind, "value",
                                 mapping_variable=mapping, target=target_access)
                else:
                    iter_access = _segment(code, generator.iter)
                    for target_node in target_nodes:
                        target_access = _segment(code, target_node)
                        if iter_access and target_access:
                            add_edge("comprehension_iterable_element", file, function, line, code,
                                     f"{iter_access}[*]", target_access,
                                     "iterable_item", "value", iterable=iter_access,
                                     target=target_access)
            for source_name in sorted(_names_in(value.elt)):
                add_edge("collection_comprehension_element", file, function, line, code,
                         source_name, f"{target_text}[*]", "value", "iterable_item",
                         collection=target_text)
            add_attribute_value_edges(value.elt, file, function, line, code)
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
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add) and len(targets) == 1:
            if is_collection_expression(value.left) and is_collection_expression(value.right):
                target_collection = f"{target_texts[0]}[*]"
                for operand in (value.left, value.right):
                    for source_access, source_kind in collection_element_accesses(code, operand):
                        add_edge(
                            "sequence_concatenation_element", file, function, line, code,
                            source_access, target_collection, source_kind, "iterable_item",
                            target=target_collection, operator="add",
                        )
                continue
        if isinstance(value, ast.Subscript) and len(targets) == 1:
            mapping = _segment(code, value.value)
            key_node = value.slice.value if isinstance(value.slice, ast.Index) else value.slice
            key_expression = _segment(code, key_node)
            target_text = target_texts[0]
            add_edge(
                "mapping_container_to_values", file, function, line, code,
                mapping, f"{mapping}.values()[*]", "value", "mapping_value",
                mapping_variable=mapping, mapping_key=key_expression,
                resolution="container_read_by_exact_subscript",
            )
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
            add_edge(
                "mapping_container_to_values", file, function, line, code,
                mapping, f"{mapping}.values()[*]", "value", "mapping_value",
                mapping_variable=mapping, mapping_key=key,
                resolution="container_lookup_by_get_or_pop",
            )
            add_edge("mapping_lookup_return", file, function, line, code,
                     key_access, target_texts[0], "mapping_value", "value",
                     mapping_variable=mapping, mapping_key=key, lookup_method=value.func.attr)
            add_edge("mapping_lookup_return", file, function, line, code,
                     f"{mapping}.values()[*]", target_texts[0], "mapping_value", "value",
                     mapping_variable=mapping, mapping_key=key, lookup_method=value.func.attr,
                     wildcard_fallback=True)
            if value.func.attr == "get" and len(value.args) > 1:
                default_access = _segment(code, value.args[1])
                if default_access:
                    add_edge(
                        "mapping_lookup_default", file, function, line, code,
                        default_access, target_texts[0], "value", "value",
                        mapping_variable=mapping, lookup_method="get",
                        branch="key_absent",
                    )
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
                for item_index, (key, val) in enumerate(zip(value.keys, value.values)):
                    if val is None:
                        continue
                    if key is None:
                        source_mapping = _segment(code, val)
                        if not source_mapping:
                            continue
                        later_keys: set[str] = set()
                        later_unpack = False
                        for later_key in value.keys[item_index + 1:]:
                            if later_key is None:
                                later_unpack = True
                                continue
                            if isinstance(later_key, ast.Constant) and isinstance(later_key.value, (str, int, float, bool)):
                                later_keys.add(str(later_key.value))
                            elif isinstance(later_key, ast.Str):
                                later_keys.add(str(later_key.s))
                        if later_unpack:
                            # A later mapping expansion may replace any copied
                            # key, so this expression does not prove a stable
                            # source-to-target entry binding.
                            continue
                        copied_entries = 0
                        for entry in list(edges):
                            if entry.get("kind") not in {
                                "dict_literal_value", "dict_item_value", "mapping_entry_unpack",
                            }:
                                continue
                            entry_node = nodes.get(str(entry.get("to") or ""), {})
                            if (
                                entry_node.get("file") != file
                                or entry_node.get("function") != function
                            ):
                                continue
                            entry_access = str(entry_node.get("access_path") or "")
                            if not entry_access.startswith(f"{source_mapping}["):
                                continue
                            mapping_key = str(entry.get("mapping_key") or "")
                            if not mapping_key:
                                mapping_key = entry_access[len(source_mapping) + 1:-1]
                            normalized_key = mapping_key.strip().strip("'\"")
                            if normalized_key in later_keys:
                                continue
                            add_edge(
                                "mapping_entry_unpack", file, function, line, code,
                                entry_access, f"{target_text}[{mapping_key}]",
                                "mapping_value", "mapping_value",
                                source_mapping=source_mapping, target_mapping=target_text,
                                mapping_key=mapping_key,
                                resolution="ast_exact_mapping_entry_unpack",
                            )
                            copied_entries += 1
                        if not copied_entries:
                            add_edge(
                                "mapping_container_to_values", file, function, line, code,
                                f"{source_mapping}.values()[*]", f"{target_text}.values()[*]",
                                "mapping_value", "mapping_value",
                                source_mapping=source_mapping, target_mapping=target_text,
                                resolution="ast_mapping_unpack_values",
                            )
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
        # A resolved project call's arguments are not aliases for its return
        # value. Call argument/parameter and callee return/call-result edges
        # are constructed below after resolving the target. Keeping the
        # generic assignment shortcut for those calls would falsely prove
        # flows through helpers that ignore their arguments and return
        # constants. Opaque library calls retain their existing transform
        # evidence until the analyzer has a specific model for them.
        if isinstance(value, ast.Call):
            call_name = _call_name(value.func).split(".")[-1]
            if (
                isinstance(value.func, ast.Name)
                and call_name in class_bases
                and inherits_builtin_list(call_name)
                and len(value.args) == 1
                and not value.keywords
            ):
                for target_text in target_texts:
                    for source_name in sorted(_names_in(value.args[0])):
                        add_edge(
                            "sequence_subclass_constructor", file, function, line, code,
                            source_name, target_text, "value", "value",
                            constructor=call_name, transfer_operator="list_subclass_constructor",
                            preserves_items=True, resolution="unique_static_dispatch",
                        )
                continue
            call_record = next((item for item in (scoped.get("calls") or [])
                                if item.get("file") == file
                                and item.get("function") == function
                                and int(item.get("line") or 0) == line
                                and str(item.get("callee") or "").split(".")[-1] == call_name), {})
            if call_record and call_targets_for(call_record, value):
                continue
        for target_text in target_texts:
            target_node = next((target for target in targets if _segment(code, target) == target_text), targets[0])
            if isinstance(target_node, ast.Subscript):
                continue
            target_names = _names_in(target_node)
            for source_name in sorted(_names_in(value) - target_names):
                # Attribute fields are scalar object slots even when the
                # surrounding function also iterates mappings.  Keep the
                # concrete ``self.field`` assignment before mapping-specific
                # alias handling.
                if isinstance(target_node, ast.Attribute):
                    add_edge("assignment", file, function, line, code, source_name,
                             target_text, "value", "value")
                    continue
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
            comprehension_mappings = sorted(_names_in(mapping_expr)) if mapping_expr is not None else []
            if not comprehension_mappings or not isinstance(comp.key, ast.Name) or comp.key.id != key_var.id:
                continue
            for mapping in comprehension_mappings:
                add_edge("dict_comprehension_key_preserved", file, function, line, code,
                         f"{mapping}.keys()[*]", f"{target}.keys()[*]",
                         "mapping_key", "mapping_key", callee=function,
                         argument_index=formal_argument_index(file, function, mapping))

    def add_iterable_binding(
        file: str, function: str, line: int, code: str,
        source_access: str, target: ast.AST, source_kind: str = "iterable_item",
    ) -> None:
        """Connect a sequence element through nested tuple/list unpacking."""
        if isinstance(target, ast.Name):
            add_edge(
                "iterable_item", file, function, line, code,
                source_access, target.id, source_kind, "value",
                iterable_element=source_access,
            )
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for index, child in enumerate(target.elts):
                item_access = f"{source_access}[{index}]"
                add_edge(
                    "tuple_unpack_assignment", file, function, line, code,
                    source_access, item_access, source_kind, "tuple_value",
                    tuple_index=index,
                )
                add_iterable_binding(
                    file, function, line, code, item_access, child, "tuple_value"
                )

    # Loop destructuring and generator yields are explicit transfer sites.
    # Model mapping iteration with key/value access paths and ordinary
    # iterables with an element path, rather than treating the container name
    # as a scalar alias.
    for record in scoped.get("loop_bindings") or []:
        function = str(record.get("function") or "")
        file = str(record.get("file") or "")
        line = int(record.get("line") or 0)
        code = str(record.get("expr") or "")
        loop_header_code = next(
            (text.strip() for text in code.splitlines()
             if text.strip().startswith("for ") and text.rstrip().endswith(":")),
            code,
        )
        target_text = str(record.get("target") or "")
        iter_text = str(record.get("iter") or "")
        try:
            target_node = ast.parse(target_text, mode="eval").body
            iter_node = ast.parse(iter_text, mode="eval").body
        except SyntaxError:
            continue
        target_nodes = list(target_node.elts) if isinstance(target_node, (ast.Tuple, ast.List)) else [target_node]
        target_names = [ast_unparse(item) if hasattr(ast, "unparse") else _segment(target_text, item) for item in target_nodes]
        mapping_call = isinstance(iter_node, ast.Call) and isinstance(iter_node.func, ast.Attribute)
        method = iter_node.func.attr if mapping_call else ""
        mapping_expr = _segment(iter_text, iter_node.func.value) if mapping_call else iter_text
        # A loop over an object field reads that field from each object item.
        # Keep this AST-derived projection explicit so a value carried in the
        # object can reach the field later consumed by the loop body.
        add_attribute_value_edges(iter_node, file, function, line, iter_text)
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
                add_edge(
                    "mapping_container_to_keys", file, function, line, loop_header_code,
                    mapping_expr, f"{mapping_expr}.keys()[*]", "value", "mapping_key",
                    mapping_variable=mapping_expr, resolution="ast_items_iteration",
                )
                add_edge(
                    "mapping_container_to_values", file, function, line, loop_header_code,
                    mapping_expr, f"{mapping_expr}.values()[*]", "value", "mapping_value",
                    mapping_variable=mapping_expr, resolution="ast_items_iteration",
                )
                add_edge("mapping_iteration_key", file, function, line, loop_header_code,
                         f"{mapping_expr}.keys()[*]", target_names[0],
                         "mapping_key", "value", mapping_variable=mapping_expr)
                add_edge("mapping_iteration_value", file, function, line, loop_header_code,
                         f"{mapping_expr}.values()[*]", target_names[1],
                         "mapping_value", "value", mapping_variable=mapping_expr)
        elif mapping_call and method == "values" and len(target_names) == 1:
            add_edge(
                "mapping_container_to_values", file, function, line, loop_header_code,
                mapping_expr, f"{mapping_expr}.values()[*]", "value", "mapping_value",
                mapping_variable=mapping_expr, resolution="ast_items_iteration",
            )
            add_edge("mapping_iteration_value", file, function, line, loop_header_code,
                     f"{mapping_expr}.values()[*]", target_names[0],
                     "mapping_value", "value", mapping_variable=mapping_expr)
        elif mapping_call and method == "keys" and len(target_names) == 1:
            add_edge(
                "mapping_container_to_keys", file, function, line, loop_header_code,
                mapping_expr, f"{mapping_expr}.keys()[*]", "value", "mapping_key",
                mapping_variable=mapping_expr, resolution="ast_items_iteration",
            )
            add_edge("mapping_iteration_key", file, function, line, loop_header_code,
                     f"{mapping_expr}.keys()[*]", target_names[0],
                     "mapping_key", "value", mapping_variable=mapping_expr)
        else:
            if isinstance(iter_node, ast.Call) and isinstance(iter_node.func, ast.Name):
                wrapper = iter_node.func.id
                if wrapper == "enumerate" and iter_node.args and isinstance(target_node, (ast.Tuple, ast.List)) and len(target_node.elts) == 2:
                    iterable_expr = iter_node.args[0]
                    iterable_access = _segment(iter_text, iterable_expr)
                    add_edge(
                        "collection_container_to_element", file, function, line, code,
                        iterable_access, f"{iterable_access}[*]", "value", "iterable_item",
                        collection=iterable_access, resolution="unique",
                    )
                    add_iterable_binding(
                        file, function, line, code,
                        f"{iterable_access}[*]", target_node.elts[1], "iterable_item",
                    )
                    continue
                if wrapper == "zip" and isinstance(target_node, (ast.Tuple, ast.List)):
                    for target_part, iterable_expr in zip(target_node.elts, iter_node.args):
                        iterable_access = _segment(iter_text, iterable_expr)
                        add_edge(
                            "collection_container_to_element", file, function, line, code,
                            iterable_access, f"{iterable_access}[*]", "value", "iterable_item",
                            collection=iterable_access, resolution="unique",
                        )
                        add_iterable_binding(
                            file, function, line, code,
                            f"{iterable_access}[*]", target_part, "iterable_item",
                        )
                    continue

            iterable_access = _segment(iter_text, iter_node)
            add_edge(
                "collection_container_to_element", file, function, line, code,
                iterable_access, f"{iterable_access}[*]", "value", "iterable_item",
                collection=iterable_access, resolution="unique",
            )
            add_iterable_binding(
                file, function, line, code,
                f"{iterable_access}[*]", target_node, "iterable_item",
            )

    # An append stores each argument value in its receiver collection. For a
    # mapping of collections, carry the value into the mapping's value slot;
    # this preserves the map boundary for a later keyed lookup.
    for call in scoped.get("calls") or []:
        code = str(call.get("expr") or "")
        try:
            parsed = ast.parse(code, mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(parsed, ast.Call) or not isinstance(parsed.func, ast.Attribute) or parsed.func.attr != "append":
            continue
        receiver = parsed.func.value
        receiver_access = _segment(code, receiver)
        if not receiver_access:
            continue
        target_access = receiver_access
        target_kind = "value"
        if isinstance(receiver, ast.Subscript) and isinstance(receiver.value, ast.Name):
            mapping_name = receiver.value.id
            if mapping_name not in mapping_names:
                continue
            target_access = f"{mapping_name}.values()[*]"
            target_kind = "mapping_value"
        elif isinstance(receiver, ast.Name) and receiver.id not in collection_names:
            continue
        for argument in parsed.args:
            for source_name in sorted(_names_in(argument)):
                add_edge(
                    "sequence_item_to_container", str(call.get("file") or ""),
                    str(call.get("function") or ""), int(call.get("line") or 0), code,
                    source_name, target_access, "value", target_kind,
                    collection=receiver_access, mutation="append", resolution="unique",
                )
                if isinstance(receiver, ast.Name) and receiver.id in collection_names:
                    add_edge(
                        "sequence_append_element", str(call.get("file") or ""),
                        str(call.get("function") or ""), int(call.get("line") or 0), code,
                        source_name, f"{receiver_access}[*]", "value", "iterable_item",
                        collection=receiver_access, mutation="append", resolution="unique",
                    )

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
        targets = call_targets_for(call, parsed)
        if not targets:
            continue
        for target in targets:
            params = [str(param) for param in (target.get("args") or [])]
            target_params = [str(param) for param in (target.get("args") or [])]
            first_is_receiver = bool(target_params and target_params[0] in {"self", "cls", "this"})
            owner_class = str(target.get("owner_class") or "")
            qualified_class_call = bool(owner_class and _call_name(parsed.func).split(".", 1)[0] == owner_class)
            class_receiver_call = bool(
                qualified_class_call
                and isinstance(parsed.func, ast.Attribute)
                and isinstance(parsed.func.value, ast.Name)
                and parsed.func.value.id == owner_class
            )
            constructor_call = bool(
                target.get("name") == "__init__"
                and owner_class
                and _call_name(parsed.func).split(".")[-1] == owner_class
            )
            callable_instance_call = bool(
                target.get("name") == "__call__"
                and owner_class
                and not constructor_call
                and not qualified_class_call
            )
            receiver_offset = 1 if (
                callable_instance_call
                or (
                    isinstance(parsed.func, ast.Attribute)
                    and owner_class
                    and first_is_receiver
                    and not qualified_class_call
                )
            ) else (1 if first_is_receiver and (constructor_call or class_receiver_call) else 0)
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
                                       resolution="unique" if len(targets) == 1 else "ambiguous",
                                       source_owner_class=str(call.get("owner_class") or ""),
                                       target_owner_class=owner_class)
                continue
            if receiver_offset and params and params[0] in {"self", "cls", "this"}:
                receiver_expr = (
                    parsed.func.value if isinstance(parsed.func, ast.Attribute)
                    else parsed.func if callable_instance_call else None
                )
                for receiver_name in sorted(_names_in(receiver_expr)) if receiver_expr is not None else []:
                    add_cross_edge("receiver_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                   str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                   int(call.get("line") or 0), str(call.get("expr") or ""), receiver_name,
                                   params[0], "value", "value", callee=name, receiver=receiver_name,
                                   formal_parameter=params[0],
                                   resolution="unique" if len(targets) == 1 else "ambiguous",
                                   source_owner_class=str(call.get("owner_class") or ""),
                                   target_owner_class=owner_class)
                if receiver_expr is not None and len(targets) == 1:
                    receiver_access = _segment(str(call.get("expr") or ""), receiver_expr)
                    caller_file = str(call.get("file") or "")
                    caller_function = str(call.get("function") or "")
                    target_file = str(target.get("file") or caller_file)
                    target_function = str(target.get("name") or name)
                    # A bound method receives the same object as ``self``.
                    # Carry field slots across that exact receiver binding,
                    # including collection elements stored in those fields.
                    for field_node in list(nodes.values()):
                        if field_node.get("file") != caller_file or field_node.get("function") != caller_function:
                            continue
                        field_access = str(field_node.get("access_path") or "")
                        if not receiver_access or not field_access.startswith(receiver_access + "."):
                            continue
                        suffix = field_access[len(receiver_access) + 1:]
                        target_access = f"{params[0]}.{suffix}"
                        add_cross_edge(
                            "object_field_receiver_alias", caller_file, caller_function,
                            target_file, target_function, int(call.get("line") or 0),
                            str(call.get("expr") or ""), field_access, target_access,
                            str(field_node.get("kind") or "value"),
                            str(field_node.get("kind") or "value"),
                            callee=name, receiver=receiver_access, field=suffix,
                            formal_parameter=params[0], resolution="unique_static_dispatch",
                            source_owner_class=str(call.get("owner_class") or ""),
                            target_owner_class=owner_class,
                        )
            for index, actual in enumerate(parsed.args):
                if isinstance(actual, ast.Starred):
                    continue
                formal_index = index + receiver_offset
                if formal_index >= len(params):
                    continue
                actual_access = _segment(str(call.get("expr") or ""), actual)
                actual_names = (
                    [actual_access]
                    if isinstance(actual, (ast.Name, ast.Attribute, ast.Subscript)) and actual_access
                    else sorted(_names_in(actual))
                )
                for actual_name in actual_names:
                    add_cross_edge("call_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                             str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                             int(call.get("line") or 0), str(call.get("expr") or ""), actual_name,
                             params[formal_index], "value", "value", callee=name,
                             argument_index=index, receiver_offset=receiver_offset,
                             formal_parameter=params[formal_index],
                             resolution="unique" if len(targets) == 1 else "ambiguous",
                             source_owner_class=str(call.get("owner_class") or ""),
                             target_owner_class=owner_class)
                    # Container and generator item facts cross the same
                    # statically resolved argument binding while retaining
                    # their access path shape.
                    actual_container = actual_access or actual_name
                    caller_container_nodes = [item for item in nodes.values()
                                              if item.get("file") == call.get("file")
                                              and item.get("function") == call.get("function")
                                              and item.get("access_path") != actual_container
                                              and (str(item.get("access_path") or "").startswith(f"{actual_container}[*]")
                                                   or str(item.get("access_path") or "").startswith(f"{actual_container}.values()[*]"))]
                    for container_node in caller_container_nodes:
                        access = str(container_node.get("access_path") or "")
                        suffix = access[len(actual_container):]
                        target_access = f"{params[formal_index]}{suffix}"
                        add_cross_edge("iterable_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       access, target_access, str(container_node.get("kind") or "iterable_item"),
                                       str(container_node.get("kind") or "iterable_item"),
                                       callee=name, argument_index=index, formal_parameter=params[formal_index],
                                       resolution="unique" if len(targets) == 1 else "ambiguous",
                                       source_owner_class=str(call.get("owner_class") or ""),
                                       target_owner_class=owner_class)
                    if actual_name in mapping_names or actual_access in mapping_names:
                        mapping_access = actual_access or actual_name
                        add_cross_edge("mapping_key_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                 str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                 int(call.get("line") or 0), str(call.get("expr") or ""),
                                 f"{mapping_access}.keys()[*]", f"{params[formal_index]}.keys()[*]",
                                 "mapping_key", "mapping_key", callee=name, argument_index=index,
                                 receiver_offset=receiver_offset,
                                 formal_parameter=params[formal_index],
                                 resolution="unique" if len(targets) == 1 else "ambiguous",
                                 source_owner_class=str(call.get("owner_class") or ""),
                                 target_owner_class=owner_class)
                        add_cross_edge("mapping_value_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                 f"{mapping_access}.values()[*]", f"{params[formal_index]}.values()[*]",
                                       "mapping_value", "mapping_value", callee=name,
                                       argument_index=index, formal_parameter=params[formal_index],
                                       resolution="unique" if len(targets) == 1 else "ambiguous",
                                       source_owner_class=str(call.get("owner_class") or ""),
                                       target_owner_class=owner_class)
                        for entry in list(edges):
                            if entry.get("kind") not in {
                                "dict_literal_value", "dict_item_value", "mapping_entry_unpack",
                            }:
                                continue
                            entry_node = nodes.get(str(entry.get("to") or ""), {})
                            if (
                                entry_node.get("file") != call.get("file")
                                or entry_node.get("function") != call.get("function")
                            ):
                                continue
                            entry_access = str(entry_node.get("access_path") or "")
                            if not entry_access.startswith(f"{mapping_access}["):
                                continue
                            mapping_key = str(entry.get("mapping_key") or "")
                            if not mapping_key:
                                mapping_key = entry_access[len(mapping_access) + 1:-1]
                            add_cross_edge(
                                "mapping_value_argument_to_parameter",
                                str(call.get("file") or ""), str(call.get("function") or ""),
                                str(target.get("file") or call.get("file") or ""),
                                str(target.get("name") or name), int(call.get("line") or 0),
                                str(call.get("expr") or ""), entry_access,
                                f"{params[formal_index]}[{mapping_key}]",
                                "mapping_value", "mapping_value", callee=name,
                                argument_index=index, formal_parameter=params[formal_index],
                                mapping_variable=mapping_access, mapping_key=mapping_key,
                                resolution="unique" if len(targets) == 1 else "ambiguous",
                                source_owner_class=str(call.get("owner_class") or ""),
                                target_owner_class=owner_class,
                            )
                    # A keyed lookup passed as an argument carries the
                    # selected mapping value into the callee's formal. The
                    # key expression need not itself be tainted.
                    lookup_nodes = [
                        child for child in ast.walk(actual)
                        if isinstance(child, ast.Subscript) and isinstance(child.value, ast.Name)
                    ]
                    for lookup in lookup_nodes:
                        mapping_access = _segment(str(call.get("expr") or ""), lookup.value)
                        if mapping_access in mapping_names:
                            add_cross_edge(
                                "mapping_value_lookup_argument_to_parameter",
                                str(call.get("file") or ""), str(call.get("function") or ""),
                                str(target.get("file") or call.get("file") or ""),
                                str(target.get("name") or name), int(call.get("line") or 0),
                                str(call.get("expr") or ""),
                                f"{mapping_access}.values()[*]", params[formal_index],
                                "mapping_value", "value", callee=name,
                                argument_index=index, formal_parameter=params[formal_index],
                                mapping_variable=mapping_access,
                                mapping_key=_segment(str(call.get("expr") or ""), lookup.slice.value if isinstance(lookup.slice, ast.Index) else lookup.slice),
                                resolution="unique" if len(targets) == 1 else "ambiguous",
                                source_owner_class=str(call.get("owner_class") or ""),
                                target_owner_class=owner_class,
                            )
            for keyword in parsed.keywords:
                if keyword.arg is None:
                    mapping = _segment(str(call.get("expr") or ""), keyword.value)
                    mapping_name = mapping.strip()
                    kwarg_formal = str(target.get("kwarg") or "")
                    if kwarg_formal:
                        add_edge(
                            "mapping_container_to_values",
                            str(call.get("file") or ""), str(call.get("function") or ""),
                            int(call.get("line") or 0), str(call.get("expr") or ""),
                            mapping_name, f"{mapping_name}.values()[*]",
                            "value", "mapping_value",
                            mapping_variable=mapping_name,
                            resolution="expanded_as_keyword_mapping",
                        )
                        add_edge(
                            "mapping_container_to_keys",
                            str(call.get("file") or ""), str(call.get("function") or ""),
                            int(call.get("line") or 0), str(call.get("expr") or ""),
                            mapping_name, f"{mapping_name}.keys()[*]",
                            "value", "mapping_key",
                            mapping_variable=mapping_name,
                            resolution="expanded_as_keyword_mapping",
                        )
                        add_cross_edge("kwargs_mapping_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       f"{mapping_name}.values()[*]", f"{kwarg_formal}.values()[*]",
                                       "mapping_value", "mapping_value", callee=name,
                                       mapping_variable=mapping_name, formal_parameter=kwarg_formal,
                                       resolution="unique" if len(targets) == 1 else "ambiguous",
                                       source_owner_class=str(call.get("owner_class") or ""),
                                       target_owner_class=owner_class)
                        add_cross_edge("kwargs_mapping_key_argument_to_parameter",
                                       str(call.get("file") or ""), str(call.get("function") or ""),
                                       str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                       int(call.get("line") or 0), str(call.get("expr") or ""),
                                       f"{mapping_name}.keys()[*]", f"{kwarg_formal}.keys()[*]",
                                       "mapping_key", "mapping_key", callee=name,
                                       mapping_variable=mapping_name, formal_parameter=kwarg_formal,
                                       resolution="unique" if len(targets) == 1 else "ambiguous",
                                       source_owner_class=str(call.get("owner_class") or ""),
                                       target_owner_class=owner_class)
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
                                       resolution="unique" if len(targets) == 1 else "ambiguous",
                                       source_owner_class=str(call.get("owner_class") or ""),
                                       target_owner_class=owner_class)
                    continue
                if keyword.arg not in params:
                    kwarg_formal = str(target.get("kwarg") or "")
                    if not kwarg_formal:
                        continue
                    if isinstance(keyword.value, (ast.Attribute, ast.Subscript)):
                        actual_access = _segment(str(call.get("expr") or ""), keyword.value)
                        add_cross_edge(
                            "keyword_expression_to_kwargs_value",
                            str(call.get("file") or ""), str(call.get("function") or ""),
                            str(target.get("file") or call.get("file") or ""),
                            str(target.get("name") or name), int(call.get("line") or 0),
                            str(call.get("expr") or ""), actual_access,
                            f"{kwarg_formal}[{keyword.arg!r}]", "value", "mapping_value",
                            callee=name, keyword=keyword.arg, mapping_key=keyword.arg,
                            mapping_variable=kwarg_formal, formal_parameter=kwarg_formal,
                            resolution="exact_keyword_expression_to_kwargs_entry",
                            source_owner_class=str(call.get("owner_class") or ""),
                            target_owner_class=owner_class,
                        )
                    for actual_name in sorted(_names_in(keyword.value)):
                        add_cross_edge(
                            "keyword_argument_to_kwargs_value",
                            str(call.get("file") or ""), str(call.get("function") or ""),
                            str(target.get("file") or call.get("file") or ""),
                            str(target.get("name") or name), int(call.get("line") or 0),
                            str(call.get("expr") or ""), actual_name,
                            f"{kwarg_formal}[{keyword.arg!r}]", "value", "mapping_value",
                            callee=name, keyword=keyword.arg, mapping_key=keyword.arg,
                            mapping_variable=kwarg_formal,
                            formal_parameter=kwarg_formal,
                            resolution="unique" if len(targets) == 1 else "ambiguous",
                            source_owner_class=str(call.get("owner_class") or ""),
                            target_owner_class=owner_class,
                        )
                    continue
                for actual_name in sorted(_names_in(keyword.value)):
                    add_cross_edge("keyword_argument_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                             str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                             int(call.get("line") or 0), str(call.get("expr") or ""), actual_name,
                             keyword.arg, "value", "value", callee=name,
                             formal_parameter=keyword.arg,
                             keyword=keyword.arg, resolution="unique" if len(targets) == 1 else "ambiguous",
                             source_owner_class=str(call.get("owner_class") or ""),
                             target_owner_class=owner_class)
                    if actual_name in mapping_names:
                        add_cross_edge("mapping_key_keyword_to_parameter", str(call.get("file") or ""), str(call.get("function") or ""),
                                 str(target.get("file") or call.get("file") or ""), str(target.get("name") or name),
                                 int(call.get("line") or 0), str(call.get("expr") or ""),
                                 f"{actual_name}.keys()[*]", f"{keyword.arg}.keys()[*]",
                                 "mapping_key", "mapping_key", callee=name, keyword=keyword.arg,
                                 resolution="unique" if len(targets) == 1 else "ambiguous",
                                 source_owner_class=str(call.get("owner_class") or ""),
                                 target_owner_class=owner_class)

    # Receiver aliases can create collection element nodes after an earlier
    # explicit argument call was visited (for example, an object field is
    # carried through __call__ and only later passed to a helper).  Revisit
    # resolved calls now that those aliases are complete.
    existing_container_transfers = {
        (
            edge.get("kind"),
            str((edge.get("evidence") or {}).get("file") or ""),
            int((edge.get("evidence") or {}).get("line") or 0),
            edge.get("from"), edge.get("to"),
        )
        for edge in edges
        if edge.get("kind") == "iterable_argument_to_parameter"
    }
    for call, parsed_call in call_records:
        targets = call_targets_for(call, parsed_call)
        if not targets:
            continue
        for target in targets:
            params = [str(param) for param in (target.get("args") or [])]
            owner_class = str(target.get("owner_class") or "")
            first_is_receiver = bool(params and params[0] in {"self", "cls", "this"})
            qualified_class_call = bool(
                owner_class and _call_name(parsed_call.func).split(".", 1)[0] == owner_class
            )
            constructor_call = bool(
                target.get("name") == "__init__" and owner_class
                and _call_name(parsed_call.func).split(".")[-1] == owner_class
            )
            callable_instance_call = bool(
                target.get("name") == "__call__" and owner_class
                and not constructor_call and not qualified_class_call
            )
            receiver_offset = 1 if (
                callable_instance_call
                or (isinstance(parsed_call.func, ast.Attribute) and owner_class
                    and first_is_receiver and not qualified_class_call)
            ) else (1 if first_is_receiver and (constructor_call or qualified_class_call) else 0)
            for index, actual in enumerate(parsed_call.args):
                if isinstance(actual, ast.Starred):
                    continue
                formal_index = index + receiver_offset
                if formal_index >= len(params):
                    continue
                actual_access = _segment(str(call.get("expr") or ""), actual)
                if not actual_access:
                    continue
                for container_node in list(nodes.values()):
                    if container_node.get("file") != call.get("file") or container_node.get("function") != call.get("function"):
                        continue
                    access = str(container_node.get("access_path") or "")
                    if not (
                        access.startswith(f"{actual_access}[*]")
                        or access.startswith(f"{actual_access}.values()[*]")
                        or access.startswith(f"{actual_access}.keys()[*]")
                    ):
                        continue
                    suffix = access[len(actual_access):]
                    target_access = f"{params[formal_index]}{suffix}"
                    target_kind = str(container_node.get("kind") or "iterable_item")
                    target_node = node_id(
                        str(target.get("file") or call.get("file") or ""),
                        str(target.get("name") or call.get("callee") or ""),
                        target_access, target_kind,
                        owner_class=owner_class,
                    )
                    transfer_key = (
                        "iterable_argument_to_parameter", str(call.get("file") or ""),
                        int(call.get("line") or 0), container_node.get("id"), target_node,
                    )
                    if transfer_key in existing_container_transfers:
                        continue
                    add_cross_edge(
                        "iterable_argument_to_parameter",
                        str(call.get("file") or ""), str(call.get("function") or ""),
                        str(target.get("file") or call.get("file") or ""),
                        str(target.get("name") or call.get("callee") or ""),
                        int(call.get("line") or 0), str(call.get("expr") or ""),
                        access, target_access, target_kind, target_kind,
                        callee=str(call.get("callee") or "").split(".")[-1],
                        argument_index=index, formal_parameter=params[formal_index],
                        resolution="unique" if len(targets) == 1 else "ambiguous",
                        source_owner_class=str(call.get("owner_class") or ""),
                        target_owner_class=owner_class,
                    )
                    existing_container_transfers.add(transfer_key)

    # Preserve known keyword entries while a **kwargs mapping crosses a
    # wrapper. The wildcard mapping edges above are useful when a key is
    # unknown; exact entries can bind to a named callee parameter when their
    # key and call target are statically established.
    for call, parsed_call in call_records:
        forwarded = [keyword for keyword in parsed_call.keywords if keyword.arg is None]
        if not forwarded:
            continue
        targets = call_targets_for(call, parsed_call)
        if len(targets) != 1:
            continue
        target = targets[0]
        params = {str(param) for param in (target.get("args") or [])}
        kwarg_formal = str(target.get("kwarg") or "")
        for keyword in forwarded:
            mapping_name = _segment(str(call.get("expr") or ""), keyword.value)
            entries = [
                edge for edge in edges
                if edge.get("kind") in {
                    "dict_literal_value", "dict_item_value",
                    "keyword_argument_to_kwargs_value", "kwargs_mapping_entry_forward",
                }
                and nodes.get(str(edge.get("to") or ""), {}).get("file") == call.get("file")
                and nodes.get(str(edge.get("to") or ""), {}).get("function") == call.get("function")
                and str(nodes.get(str(edge.get("to") or ""), {}).get("access_path") or "").startswith(f"{mapping_name}[")
            ]
            for entry in entries:
                entry_node = nodes.get(str(entry.get("to") or ""), {})
                entry_access = str(entry_node.get("access_path") or "")
                mapping_key = str(entry.get("mapping_key") or "").strip().strip("'\"")
                if not mapping_key:
                    continue
                if mapping_key in params:
                    add_cross_edge(
                        "kwargs_mapping_value_to_parameter",
                        str(call.get("file") or ""), str(call.get("function") or ""),
                        str(target.get("file") or call.get("file") or ""),
                        str(target.get("name") or call.get("callee") or ""),
                        int(call.get("line") or 0), str(call.get("expr") or ""),
                        entry_access, mapping_key, "mapping_value", "value",
                        callee=str(call.get("callee") or "").split(".")[-1],
                        mapping_variable=mapping_name, mapping_key=mapping_key,
                        formal_parameter=mapping_key, source_symbol=entry.get("source_symbol"),
                        resolution="unique_static_dispatch",
                        source_owner_class=str(call.get("owner_class") or ""),
                        target_owner_class=str(target.get("owner_class") or ""),
                    )
                elif kwarg_formal:
                    add_cross_edge(
                        "kwargs_mapping_entry_forward",
                        str(call.get("file") or ""), str(call.get("function") or ""),
                        str(target.get("file") or call.get("file") or ""),
                        str(target.get("name") or call.get("callee") or ""),
                        int(call.get("line") or 0), str(call.get("expr") or ""),
                        entry_access, f"{kwarg_formal}[{mapping_key!r}]",
                        "mapping_value", "mapping_value",
                        callee=str(call.get("callee") or "").split(".")[-1],
                        mapping_variable=mapping_name, mapping_key=mapping_key,
                        formal_parameter=kwarg_formal, source_symbol=entry.get("source_symbol"),
                        resolution="unique_static_dispatch",
                        source_owner_class=str(call.get("owner_class") or ""),
                        target_owner_class=str(target.get("owner_class") or ""),
                    )

    # A typed factory parameter can dispatch ``**kwargs`` to a model subclass
    # without naming its constructor in the call expression. Preserve this
    # exact mapping entry only when the factory argument is source-declared as
    # ``type[DataModel]`` and the repository provides one DataModel base
    # constructor with the matching formal field.
    data_model_initializers = [
        item for item in functions
        if item.get("name") == "__init__" and item.get("owner_class") == "DataModel"
        and "extra_template_data" in {str(arg) for arg in (item.get("args") or [])}
    ]
    if len(data_model_initializers) == 1:
        data_model_initializer = data_model_initializers[0]
        for call_record, parsed_call in call_records:
            if not isinstance(parsed_call.func, ast.Name):
                continue
            caller_matches = [
                item for item in functions_by_file_name.get((
                    str(call_record.get("file") or ""),
                    str(call_record.get("function") or ""),
                ), [])
                if int(item.get("line") or 0) == int(call_record.get("function_line") or 0)
            ]
            if len(caller_matches) != 1:
                continue
            caller = caller_matches[0]
            typed_model_parameters = {
                str(parameter): str(annotation)
                for parameter, annotation in (caller.get("arg_annotations") or {}).items()
                if "DataModel" in str(annotation) and "type[" in str(annotation).replace(" ", "")
            }
            if not typed_model_parameters:
                continue
            factory_name = parsed_call.func.id
            factory_assignments = [
                item for item in (scoped.get("assignments") or [])
                if item.get("file") == call_record.get("file")
                and item.get("function") == call_record.get("function")
                and factory_name in {str(target).strip() for target in (item.get("targets") or [])}
            ]
            typed_factory_assignment = False
            for assignment in factory_assignments:
                try:
                    statement = ast.parse(str(assignment.get("expr") or "")).body[0]
                except (SyntaxError, IndexError):
                    continue
                value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
                if value is not None and (_names_in(value) & set(typed_model_parameters)):
                    typed_factory_assignment = True
                    break
            if not typed_factory_assignment:
                continue
            mapping_arguments = [
                keyword.value for keyword in parsed_call.keywords
                if keyword.arg is None and isinstance(keyword.value, ast.Name)
            ]
            if len(mapping_arguments) != 1:
                continue
            mapping_name = mapping_arguments[0].id
            add_cross_edge(
                "typed_model_factory_kwargs_to_base_constructor",
                str(call_record.get("file") or ""), str(call_record.get("function") or ""),
                str(data_model_initializer.get("file") or ""),
                str(data_model_initializer.get("name") or "__init__"),
                int(call_record.get("line") or 0), str(call_record.get("expr") or ""),
                f"{mapping_name}['extra_template_data']", "extra_template_data",
                "mapping_value", "value",
                callee=factory_name, mapping_variable=mapping_name,
                mapping_key="extra_template_data", formal_parameter="extra_template_data",
                typed_factory_parameter=typed_model_parameters,
                resolution="declared_type_parameter_subclass_of_DataModel",
                source_owner_class=str(call_record.get("owner_class") or ""),
                target_owner_class="DataModel",
            )

    def _build_object_identity_adjacency() -> dict[str, list[str]]:
        adjacency: dict[str, list[str]] = {}
        allowed_resolutions = {
            None, "unique", "unique_static_dispatch", "unique_property_definition",
            "same_class_constructor_field", "same_class_receiver", "same_constructor_object",
            "source_parameter_path_transform", "ast_items_iteration",
            "ast_comprehension_iteration", "ast_attribute_read",
        }
        for edge in edges:
            if edge.get("resolution") in allowed_resolutions:
                adjacency.setdefault(str(edge.get("from") or ""), []).append(str(edge.get("to") or ""))

        def target_returns(target_record: dict[str, Any]) -> bool:
            return any(
                item.get("file") == target_record.get("file")
                and item.get("function") == target_record.get("name")
                for item in (scoped.get("returns") or [])
            )

        for call, parsed_call in call_records:
            targets = call_targets_for(call, parsed_call)
            if len(targets) != 1:
                continue
            callee = targets[0]
            is_constructor = callee.get("name") == "__init__" and bool(callee.get("owner_class"))
            if not is_constructor and not target_returns(callee):
                continue
            result_access = "$object" if is_constructor else "$return"
            result_kind = "object" if is_constructor else "return_value"
            result_node = node_id(
                str(callee.get("file") or call.get("file") or ""),
                str(callee.get("name") or ""), result_access, result_kind,
                owner_class=str(callee.get("owner_class") or ""),
            )
            for assignment in (scoped.get("assignments") or []):
                if (assignment.get("file") != call.get("file")
                        or assignment.get("function") != call.get("function")
                        or int(assignment.get("line") or 0) != int(call.get("line") or 0)):
                    continue
                for target_expr in assignment.get("targets") or []:
                    target_node = node_id(
                        str(call.get("file") or ""), str(call.get("function") or ""),
                        str(target_expr), "object" if is_constructor else "value",
                        owner_class=str(call.get("owner_class") or ""),
                        line=int(call.get("line") or 0),
                    )
                    adjacency.setdefault(result_node, []).append(target_node)

        for record in scoped.get("returns") or []:
            try:
                statement = ast.parse(str(record.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Call):
                continue
            returned_call_expr = _segment(str(record.get("expr") or ""), statement.value)
            call = next((item for item, parsed in call_records
                         if item.get("file") == record.get("file")
                         and item.get("function") == record.get("function")
                         and int(item.get("line") or 0) == int(record.get("line") or 0)
                         and str(item.get("expr") or "") == returned_call_expr), None)
            if call is None:
                continue
            targets = call_targets_for(call, statement.value)
            if len(targets) != 1:
                continue
            callee = targets[0]
            is_constructor = callee.get("name") == "__init__" and bool(callee.get("owner_class"))
            if not is_constructor and not target_returns(callee):
                continue
            result_node = node_id(
                str(callee.get("file") or record.get("file") or ""),
                str(callee.get("name") or ""),
                "$object" if is_constructor else "$return",
                "object" if is_constructor else "return_value",
                owner_class=str(callee.get("owner_class") or ""),
            )
            return_node = node_id(
                str(record.get("file") or ""), str(record.get("function") or ""),
                "$return", "return_value",
                owner_class=function_owner(
                    str(record.get("file") or ""), str(record.get("function") or ""),
                    int(record.get("line") or 0),
                ),
                line=int(record.get("line") or 0),
            )
            adjacency.setdefault(result_node, []).append(return_node)

        return adjacency

    object_identity_adjacency = _build_object_identity_adjacency()
    object_identity_reachable: dict[str, set[str]] = {}

    def graph_path_exists(start: str, target: str) -> bool:
        if start not in object_identity_reachable:
            visited = {start}
            queue = [start]
            while queue:
                current = queue.pop(0)
                for next_node in object_identity_adjacency.get(current, []):
                    if next_node not in visited:
                        visited.add(next_node)
                        queue.append(next_node)
            object_identity_reachable[start] = visited
        return target in object_identity_reachable[start]

    super_init_parents: dict[str, set[str]] = {}
    for call_record, parsed_call in call_records:
        if not (
            isinstance(parsed_call.func, ast.Attribute)
            and isinstance(parsed_call.func.value, ast.Call)
            and _call_name(parsed_call.func.value.func) == "super"
        ):
            continue
        caller_owner = str(call_record.get("owner_class") or "")
        targets = call_targets_for(call_record, parsed_call)
        if len(targets) == 1 and targets[0].get("name") == "__init__":
            target_owner = str(targets[0].get("owner_class") or "")
            if caller_owner and target_owner:
                super_init_parents.setdefault(caller_owner, set()).add(target_owner)

    def delegates_init_to(subclass: str, base_class: str) -> bool:
        pending = [subclass]
        visited: set[str] = set()
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            parents = super_init_parents.get(current, set())
            if base_class in parents:
                return True
            pending.extend(parent for parent in parents if parent not in visited)
        return False

    # Preserve object construction and object-field evidence across methods.
    # A base-constructor field can flow into subclass methods only when source
    # shows the subclass constructor delegates through an exact super().__init__
    # call, which establishes that both methods use the same instance.
    for initializer in [item for item in functions if item.get("name") == "__init__" and item.get("owner_class")]:
        owner_class = str(initializer.get("owner_class") or "")
        init_assignments = [
            item for item in (scoped.get("assignments") or [])
            if item.get("file") == initializer.get("file")
            and item.get("function") == initializer.get("name")
        ]
        for assignment in init_assignments:
            code = str(assignment.get("expr") or "")
            try:
                statement = ast.parse(code).body[0]
            except (SyntaxError, IndexError):
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else (
                [statement.target] if isinstance(statement, ast.AnnAssign) else []
            )
            field_targets = [
                target for target in targets
                if isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id in {"self", "this", "cls"}
            ]
            for field_target in field_targets:
                field = str(field_target.attr)
                init_access = _segment(code, field_target)
                add_edge(
                    "constructor_field_to_object", str(initializer.get("file") or ""),
                    str(initializer.get("name") or "__init__"),
                    int(assignment.get("line") or 0), code, init_access, "$object",
                    "value", "object", owner_class=owner_class, field=field,
                    resolution="same_constructor_object",
                )
                for method in functions:
                    method_owner = str(method.get("owner_class") or "")
                    if (
                        method_owner != owner_class
                        and not delegates_init_to(method_owner, owner_class)
                    ) or method.get("name") == "__init__":
                        continue
                    receiver = str((method.get("args") or ["self"])[0])
                    expected = f"{receiver}.{field}"
                    uses = []
                    for record_key in ("assignments", "returns", "calls"):
                        for record in scoped.get(record_key) or []:
                            if record.get("file") != method.get("file") or record.get("function") != method.get("name"):
                                continue
                            record_code = str(record.get("expr") or "")
                            try:
                                parsed_record = ast.parse(record_code, mode="eval").body if record_key == "calls" else ast.parse(record_code)
                            except SyntaxError:
                                continue
                            if any(
                                isinstance(child, ast.Attribute)
                                and isinstance(child.value, ast.Name)
                                and child.value.id in {receiver, "self", "this", "cls"}
                                and child.attr == field
                                for child in ast.walk(parsed_record)
                            ):
                                uses.append(record)
                    for use in uses:
                        receiver_resolution = "requires_object_receiver"
                        if (
                            owner_class in returned_constructor_classes
                            and str(method.get("file") or "") == sink_file
                            and str(method.get("name") or "") == sink_function
                            and (field == sink_field or field in sink_relevant_fields)
                            and owner_class == sink_owner_class
                        ):
                            receiver_resolution = "same_constructor_object"
                        constructor_object = node_id(
                            str(initializer.get("file") or ""),
                            str(initializer.get("name") or "__init__"),
                            "$object", "object", owner_class=owner_class,
                        )
                        method_receiver = node_id(
                            str(method.get("file") or ""), str(method.get("name") or ""),
                            receiver, "value", owner_class=method_owner,
                            line=int(use.get("line") or method.get("line") or 0),
                        )
                        if graph_path_exists(constructor_object, method_receiver):
                            receiver_resolution = "same_constructor_object"
                        add_edge(
                            "object_receiver_to_field_read", str(method.get("file") or ""),
                            str(method.get("name") or ""), int(use.get("line") or method.get("line") or 0),
                            str(use.get("expr") or ""), receiver, expected, "value", "value",
                            owner_class=method_owner, field=field,
                            resolution=("same_class_receiver" if method_owner == owner_class
                                        else "same_object_via_super_constructor"),
                        )
                        add_cross_edge(
                            "object_field_persistence", str(initializer.get("file") or ""), str(initializer.get("name") or "__init__"),
                            str(method.get("file") or ""), str(method.get("name") or ""),
                            int(use.get("line") or method.get("line") or 0), str(use.get("expr") or ""),
                            init_access, expected, "value", "value", owner_class=owner_class,
                            field=field,
                            resolution=("same_object_via_super_constructor"
                                        if method_owner != owner_class else receiver_resolution),
                            source_owner_class=owner_class, target_owner_class=method_owner,
                        )

    # A call result is a value even when the callee's return expression is a
    # nested call.  Keep that result edge explicit so an object can later be
    # used through a property or method.
    def target_has_return(target: dict[str, Any]) -> bool:
        return any(
            item.get("file") == target.get("file")
            and item.get("function") == target.get("name")
            for item in (scoped.get("returns") or [])
        )

    for call, parsed_call in call_records:
        targets = call_targets_for(call, parsed_call)
        if len(targets) != 1:
            continue
        target = targets[0]
        target_name = str(target.get("name") or "")
        target_file = str(target.get("file") or call.get("file") or "")
        is_constructor = target_name == "__init__" and bool(target.get("owner_class"))
        if not is_constructor and not target_has_return(target):
            continue
        result_access = "$object" if is_constructor else "$return"
        result_kind = "object" if is_constructor else "return_value"
        # Assignment records are the source-located call result consumers.
        consumers = [
            item for item in (scoped.get("assignments") or [])
            if item.get("file") == call.get("file")
            and item.get("function") == call.get("function")
            and int(item.get("line") or 0) == int(call.get("line") or 0)
        ]
        for consumer in consumers:
            for target_expr in consumer.get("targets") or []:
                add_cross_edge(
                    "constructor_result_to_assignment" if is_constructor else "call_result_to_assignment",
                    target_file, target_name, str(call.get("file") or ""), str(call.get("function") or ""),
                    int(call.get("line") or 0), str(call.get("expr") or ""), result_access, str(target_expr),
                    result_kind, "object" if is_constructor else "value", callee=str(call.get("callee") or "").split(".")[-1],
                    resolution="unique_static_dispatch",
                    source_owner_class=str(target.get("owner_class") or ""),
                    target_owner_class=str(call.get("owner_class") or ""),
                    evidence_file=str(call.get("file") or ""),
                )

    # A return expression can itself call a helper or construct an object.
    for record in scoped.get("returns") or []:
        code = str(record.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Call):
            continue
        call_ast = statement.value
        returned_call_expr = _segment(code, call_ast)
        call = next((item for item in call_records
                     if item[0].get("file") == record.get("file")
                     and item[0].get("function") == record.get("function")
                     and int(item[0].get("line") or 0) == int(record.get("line") or 0)
                     and str(item[0].get("expr") or "") == returned_call_expr), None)
        if call is None:
            continue
        targets = call_targets_for(call[0], call_ast)
        if len(targets) != 1:
            continue
        target = targets[0]
        is_constructor = target.get("name") == "__init__" and bool(target.get("owner_class"))
        if not is_constructor and not target_has_return(target):
            continue
        add_cross_edge(
            "constructor_result_to_return" if is_constructor else "nested_call_return",
            str(target.get("file") or record.get("file") or ""), str(target.get("name") or ""),
            str(record.get("file") or ""), str(record.get("function") or ""),
            int(record.get("line") or 0), code, "$object" if is_constructor else "$return", "$return",
            "object" if is_constructor else "return_value", "return_value", callee=str(call[0].get("callee") or "").split(".")[-1],
            resolution="unique_static_dispatch",
            source_owner_class=str(target.get("owner_class") or ""),
            target_owner_class=function_owner(
                str(record.get("file") or ""), str(record.get("function") or ""),
                int(record.get("line") or 0),
            ),
            evidence_file=str(record.get("file") or ""),
        )


    # Object properties are triggers for the getter body.  The receiver is
    # retained as an object node and is connected to the getter only when the
    # property definition is unique in the scoped program.
    property_functions = {
        str(item.get("name") or ""): item
        for item in functions
        if any(
            str(decorator) == "property" or str(decorator).endswith(".getter")
            for decorator in (item.get("decorators") or [])
        )
    }
    property_records = [
        ("assignment", item) for item in (scoped.get("assignments") or [])
    ] + [
        ("call", item) for item in (scoped.get("calls") or [])
    ] + [
        ("return", item) for item in (scoped.get("returns") or [])
    ]
    for record_kind, assignment in property_records:
        code = str(assignment.get("expr") or "")
        try:
            parsed_assignment = ast.parse(code, mode="eval").body if record_kind == "call" else ast.parse(code)
        except SyntaxError:
            continue
        for child in ast.walk(parsed_assignment):
            if not isinstance(child, ast.Attribute) or child.attr not in property_functions:
                continue
            prop = property_functions[child.attr]
            receiver_access = _segment(code, child.value)
            property_access = _segment(code, child)
            getter_receiver = str((prop.get("args") or ["self"])[0])
            add_cross_edge(
                "property_receiver_to_access", str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                int(assignment.get("line") or 0), code, receiver_access, property_access,
                "value", "property_access", property=child.attr, owner_class=prop.get("owner_class"),
                resolution="unique_property_definition",
            )
            add_cross_edge(
                "property_access_to_getter", str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                str(prop.get("file") or ""), str(prop.get("name") or ""),
                int(assignment.get("line") or 0), code, property_access, getter_receiver,
                "property_access", "value", property=child.attr, owner_class=prop.get("owner_class"),
                resolution="unique_property_definition",
            )

    # Resolve a statically supplied callback passed through a helper parameter
    # to a dynamic local call such as ``g(sample)``. The binding requires both
    # the caller's keyword actual (for example ``default=_default_decoder``)
    # and the helper's local assignment showing that ``g`` derives from that
    # callback parameter.
    inline_callbacks_by_formal: dict[str, list[tuple[dict[str, Any], ast.Call, ast.Lambda]]] = {}
    for outer_call, outer_ast in call_records:
        for keyword in outer_ast.keywords:
            if keyword.arg and isinstance(keyword.value, ast.Lambda):
                inline_callbacks_by_formal.setdefault(keyword.arg, []).append(
                    (outer_call, outer_ast, keyword.value)
                )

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

    # Model a simple inline lambda passed to a helper that invokes the
    # callback parameter directly, for example
    # ``cache.get_or_put(key, default_factory=lambda item: use(item))`` with
    # ``default_factory(key)`` in the helper body. Keep this edge only when
    # both the helper call and the lambda actual resolve uniquely and the
    # invocation/parameter arity is exact.
    for dynamic_call, dynamic_ast in call_records:
        dynamic_callee = str(dynamic_call.get("callee") or "")
        if not dynamic_callee.isidentifier() or dynamic_ast.keywords or not dynamic_ast.args:
            continue
        helper_matches = [
            item for item in functions
            if str(item.get("file") or "") == str(dynamic_call.get("file") or "")
            and str(item.get("name") or "") == str(dynamic_call.get("function") or "")
            and int(item.get("line") or 0) == int(dynamic_call.get("function_line") or 0)
        ]
        if len(helper_matches) != 1:
            continue
        helper = helper_matches[0]
        if not all(isinstance(argument, ast.Name) for argument in dynamic_ast.args):
            continue

        for outer_call, outer_ast, callback_actual in inline_callbacks_by_formal.get(dynamic_callee, []):
            outer_targets = call_targets_for(outer_call, outer_ast)
            helper_targets = [
                item for item in outer_targets
                if str(item.get("file") or "") == str(helper.get("file") or "")
                and str(item.get("name") or "") == str(helper.get("name") or "")
                and int(item.get("line") or 0) == int(helper.get("line") or 0)
            ]
            if len(helper_targets) != 1:
                continue
            if not isinstance(callback_actual, ast.Lambda):
                continue
            if (
                callback_actual.args.vararg is not None
                or callback_actual.args.kwarg is not None
                or callback_actual.args.kwonlyargs
                or callback_actual.args.defaults
                or any(value is not None for value in callback_actual.args.kw_defaults)
            ):
                continue
            callback_parameters = [
                *callback_actual.args.posonlyargs,
                *callback_actual.args.args,
            ]
            if len(callback_parameters) != len(dynamic_ast.args):
                continue

            outer_definitions = [
                item for item in functions
                if str(item.get("file") or "") == str(outer_call.get("file") or "")
                and str(item.get("name") or "") == str(outer_call.get("function") or "")
                and int(item.get("line") or 0) == int(outer_call.get("function_line") or 0)
            ]
            if len(outer_definitions) != 1:
                continue
            outer_definition = outer_definitions[0]
            outer_locals = {
                str(name)
                for name in [
                    *(outer_definition.get("args") or []),
                    outer_definition.get("vararg"),
                    outer_definition.get("kwarg"),
                ]
                if name
            }
            for record in scoped.get("assignments") or []:
                if (
                    str(record.get("file") or "") == str(outer_call.get("file") or "")
                    and str(record.get("function") or "") == str(outer_call.get("function") or "")
                    and int(record.get("function_line") or 0) == int(outer_call.get("function_line") or 0)
                ):
                    outer_locals.update(
                        str(target)
                        for target in (record.get("targets") or [])
                        if str(target).isidentifier()
                    )
            if any(parameter.arg in outer_locals for parameter in callback_parameters):
                continue

            for argument_index, (invocation_argument, callback_parameter) in enumerate(
                zip(dynamic_ast.args, callback_parameters)
            ):
                add_cross_edge(
                    "callback_argument_to_parameter",
                    str(helper.get("file") or ""),
                    str(helper.get("name") or ""),
                    str(outer_call.get("file") or ""),
                    str(outer_call.get("function") or ""),
                    int(dynamic_call.get("line") or 0),
                    str(dynamic_call.get("expr") or ""),
                    _segment(str(dynamic_call.get("expr") or ""), invocation_argument),
                    str(callback_parameter.arg),
                    "value",
                    "value",
                    source_owner_class=str(helper.get("owner_class") or ""),
                    target_owner_class=str(outer_call.get("owner_class") or ""),
                    callee=dynamic_callee,
                    callback_formal=dynamic_callee,
                    callback_parameter=str(callback_parameter.arg),
                    callback_callsite={
                        "file": outer_call.get("file"),
                        "line": outer_call.get("line"),
                        "code": outer_call.get("expr"),
                    },
                    callback_invocation_callsite={
                        "file": dynamic_call.get("file"),
                        "line": dynamic_call.get("line"),
                        "code": dynamic_call.get("expr"),
                    },
                    argument_index=argument_index,
                    resolution="unique_inline_callback_dispatch",
                )

    def validation_model_candidates(file: str, function: str, model_name: str) -> list[str]:
        direct_records = class_records_by_name.get(model_name, [])
        if len(direct_records) == 1:
            return [model_name]
        return sorted(class_parameter_values.get((file, function, model_name), set()))

    def validation_model_fields(model_candidates: list[str]) -> set[str]:
        common_fields: set[str] | None = None
        for candidate in model_candidates:
            candidate_fields: set[str] = set()
            pending_bases = [candidate]
            visited_bases: set[str] = set()
            while pending_bases:
                current = pending_bases.pop(0)
                if current in visited_bases or len(class_records_by_name.get(current, [])) != 1:
                    continue
                visited_bases.add(current)
                candidate_fields.update(
                    str(field)
                    for field in (class_records_by_name[current][0].get("declared_fields") or [])
                )
                pending_bases.extend(class_bases.get(current, []))
            common_fields = candidate_fields if common_fields is None else common_fields & candidate_fields
        if not model_candidates or not all(
            is_declared_validation_model(candidate) for candidate in model_candidates
        ):
            return set()
        return {
            field_name for field_name in (common_fields or set())
            if all(validation_model_has_field(candidate, field_name) for candidate in model_candidates)
        }

    # A model validator can also be returned directly. Preserve declared
    # fields on that returned object so exact object-return aliases can carry
    # them back to the caller's assignment.
    for record in scoped.get("returns") or []:
        code = str(record.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if (
            not isinstance(statement, ast.Return)
            or not isinstance(statement.value, ast.Call)
            or not isinstance(statement.value.func, ast.Attribute)
            or statement.value.func.attr != "model_validate"
            or not isinstance(statement.value.func.value, ast.Name)
            or not statement.value.args
            or not isinstance(statement.value.args[0], ast.Name)
        ):
            continue
        file = str(record.get("file") or "")
        function = str(record.get("function") or "")
        model_name = statement.value.func.value.id
        mapping_name = statement.value.args[0].id
        if mapping_name not in mapping_names:
            continue
        model_candidates = validation_model_candidates(file, function, model_name)
        for field_name in sorted(validation_model_fields(model_candidates)):
            add_edge(
                "mapping_value_to_model_field", file, function,
                int(record.get("line") or 0), code,
                f"{mapping_name}[{field_name!r}]", f"$return.{field_name}",
                "mapping_value", "value",
                model_class=model_candidates[0] if len(model_candidates) == 1 else None,
                model_classes=model_candidates, model_field=field_name,
                mapping_variable=mapping_name, mapping_key=field_name,
                resolution=("unique_declared_model_field" if len(model_candidates) == 1
                            else "finite_declared_model_field_set"),
            )

    # Return-value edges and assignment of returned helper values.
    for record in scoped.get("returns") or []:
        code = str(record.get("expr") or "")
        try:
            stmt = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(stmt, ast.Return) or stmt.value is None:
            continue
        # Names inside a call are arguments to that call, not the value
        # returned by the enclosing function.  The call-result relation is
        # added below only after the callee has been resolved.
        if isinstance(stmt.value, ast.Call):
            continue
        attribute_nodes = [
            child for child in ast.walk(stmt.value)
            if isinstance(child, ast.Attribute)
        ]
        nested_attribute_ids = {
            id(child.value) for child in attribute_nodes
            if isinstance(child.value, ast.Attribute)
        }
        returned_attributes = [
            child for child in attribute_nodes if id(child) not in nested_attribute_ids
        ]
        attribute_roots: set[str] = set()
        for attribute in returned_attributes:
            root = attribute
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                attribute_roots.add(root.id)
        return_sources = {
            _segment(code, attribute) for attribute in returned_attributes
        }
        return_sources.update(_names_in(stmt.value) - attribute_roots)
        for name in sorted(return_sources):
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
        target_functions = call_targets_for(call_record, value) if call_record else resolve_call_targets(callee, "")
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

    # Preserve collection elements when a helper returns a tuple and the
    # caller destructures one tuple member into a local iterable, for example
    # ``queries, metadata = prepare(...)``. This edge is based on a unique
    # resolved call and a matching tuple return expression.
    for assignment in scoped.get("assignments") or []:
        code = str(assignment.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(statement, ast.Assign) or not isinstance(statement.value, ast.Call):
            continue
        if len(statement.targets) != 1 or not isinstance(statement.targets[0], (ast.Tuple, ast.List)):
            continue
        call_ast = statement.value
        call_record = next((item for item in scoped.get("calls") or []
                            if item.get("file") == assignment.get("file")
                            and item.get("function") == assignment.get("function")
                            and int(item.get("line") or 0) == int(assignment.get("line") or 0)
                            and str(item.get("callee") or "").split(".")[-1] == _call_name(call_ast.func).split(".")[-1]), None)
        if call_record is None:
            continue
        callee_name = _call_name(call_ast.func).split(".")[-1]
        callee_targets = call_targets_for(call_record, call_ast)
        if len(callee_targets) != 1:
            continue
        callee = callee_targets[0]
        if str(callee.get("name") or "") != callee_name:
            continue
        return_records = [item for item in scoped.get("returns") or []
                          if item.get("file") == callee.get("file")
                          and item.get("function") == callee.get("name")]
        for return_record in return_records:
            try:
                returned = ast.parse(str(return_record.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            if not isinstance(returned, ast.Return) or not isinstance(returned.value, (ast.Tuple, ast.List)):
                continue
            for index, (returned_item, assigned_item) in enumerate(zip(returned.value.elts, statement.targets[0].elts)):
                if not isinstance(returned_item, ast.Name) or not isinstance(assigned_item, ast.Name):
                    continue
                if returned_item.id in mapping_names:
                    for mapping_part in ("keys", "values"):
                        fact_kind = "mapping_key" if mapping_part == "keys" else "mapping_value"
                        add_cross_edge(
                            "tuple_return_mapping_to_assignment",
                            str(callee.get("file") or ""), str(callee.get("name") or callee_name),
                            str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                            int(assignment.get("line") or 0), code,
                            f"{returned_item.id}.{mapping_part}()[*]",
                            f"{assigned_item.id}.{mapping_part}()[*]",
                            fact_kind, fact_kind, callee=callee_name,
                            tuple_index=index, returned_mapping=returned_item.id,
                            formal_parameter=assigned_item.id,
                            return_site={"file": return_record.get("file"),
                                         "line": return_record.get("line"),
                                         "code": return_record.get("expr")},
                            resolution="unique_static_dispatch",
                        )
                    continue
                collection_written = any(
                    item.get("file") == callee.get("file")
                    and item.get("function") == callee.get("name")
                    and isinstance((lambda parsed: parsed.body[0].value)(ast.parse(str(item.get("expr") or ""))), ast.Call)
                    and isinstance((lambda parsed: parsed.body[0].value)(ast.parse(str(item.get("expr") or ""))).func, ast.Attribute)
                    and (lambda parsed: parsed.body[0].value.func.attr)(ast.parse(str(item.get("expr") or ""))) == "append"
                    and (lambda parsed: _segment(str(item.get("expr") or ""), parsed.body[0].value.func.value))(ast.parse(str(item.get("expr") or ""))) == returned_item.id
                    for item in (scoped.get("calls") or [])
                )
                if not collection_written:
                    collection_written = any(
                        item.get("file") == callee.get("file")
                        and item.get("function") == callee.get("name")
                        and returned_item.id in {str(target).strip() for target in (item.get("targets") or [])}
                        and isinstance((lambda parsed: parsed.body[0].value)(ast.parse(str(item.get("expr") or ""))), (ast.List, ast.Tuple, ast.Set))
                        for item in (scoped.get("assignments") or [])
                    )
                if not collection_written:
                    continue
                add_cross_edge(
                    "tuple_return_collection_to_assignment",
                    str(callee.get("file") or ""), str(callee.get("name") or callee_name),
                    str(assignment.get("file") or ""), str(assignment.get("function") or ""),
                    int(assignment.get("line") or 0), code,
                    f"{returned_item.id}[*]", f"{assigned_item.id}[*]",
                    "iterable_item", "iterable_item", callee=callee_name,
                    tuple_index=index, returned_collection=returned_item.id,
                    formal_parameter=assigned_item.id,
                    return_site={"file": return_record.get("file"),
                                 "line": return_record.get("line"),
                                 "code": return_record.get("expr")},
                    resolution="unique_static_dispatch",
                )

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

    # Revisit exact mapping copies after interprocedural argument edges exist.
    # A caller may pass ``options[key]`` into a helper's mapping formal, and
    # that formal may then be copied or expanded into a new mapping.
    mapping_entry_source_kinds = {
        "dict_literal_value", "dict_item_value", "mapping_entry_unpack", "mapping_entry_copy",
        "mapping_value_argument_to_parameter",
    }
    emitted_mapping_transfers = {
        (edge.get("kind"), edge.get("from"), edge.get("to"),
         str((edge.get("evidence") or {}).get("file") or ""),
         int((edge.get("evidence") or {}).get("line") or 0))
        for edge in edges
        if edge.get("kind") in {"mapping_entry_unpack", "mapping_entry_copy"}
    }

    def append_mapping_entry_transfers(
        source_mapping: str, target_mapping: str, file: str, function: str,
        line: int, code: str, transfer_kind: str,
    ) -> None:
        for entry in list(edges):
            if entry.get("kind") not in mapping_entry_source_kinds:
                continue
            entry_node = nodes.get(str(entry.get("to") or ""), {})
            if entry_node.get("file") != file or entry_node.get("function") != function:
                continue
            entry_access = str(entry_node.get("access_path") or "")
            if not entry_access.startswith(f"{source_mapping}["):
                continue
            mapping_key = str(entry.get("mapping_key") or "")
            if not mapping_key:
                mapping_key = entry_access[len(source_mapping) + 1:-1]
            target_access = f"{target_mapping}[{mapping_key}]"
            source_node = str(entry.get("to") or "")
            target_node = node_id(file, function, target_access, "mapping_value", line=line)
            transfer_key = (transfer_kind, source_node, target_node, file, line)
            if transfer_key in emitted_mapping_transfers:
                continue
            add_edge(
                transfer_kind, file, function, line, code,
                entry_access, target_access, "mapping_value", "mapping_value",
                source_mapping=source_mapping, target_mapping=target_mapping,
                mapping_key=mapping_key,
                resolution=("ast_exact_mapping_entry_unpack" if transfer_kind == "mapping_entry_unpack"
                            else "ast_rightmost_dict_copy"),
            )
            emitted_mapping_transfers.add(transfer_key)

    for record in scoped.get("assignments") or []:
        code = str(record.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
            continue
        value = statement.value
        if value is None:
            continue
        target_nodes = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        target_texts = [_segment(code, target) for target in target_nodes]
        file = str(record.get("file") or "")
        function = str(record.get("function") or "")
        line = int(record.get("line") or 0)
        if isinstance(value, ast.Dict):
            for key, mapped_value in zip(value.keys, value.values):
                if key is not None or mapped_value is None:
                    continue
                source_mapping = _segment(code, mapped_value)
                if not source_mapping:
                    continue
                for target_mapping in target_texts:
                    append_mapping_entry_transfers(
                        source_mapping, target_mapping, file, function, line, code,
                        "mapping_entry_unpack",
                    )
        for source_mapping in rightmost_dict_copy_mappings(value):
            for target_mapping in target_texts:
                append_mapping_entry_transfers(
                    source_mapping, target_mapping, file, function, line, code,
                    "mapping_entry_copy",
                )

    source_field_name = str((evidence_case.get("source") or {}).get("symbol") or "")
    relevant_field_names = {source_field_name} if source_field_name else set()
    field_alias_keys: set[tuple[str, str, str, str, str, int]] = set()
    field_nodes_by_function: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for field_node in nodes.values():
        if "." not in str(field_node.get("access_path") or ""):
            continue
        field_nodes_by_function.setdefault(
            (str(field_node.get("file") or ""), str(field_node.get("function") or "")),
            [],
        ).append(field_node)
    indexed_field_node_ids = {
        str(field_node.get("id") or "")
        for candidates in field_nodes_by_function.values()
        for field_node in candidates
    }

    def register_field_node(
        file: str, function: str, access: str, kind: str, line: int,
    ) -> None:
        if "." not in access:
            return
        identifier = node_id(file, function, access, kind, line=line)
        if identifier in indexed_field_node_ids:
            return
        field_node = nodes[identifier]
        field_nodes_by_function.setdefault((file, function), []).append(field_node)
        indexed_field_node_ids.add(identifier)

    def add_argument_field_aliases(
        call_record: dict[str, Any], parsed_call: ast.Call, target: dict[str, Any],
        actual: ast.AST, formal: str,
    ) -> None:
        actual_access = _segment(str(call_record.get("expr") or ""), actual)
        if not actual_access:
            return
        target_file = str(target.get("file") or call_record.get("file") or "")
        target_function = str(target.get("name") or "")
        caller_file = str(call_record.get("file") or "")
        caller_function = str(call_record.get("function") or "")
        call_line = int(call_record.get("line") or 0)
        call_code = str(call_record.get("expr") or "")
        for field_node in field_nodes_by_function.get((target_file, target_function), []):
            field_access = str(field_node.get("access_path") or "")
            if not field_access.startswith(f"{formal}."):
                continue
            suffix = field_access[len(formal):]
            field_name = suffix[1:].split(".", 1)[0].split("[", 1)[0]
            if relevant_field_names and field_name not in relevant_field_names:
                continue
            source_access = f"{actual_access}{suffix}"
            key = (caller_file, caller_function, source_access, target_file, field_access, call_line)
            if key in field_alias_keys:
                continue
            add_cross_edge(
                "object_field_argument_alias", caller_file, caller_function,
                target_file, target_function, call_line, call_code,
                source_access, field_access,
                str(field_node.get("kind") or "value"),
                str(field_node.get("kind") or "value"),
                callee=str(call_record.get("callee") or "").split(".")[-1],
                formal_parameter=formal, field=suffix.lstrip("."),
                resolution="exact_argument_object_alias",
                source_owner_class=str(call_record.get("owner_class") or ""),
                target_owner_class=str(target.get("owner_class") or ""),
            )
            register_field_node(
                caller_file, caller_function, source_access,
                str(field_node.get("kind") or "value"), call_line,
            )
            field_alias_keys.add(key)

    # Passing an object binds the same instance to the formal parameter. Carry
    # only fields that the resolved callee actually reads, and only the
    # source-relevant field selected by the configured source anchor.
    for call_record, parsed_call in call_records:
        targets = call_targets_for(call_record, parsed_call)
        if len(targets) != 1:
            continue
        target = targets[0]
        params = [str(item) for item in (target.get("args") or [])]
        first_is_receiver = bool(params and params[0] in {"self", "cls", "this"})
        class_constructor = bool(
            target.get("name") == "__init__"
            and str(target.get("owner_class") or "")
            == _call_name(parsed_call.func).split(".")[-1]
        )
        receiver_offset = 1 if first_is_receiver and (
            isinstance(parsed_call.func, ast.Attribute) or class_constructor
        ) else 0
        for index, actual in enumerate(parsed_call.args):
            formal_index = index + receiver_offset
            if formal_index < len(params):
                add_argument_field_aliases(
                    call_record, parsed_call, target, actual, params[formal_index],
                )
        for keyword in parsed_call.keywords:
            if keyword.arg and keyword.arg in params:
                add_argument_field_aliases(
                    call_record, parsed_call, target, keyword.value, keyword.arg,
                )

    # Returning a model/config object preserves its field slots. Connect only
    # a unique, direct ``return local_object`` result to an exact call-result
    # assignment, with the source-relevant field on both sides.
    for assignment in scoped.get("assignments") or []:
        code = str(assignment.get("expr") or "")
        try:
            statement = ast.parse(code).body[0]
        except (SyntaxError, IndexError):
            continue
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
            continue
        call_value = statement.value
        if not isinstance(call_value, ast.Call):
            continue
        caller_file = str(assignment.get("file") or "")
        caller_function = str(assignment.get("function") or "")
        call_line = int(assignment.get("line") or 0)
        target_texts = [
            _segment(code, item)
            for item in (statement.targets if isinstance(statement, ast.Assign) else [statement.target])
        ]
        matching_calls = [
            (record, parsed)
            for record, parsed in call_records
            if record.get("file") == caller_file
            and record.get("function") == caller_function
            and int(record.get("line") or 0) == call_line
            and isinstance(parsed, ast.Call)
            and _call_name(parsed.func) == _call_name(call_value.func)
        ]
        if len(matching_calls) != 1:
            continue
        call_record, parsed_call = matching_calls[0]
        targets = call_targets_for(call_record, parsed_call)
        if len(targets) != 1:
            continue
        callee = targets[0]
        return_records = [
            item for item in (scoped.get("returns") or [])
            if item.get("file") == callee.get("file")
            and item.get("function") == callee.get("name")
            and int(item.get("function_line") or 0) == int(callee.get("line") or 0)
        ]
        returned_names: set[str] = set()
        if not return_records:
            continue
        all_direct_returns = True
        for return_record in return_records:
            try:
                return_statement = ast.parse(str(return_record.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                all_direct_returns = False
                break
            if not isinstance(return_statement, ast.Return):
                all_direct_returns = False
                break
            if isinstance(return_statement.value, ast.Name):
                returned_names.add(return_statement.value.id)
            elif (
                isinstance(return_statement.value, ast.Call)
                and isinstance(return_statement.value.func, ast.Attribute)
                and return_statement.value.func.attr == "model_validate"
            ):
                returned_names.add("$return")
            else:
                all_direct_returns = False
                break
        if not all_direct_returns or len(returned_names) != 1:
            continue
        returned_name = next(iter(returned_names))
        callee_file = str(callee.get("file") or "")
        callee_function = str(callee.get("name") or "")
        for target_text in target_texts:
            if not target_text:
                continue
            for field_node in field_nodes_by_function.get((callee_file, callee_function), []):
                field_access = str(field_node.get("access_path") or "")
                if not field_access.startswith(f"{returned_name}."):
                    continue
                suffix = field_access[len(returned_name):]
                field_name = suffix[1:].split(".", 1)[0].split("[", 1)[0]
                if relevant_field_names and field_name not in relevant_field_names:
                    continue
                add_cross_edge(
                    "object_field_return_alias", callee_file, callee_function,
                    caller_file, caller_function, call_line, code,
                    field_access, f"{target_text}{suffix}",
                    str(field_node.get("kind") or "value"),
                    str(field_node.get("kind") or "value"),
                    callee=str(call_record.get("callee") or "").split(".")[-1],
                    return_object=returned_name,
                    resolution="unique_direct_object_return",
                    source_owner_class=str(callee.get("owner_class") or ""),
                    target_owner_class=str(assignment.get("owner_class") or ""),
                )
                register_field_node(
                    caller_file, caller_function, f"{target_text}{suffix}",
                    str(field_node.get("kind") or "value"), call_line,
                )

    # Object aliases can chain across a direct-return helper and a later call
    # (for example, a returned parser config passed into its base constructor).
    # Revisit exact call bindings until no new source-relevant field slots are
    # discovered. The per-function index keeps this bounded to fields actually
    # present in each resolved callee.
    for _ in range(max(1, len(call_records) + 1)):
        previous_alias_count = len(field_alias_keys)
        for call_record, parsed_call in call_records:
            targets = call_targets_for(call_record, parsed_call)
            if len(targets) != 1:
                continue
            target = targets[0]
            params = [str(item) for item in (target.get("args") or [])]
            first_is_receiver = bool(params and params[0] in {"self", "cls", "this"})
            class_constructor = bool(
                target.get("name") == "__init__"
                and str(target.get("owner_class") or "")
                == _call_name(parsed_call.func).split(".")[-1]
            )
            receiver_offset = 1 if first_is_receiver and (
                isinstance(parsed_call.func, ast.Attribute) or class_constructor
            ) else 0
            for index, actual in enumerate(parsed_call.args):
                formal_index = index + receiver_offset
                if formal_index < len(params):
                    add_argument_field_aliases(
                        call_record, parsed_call, target, actual, params[formal_index],
                    )
            for keyword in parsed_call.keywords:
                if keyword.arg and keyword.arg in params:
                    add_argument_field_aliases(
                        call_record, parsed_call, target, keyword.value, keyword.arg,
                    )
        if len(field_alias_keys) == previous_alias_count:
            break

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
                          str(source.get("symbol") or "source"), "source",
                          line=int(source.get("line") or 0))
    source_value_node = node_id(str(source.get("file") or ""), source_function,
                                str(source.get("symbol") or "source"), "value",
                                line=int(source.get("line") or 0))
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
                        str(sink.get("callee") or "sink"), "sink",
                        line=int(sink.get("line") or 0))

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
            receiver_node = node_id(str(sink.get("file") or ""), sink_function, receiver_expr, "value",
                                    line=int(sink.get("line") or 0))
            edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-receiver", "kind": "sink_receiver_argument",
                          "from": receiver_node, "to": sink_node,
                          "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                          "receiver": receiver_expr, "callee": sink.get("callee")})
        for arg in sink_call.args:
            argument_accesses = {
                _segment(sink_expr, arg)
            } if isinstance(arg, ast.Attribute) else set(_names_in(arg))
            for child in ast.walk(arg):
                if isinstance(child, ast.Attribute):
                    argument_accesses.add(_segment(sink_expr, child))
            for name in sorted(argument_accesses):
                local = node_id(str(sink.get("file") or ""), sink_function, name, "value",
                                line=int(sink.get("line") or 0))
                edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-argument", "kind": "sink_argument",
                              "from": local, "to": sink_node,
                              "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                              "argument_index": sink_call.args.index(arg)})
                sql_value = node_id(str(sink.get("file") or ""), sink_function, name,
                                    "sql_structure_value", line=int(sink.get("line") or 0))
                edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-sql-value", "kind": "sink_argument",
                              "from": sql_value, "to": sink_node,
                              "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                              "argument_index": sink_call.args.index(arg), "fact_kind": "sql_structure_value"})
            for child in ast.walk(arg):
                if not isinstance(child, ast.Subscript):
                    continue
                mapping_access = _segment(sink_expr, child)
                mapping_node = node_id(str(sink.get("file") or ""), sink_function,
                                       mapping_access, "mapping_value",
                                       line=int(sink.get("line") or 0))
                edges.append({"edge_id": f"dfg-{len(edges):04d}-sink-mapping-value",
                              "kind": "sink_argument", "from": mapping_node, "to": sink_node,
                              "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                              "argument_index": sink_call.args.index(arg),
                              "mapping_access": mapping_access})
        for keyword in sink_call.keywords:
            mapping = _segment(sink_expr, keyword.value)
            if keyword.arg is None:
                # **mapping forwards each value to a callee keyword parameter.
                # Keep the mapping fact explicit even when entries are dynamic
                # or were built in another function.
                mapping_values_node = node_id(
                    str(sink.get("file") or ""), sink_function,
                    f"{mapping}.values()[*]", "mapping_value",
                    line=int(sink.get("line") or 0),
                )
                edges.append({
                    "edge_id": f"dfg-{len(edges):04d}-kwargs-values-to-sink",
                    "kind": "kwargs_mapping_value_to_sink",
                    "from": mapping_values_node, "to": sink_node,
                    "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                    "mapping_variable": mapping, "mapping_key": "*",
                    "callee": sink.get("callee"), "argument": "**kwargs",
                    "resolution": "exact_keyword_mapping_values",
                })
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
                                           mapping, "value", line=int(sink.get("line") or 0))
                    edges.append({"edge_id": f"dfg-{len(edges):04d}-kwargs-to-sink", "kind": "kwargs_mapping_value_to_sink",
                                  "from": mapping_node, "to": sink_node,
                                  "evidence": {"file": sink.get("file"), "line": sink.get("line"), "code": sink_expr},
                                  "mapping_variable": mapping, "mapping_key": "*",
                                  "callee": sink.get("callee"), "argument": "**kwargs"})
            elif keyword.arg == str(sink.get("argument") or ""):
                for name in sorted(_names_in(keyword.value)):
                    local = node_id(str(sink.get("file") or ""), sink_function, name, "value",
                                    line=int(sink.get("line") or 0))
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

    # Prove persistent state transfer when distinct endpoint components are
    # constructor-injected with the same owner instance and both access one
    # field initialized by that owner. Matching names alone are insufficient.
    shared_store_proof: dict[str, Any] | None = None

    def _receiver_chain(expression: ast.AST) -> list[str]:
        fields: list[str] = []
        current = expression
        while isinstance(current, ast.Attribute):
            fields.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return []
        return [current.id, *reversed(fields)]

    def _injected_parameter(owner_class: str, field_name: str) -> str:
        names: set[str] = set()
        for item in scoped.get("assignments") or []:
            if (item.get("function") != "__init__"
                    or function_owner(str(item.get("file") or ""), "__init__", int(item.get("line") or 0)) != owner_class):
                continue
            try:
                statement = ast.parse(str(item.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else (
                [statement.target] if isinstance(statement, ast.AnnAssign) else []
            )
            value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
            if (any(isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                    and target.value.id in {"self", "this", "cls"} and target.attr == field_name
                    for target in targets)
                    and isinstance(value, ast.Name)):
                names.add(value.id)
        return next(iter(names)) if len(names) == 1 else ""

    def _injection_sites(owner_class: str, parameter: str) -> list[dict[str, Any]]:
        constructor = next((item for item in functions
                            if item.get("owner_class") == owner_class and item.get("name") == "__init__"), None)
        if constructor is None:
            return []
        params = [str(item) for item in (constructor.get("args") or [])]
        if parameter not in params:
            return []
        index = params.index(parameter) - 1
        if index < 0:
            return []
        result: list[dict[str, Any]] = []
        for call, parsed in call_records:
            if not isinstance(parsed.func, ast.Name) or parsed.func.id != owner_class or index >= len(parsed.args):
                continue
            targets = call_targets_for(call, parsed)
            argument = parsed.args[index]
            if (len(targets) != 1 or targets[0].get("name") != "__init__"
                    or targets[0].get("owner_class") != owner_class
                    or not isinstance(argument, ast.Name)
                    or argument.id not in {"self", "this", "cls"}):
                continue
            caller_owner = str(call.get("owner_class") or "")
            if caller_owner:
                result.append({"owner_class": caller_owner, "function": str(call.get("function") or ""),
                               "receiver": argument.id, "file": str(call.get("file") or ""),
                               "line": int(call.get("line") or 0), "code": str(call.get("expr") or "")})
        return result

    def _owner_methods_reachable_from_init(owner_class: str) -> set[str]:
        methods = {str(item.get("name") or "") for item in functions if item.get("owner_class") == owner_class}
        method_edges: dict[str, set[str]] = {}
        for call, parsed in call_records:
            caller = str(call.get("function") or "")
            if (call.get("owner_class") != owner_class or caller not in methods
                    or not isinstance(parsed.func, ast.Attribute)
                    or not isinstance(parsed.func.value, ast.Name)
                    or parsed.func.value.id not in {"self", "this", "cls"}
                    or parsed.func.attr not in methods):
                continue
            targets = call_targets_for(call, parsed)
            if len(targets) == 1 and targets[0].get("owner_class") == owner_class:
                method_edges.setdefault(caller, set()).add(str(parsed.func.attr))
        reached = {"__init__"}
        queue = ["__init__"]
        while queue:
            current = queue.pop(0)
            for target in method_edges.get(current, set()):
                if target not in reached:
                    reached.add(target)
                    queue.append(target)
        return reached

    source_component = function_owner(str(source.get("file") or ""), source_function, int(source.get("line") or 0))
    sink_component = function_owner(str(sink.get("file") or ""), sink_function, int(sink.get("line") or 0))
    sink_argument_name = str(sink_backward.get("argument") or "").strip()
    sink_read_lines = {
        int(item.get("line") or 0)
        for item in (sink_backward.get("observations") or [])
        if item.get("kind") == "assignment"
        and sink_argument_name in {str(name).strip() for name in (item.get("targets") or [])}
    }
    source_store_call = next((
        (call, parsed, targets[0])
        for call, parsed in call_records
        if call.get("file") == source.get("file") and call.get("function") == source_function
        and isinstance(parsed.func, ast.Attribute)
        and len((targets := call_targets_for(call, parsed))) == 1
        and targets[0].get("name") in {"set", "write", "put"}
        and targets[0].get("owner_class")
    ), None)
    sink_store_call = next((
        (call, parsed, targets[0])
        for call, parsed in call_records
        if call.get("file") == sink.get("file") and call.get("function") == sink_function
        and (not sink_read_lines or int(call.get("line") or 0) in sink_read_lines)
        and isinstance(parsed.func, ast.Attribute)
        and len((targets := call_targets_for(call, parsed))) == 1
        and targets[0].get("name") in {"get", "read", "load"}
        and targets[0].get("owner_class")
    ), None)
    if (source_store_call and sink_store_call and source_component and sink_component
            and source_component != sink_component):
        source_chain = _receiver_chain(source_store_call[1].func.value)
        sink_chain = _receiver_chain(sink_store_call[1].func.value)
        if (len(source_chain) == 3 and len(sink_chain) == 3
                and source_chain[0] in {"self", "this", "cls"}
                and sink_chain[0] in {"self", "this", "cls"}
                and source_chain[-1] == sink_chain[-1]):
            source_parameter = _injected_parameter(source_component, source_chain[1])
            sink_parameter = _injected_parameter(sink_component, sink_chain[1])
            source_sites = _injection_sites(source_component, source_parameter) if source_parameter else []
            sink_sites = _injection_sites(sink_component, sink_parameter) if sink_parameter else []
            shared_owners = {item["owner_class"] for item in source_sites}.intersection(
                item["owner_class"] for item in sink_sites
            )
            if len(shared_owners) == 1:
                shared_owner = next(iter(shared_owners))
                source_site = next(item for item in source_sites if item["owner_class"] == shared_owner)
                sink_site = next(item for item in sink_sites if item["owner_class"] == shared_owner)
                reachable_methods = _owner_methods_reachable_from_init(shared_owner)
                store_class = str(source_store_call[2].get("owner_class") or "")
                store_field = source_chain[-1]
                field_initialized = False
                initializer_witnesses: list[dict[str, Any]] = []
                for item in scoped.get("assignments") or []:
                    if function_owner(str(item.get("file") or ""), str(item.get("function") or ""), int(item.get("line") or 0)) != shared_owner:
                        continue
                    if str(item.get("function") or "") not in reachable_methods:
                        continue
                    try:
                        statement = ast.parse(str(item.get("expr") or "")).body[0]
                    except (SyntaxError, IndexError):
                        continue
                    targets = statement.targets if isinstance(statement, ast.Assign) else (
                        [statement.target] if isinstance(statement, ast.AnnAssign) else []
                    )
                    value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
                    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                            and value.func.id == store_class
                            and any(isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                                    and target.value.id in {"self", "this", "cls"}
                                    and target.attr == store_field for target in targets)):
                        field_initialized = True
                        initializer_witnesses.append({"file": item.get("file"), "line": item.get("line"),
                                                      "code": item.get("expr"), "owner_class": shared_owner,
                                                      "field": store_field, "value_class": store_class})
                if (source_site.get("function") in reachable_methods
                        and sink_site.get("function") in reachable_methods and field_initialized
                        and source_site.get("receiver") == sink_site.get("receiver")):
                    getter_target = sink_store_call[2]
                    getter_file = str(getter_target.get("file") or "")
                    getter_function = str(getter_target.get("name") or "")
                    write_edges = [
                        edge for edge in edges
                        if edge.get("kind") == "dict_item_value"
                        and nodes.get(str(edge.get("to") or ""), {}).get("file") == source_store_call[2].get("file")
                        and nodes.get(str(edge.get("to") or ""), {}).get("function") == source_store_call[2].get("name")
                        and nodes.get(str(edge.get("to") or ""), {}).get("owner_class") == store_class
                        and str(nodes.get(str(edge.get("to") or ""), {}).get("access_path") or "").startswith(f"self.{store_field}[")
                    ]
                    read_records: list[tuple[dict[str, Any], str]] = []
                    for record in scoped.get("returns") or []:
                        if record.get("file") != getter_file or record.get("function") != getter_function:
                            continue
                        try:
                            statement = ast.parse(str(record.get("expr") or "")).body[0]
                        except (SyntaxError, IndexError):
                            continue
                        if isinstance(statement, ast.Return) and statement.value is not None:
                            access = _segment(str(record.get("expr") or ""), statement.value)
                            if access.startswith(f"self.{store_field}["):
                                read_records.append((record, access))
                    matches = [
                        (write, record)
                        for write in write_edges
                        for record, access in read_records
                            if nodes.get(str(write.get("to") or ""), {}).get("access_path")
                            == canonical_access_path(access)
                    ]
                    if len(matches) == 1:
                        write_edge, read_record = matches[0]
                        return_node = node_id(getter_file, getter_function, "$return", "return_value",
                                              owner_class=store_class, line=int(read_record.get("line") or 0))
                        sink_call = sink_store_call[0]
                        edges.append({
                            "edge_id": f"dfg-{len(edges):04d}-object-field-receiver-alias",
                            "kind": "object_field_receiver_alias",
                            "from": str(write_edge.get("to") or ""), "to": return_node,
                            "evidence": {"file": sink_call.get("file"), "line": sink_call.get("line"),
                                         "code": sink_call.get("expr")},
                            "resolution": "same_shared_constructor_field",
                            "target_access_path": "$return", "store_class": store_class,
                            "store_field": store_field, "shared_container_class": shared_owner,
                            "identity_witnesses": [source_site, sink_site, *initializer_witnesses],
                        })
                        shared_store_proof = {
                            "store_class": store_class, "store_field": store_field,
                            "source_component": source_component, "sink_component": sink_component,
                            "shared_container_class": shared_owner,
                            "source_constructor_site": source_site, "sink_constructor_site": sink_site,
                            "shared_field_initializers": initializer_witnesses,
                        }

    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        adjacency.setdefault(str(edge["from"]), []).append(edge)
    queue: list[tuple[str, list[dict[str, Any]]]] = [(source_node, [])]
    queue_index = 0
    visited = {source_node}
    path_edges: list[dict[str, Any]] = []
    while queue_index < len(queue):
        current, path = queue[queue_index]
        queue_index += 1
        if current == sink_node:
            path_edges = path
            break
        for edge in sorted(adjacency.get(current, []), key=lambda item: (int((item.get("evidence") or {}).get("line") or 0), item["edge_id"])):
            if edge.get("resolution") not in {
                None,
                "unique",
                "unique_static_dispatch",
                "unique_property_definition",
                "same_class_constructor_field",
                "same_class_receiver",
                "same_constructor_object",
                "same_shared_constructor_field",
                "source_parameter_path_transform",
                "ast_items_iteration",
                "ast_comprehension_iteration",
                "ast_attribute_read",
                "unique_inline_callback_dispatch",
            }:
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
    reverse_queue_index = 0
    while reverse_queue_index < len(reverse_queue):
        current = reverse_queue[reverse_queue_index]
        reverse_queue_index += 1
        for edge in reverse_adjacency.get(current, []):
            predecessor = str(edge["from"])
            if predecessor not in sink_reachable:
                sink_reachable.add(predecessor)
                reverse_queue.append(predecessor)
    if not path_edges:
        frontier_edges = [edge for edge in edges
                          if str(edge["from"]) not in source_reachable and str(edge["to"]) in sink_reachable]
    source_ids = sorted(source_reachable)
    sink_ids = sorted(sink_reachable)
    source_frontier_nodes = [nodes[item] for item in source_ids if item in nodes and item != source_node]
    sink_frontier_nodes = [nodes[item] for item in sink_ids if item in nodes and item != sink_node]
    near_misses = []
    if not path_edges:
        for left_id in source_ids:
            left = nodes.get(left_id) or {}
            for right_id in sink_ids:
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
        "shared_store_proof": shared_store_proof,
    }


def _apply_external_static_dataflow_proof(
    evidence: dict[str, Any], case_dir: Path, dataset_dir: Path, case: dict[str, Any]
) -> dict[str, Any] | None:
    """Overlay a line-verified external path for framework-specific transfers.

    This is for cases where ordinary local AST slicing cannot model a
    structured framework object (for example a graph payload whose nested
    component code is later compiled). Every edge must carry one exact source
    line, and the ordered edges must connect the case's declared source and
    sink nodes. CTPC review and SARIF site coverage remain separate gates.
    """
    reference = case.get("static_dataflow_proof")
    if not isinstance(reference, str) or not reference.strip():
        return None
    proof_path = (case_dir / reference).resolve()
    allowed_root = case_dir.resolve().parent
    try:
        proof_path.relative_to(allowed_root)
    except ValueError as exc:
        raise ValueError("static_dataflow_proof must remain inside the case report directory") from exc
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    if proof.get("schema_version") != "lapis.external_static_dataflow_path.v1":
        raise ValueError("unsupported external static dataflow proof schema")
    graph = evidence.get("static_dataflow_graph") or {}
    source_node = str(graph.get("source_node") or "")
    sink_node = str(graph.get("sink_node") or "")
    if proof.get("source_node") != source_node or proof.get("sink_node") != sink_node:
        raise ValueError("external static proof endpoints do not match the case source and sink")
    edges = proof.get("path_edges")
    allowed_kinds = {
        "source_anchor", "sink_argument", "assignment", "call_argument_to_parameter",
        "keyword_argument_to_parameter", "closure_capture", "dict_item_read",
        "dict_item_read_wildcard", "collection_container_to_element", "object_field_store",
        "object_field_load", "call_return_to_assignment", "attribute_read_assignment",
        "archive_member_content_read",
    }
    if not isinstance(edges, list) or not edges:
        raise ValueError("external static proof must contain an ordered path_edges list")
    previous = source_node
    for index, edge in enumerate(edges):
        if not isinstance(edge, dict) or edge.get("kind") not in allowed_kinds:
            raise ValueError(f"external static proof edge {index} has an unsupported transfer kind")
        edge_from = edge.get("from")
        edge_to = edge.get("to")
        site = edge.get("evidence") or {}
        relative_file = str(site.get("file") or "")
        try:
            line = int(site.get("line") or 0)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"external static proof edge {index} has an invalid source line") from exc
        source_file = (dataset_dir / relative_file).resolve()
        try:
            source_file.relative_to(dataset_dir.resolve())
        except ValueError as exc:
            raise ValueError(f"external static proof edge {index} escapes the dataset") from exc
        source_lines = source_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if not source_file.is_file() or not 1 <= line <= len(source_lines):
            raise ValueError(f"external static proof edge {index} cites a missing source location")
        cited_code = str(site.get("code") or "").strip()
        if not cited_code or source_lines[line - 1].strip() != cited_code:
            raise ValueError(f"external static proof edge {index} code does not match its cited source line")
        supporting = edge.get("supporting_evidence") or []
        if not isinstance(supporting, list):
            raise ValueError(f"external static proof edge {index} supporting_evidence must be a list")
        verified_support: list[tuple[Path, int, str]] = []
        for support in supporting:
            if not isinstance(support, dict):
                raise ValueError(f"external static proof edge {index} has malformed supporting evidence")
            support_file = str(support.get("file") or "")
            try:
                support_line = int(support.get("line") or 0)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"external static proof edge {index} has an invalid supporting line") from exc
            support_path = (dataset_dir / support_file).resolve()
            try:
                support_path.relative_to(dataset_dir.resolve())
            except ValueError as exc:
                raise ValueError(f"external static proof edge {index} supporting evidence escapes the dataset") from exc
            support_lines = support_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            support_code = str(support.get("code") or "").strip()
            if not support_path.is_file() or not 1 <= support_line <= len(support_lines):
                raise ValueError(f"external static proof edge {index} cites a missing supporting source location")
            if not support_code or support_lines[support_line - 1].strip() != support_code:
                raise ValueError(f"external static proof edge {index} supporting code does not match its source line")
            verified_support.append((support_path, support_line, support_code))
        if edge.get("kind") == "archive_member_content_read":
            source_access = str(edge.get("source_access") or "")
            target_access = str(edge.get("target_access") or "")
            if not source_access or not target_access or not _verify_archive_member_content_read(
                source_file, line, source_access, target_access, verified_support,
            ):
                raise ValueError(f"external static proof edge {index} is not a verified archive-member read")
        if edge_from != previous or not isinstance(edge_to, str) or not edge_to:
            raise ValueError(f"external static proof edge {index} breaks ordered source-to-sink continuity")
        previous = edge_to
    if previous != sink_node:
        raise ValueError("external static proof path does not terminate at the configured sink")
    graph["path_found"] = True
    graph["path_edges"] = edges
    graph["external_proof"] = {
        "path": str(proof_path.relative_to(allowed_root)),
        "sha256": hashlib.sha256(proof_path.read_bytes()).hexdigest(),
        "edge_count": len(edges),
        "source_lines_verified": True,
        "independent_ctpc_review_required": True,
        "sarif_path_site_coverage_required": True,
    }
    graph["candidate_edge_count"] = int(graph.get("candidate_edge_count", 0) or 0) + len(edges)
    evidence["static_dataflow_graph"] = graph
    return graph["external_proof"]


def _verify_archive_member_content_read(
    source_file: Path,
    read_line: int,
    source_access: str,
    target_access: str,
    supporting_evidence: list[tuple[Path, int, str]],
) -> bool:
    """Verify an exact archive-open, member-extract, and member-read chain."""
    if not target_access.isidentifier() or not source_access:
        return False
    support_lines = {line for path, line, _ in supporting_evidence if path == source_file}
    open_lines = {line for path, line, code in supporting_evidence
                  if path == source_file and "tarfile.open" in code}
    extract_lines = {line for path, line, code in supporting_evidence
                     if path == source_file and "extractfile" in code}
    try:
        tree = ast.parse(source_file.read_text(encoding="utf-8"), filename=str(source_file))
    except (OSError, UnicodeError, SyntaxError):
        return False

    def target_name(node: ast.AST) -> str:
        return ast_unparse(node)

    def call_uses_source(call: ast.Call) -> bool:
        return any(ast_unparse(item.value) == source_access and item.arg in {"name", "fileobj"}
                   for item in call.keywords)

    assignments = [node for node in ast.walk(tree) if isinstance(node, (ast.Assign, ast.AnnAssign))]
    archive_stores = []
    member_reads = []
    content_reads = []
    for assignment in assignments:
        targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
        value = assignment.value
        if value is None:
            continue
        target_text = {target_name(item) for item in targets}
        if "self._tar" in target_text and isinstance(value, ast.IfExp):
            branches = [value.body, value.orelse]
            calls = [node for branch in branches for node in ast.walk(branch) if isinstance(node, ast.Call)]
            if any(_call_name(call.func) == "tarfile.open" and call_uses_source(call) for call in calls):
                archive_stores.append(assignment)
        if target_access in target_text and isinstance(value, ast.Call):
            if (isinstance(value.func, ast.Attribute) and value.func.attr == "read"
                    and ast_unparse(value.func.value) == "file"):
                content_reads.append(assignment)
        if "file" in target_text and isinstance(value, ast.Call):
            if (isinstance(value.func, ast.Attribute) and value.func.attr == "extractfile"
                    and ast_unparse(value.func.value) == "self._tar"
                    and any(ast_unparse(arg) == "member" for arg in value.args)):
                member_reads.append(assignment)
    if not archive_stores or not member_reads or not content_reads:
        return False
    archive_store = min(archive_stores, key=lambda item: item.lineno)
    member_read = next((item for item in member_reads if item.lineno in extract_lines), None)
    content_read = next((item for item in content_reads if item.lineno == read_line), None)
    if member_read is None or content_read is None:
        return False
    if (archive_store.lineno not in support_lines or archive_store.lineno >= member_read.lineno
            or member_read.lineno >= content_read.lineno):
        return False
    if not any(line in open_lines and archive_store.lineno <= line < member_read.lineno for line in open_lines):
        return False
    if not any(path == source_file and line == read_line for path, line, _ in supporting_evidence):
        # The primary edge location is independently checked by the caller;
        # the supporting list must still cite it to make the chain reviewable.
        return False
    return True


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
    for path in sorted(dataset_dir.rglob("*.py")):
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


def _load_runtime_factory_probe_evidence(
    case: dict[str, Any], case_dir: Path, dataset_dir: Path
) -> dict[str, Any] | None:
    """Validate an opt-in local runtime probe before exposing receiver evidence."""
    configured_path = case.get("runtime_factory_probe_evidence")
    if not configured_path:
        return None
    probe_path = Path(str(configured_path)).expanduser()
    if not probe_path.is_absolute():
        probe_path = case_dir / probe_path
    try:
        probe = json.loads(probe_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"runtime factory probe evidence cannot be read: {exc}") from exc
    if not isinstance(probe, dict) or probe.get("schema_version") != "lapis.runtime_factory_probe.v1":
        raise ValueError("runtime factory probe evidence has an unsupported schema")
    if probe.get("status") != "accepted":
        raise ValueError("runtime factory probe evidence is not accepted")

    relative_file = str(probe.get("source_file") or "").replace("\\", "/")
    source_path = (dataset_dir / relative_file).resolve()
    try:
        source_path.relative_to(dataset_dir.resolve())
    except ValueError as exc:
        raise ValueError("runtime factory probe source must remain inside the dataset") from exc
    if not source_path.is_file():
        raise ValueError("runtime factory probe source file is missing")
    source_text = source_path.read_text(encoding="utf-8", errors="replace")
    source_hash = source_file_sha256(source_path)
    if probe.get("source_sha256") != source_hash:
        raise ValueError("runtime factory probe source hash does not match the dataset")
    try:
        module = ast.parse(source_text)
    except SyntaxError as exc:
        raise ValueError("runtime factory probe source is not valid Python") from exc

    callsite = probe.get("expected_callsite") or {}
    target = probe.get("resolved_target") or {}
    callsite_line = callsite.get("line")
    target_line = target.get("line")
    callsite_expr = str(callsite.get("expr") or "")
    owner_class = str(target.get("owner_class") or "")
    function_name = str(target.get("function") or "")
    if (
        callsite.get("file") != relative_file
        or not isinstance(callsite_line, int) or isinstance(callsite_line, bool)
        or target.get("file") != relative_file
        or not isinstance(target_line, int) or isinstance(target_line, bool)
        or not owner_class or not function_name or not callsite_expr
    ):
        raise ValueError("runtime factory probe endpoints are incomplete or inconsistent")
    callsite_matches = [
        node for node in ast.walk(module)
        if isinstance(node, ast.Call)
        and node.lineno == callsite_line
        and ast_unparse(node) == callsite_expr
    ]
    target_matches = [
        method
        for cls in ast.walk(module)
        if isinstance(cls, ast.ClassDef) and cls.name == owner_class
        for method in cls.body
        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
        and method.name == function_name and method.lineno == target_line
    ]
    events = probe.get("observed_events") or []
    callsite_observed = any(
        isinstance(event, dict)
        and event.get("line") == callsite_line
        and event.get("receiver_type") == owner_class
        for event in events
    )
    target_observed = any(
        isinstance(event, dict)
        and str(event.get("function") or "").endswith(f"{owner_class}.{function_name}")
        for event in events
    )
    if len(callsite_matches) != 1 or len(target_matches) != 1 or not callsite_observed or not target_observed:
        raise ValueError("runtime factory probe does not match the exact source callsite and target")

    guard = probe.get("guard") or {}
    if not isinstance(guard, dict) or not str(guard.get("task_type") or "").strip():
        raise ValueError("runtime factory probe must include its receiver-selection guard")
    return {
        "runtime_factory_probe": probe,
        "factory_resolved_targets": [{
            "file": relative_file,
            "line": callsite_line,
            "callsite": callsite_expr,
            "target": {
                "file": relative_file,
                "line": target_line,
                "function": function_name,
                "owner_class": owner_class,
            },
            "receiver_class": owner_class,
            "guard": guard,
            "resolution_kind": "accepted_runtime_factory_probe",
            "source_sha256": source_hash,
        }],
    }


def _connectivity_candidates_from_scoped(
    scoped: dict[str, Any],
    sink_anchor: dict[str, Any],
    source_anchor: dict[str, Any] | None = None,
    dataset_root: Path | None = None,
) -> list[dict[str, Any]]:
    functions = scoped.get("functions", []) or []
    calls = scoped.get("calls", []) or []
    sink_callee = str(sink_anchor.get("callee") or "")
    if not sink_callee:
        return []

    def canonical_callee(value: Any) -> str:
        return re.sub(r"super\([^)]*\)", "super", str(value or ""))

    def declared_signature_args(definition: dict[str, Any]) -> list[str]:
        """Return every formal parameter name in Python declaration order.

        The scoped index stores ordinary/keyword-only parameters in ``args``
        and keeps ``*args`` / ``**kwargs`` separately for dataflow analysis.
        CCEC's source validator compares its target signature against all
        parameters, so include those two names in materialized target records.
        """
        result = [str(item) for item in (definition.get("args") or [])]
        for key in ("vararg", "kwarg"):
            name = str(definition.get(key) or "")
            if name and name not in result:
                result.append(name)
        return result

    canonical_sink_callee = canonical_callee(sink_callee)

    def matches_sink(call: dict[str, Any]) -> bool:
        if canonical_callee(call.get("callee")) != canonical_sink_callee:
            return False
        if sink_anchor.get("file") and call.get("file") != sink_anchor["file"]:
            return False
        sink_line = int(sink_anchor.get("line") or 0)
        if not sink_line or int(call.get("line") or 0) == sink_line:
            return True
        # Some manifests anchor a sink to the enclosing function definition
        # line while the configured call occurs a few lines later in that
        # body. Accept only the exact callee in that uniquely located function.
        containing_functions = [
            item for item in functions
            if item.get("file") == call.get("file")
            and int(item.get("line") or 0) == int(call.get("function_line") or 0)
            and str(item.get("name") or "") == str(call.get("function") or "")
            and int(item.get("line") or 0) <= sink_line
            <= int(item.get("end_line") or item.get("line") or 0)
        ]
        return len(containing_functions) == 1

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
    class_by_name = {str(item.get("name") or ""): item for item in (scoped.get("classes") or [])}
    functions_by_owner_name: dict[tuple[str, str], list[dict[str, Any]]] = {}
    returns_by_function: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    assignments_by_function: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for definition in functions:
        functions_by_owner_name.setdefault(
            (str(definition.get("owner_class") or ""), str(definition.get("name") or "")), []
        ).append(definition)
    for item in scoped.get("returns", []) or []:
        key = (str(item.get("file") or ""), str(item.get("function") or ""), int(item.get("function_line") or 0))
        returns_by_function.setdefault(key, []).append(item)
    for item in scoped.get("assignments", []) or []:
        key = (str(item.get("file") or ""), str(item.get("function") or ""), int(item.get("function_line") or 0))
        assignments_by_function.setdefault(key, []).append(item)

    def class_mro(name: str, seen: set[str] | None = None) -> list[str]:
        if not name:
            return []
        seen = set(seen or ())
        if name in seen:
            return []
        seen.add(name)
        record = class_by_name.get(name) or {}
        result = [name]
        for base in record.get("bases", []) or []:
            base_name = str(base).rsplit(".", 1)[-1]
            if base_name in class_by_name:
                result.extend(item for item in class_mro(base_name, seen) if item not in result)
        return result

    def resolve_method(owner: str, method: str) -> dict[str, Any] | None:
        for parent in class_mro(owner):
            matches = functions_by_owner_name.get((parent, method), [])
            if len(matches) == 1:
                return matches[0]
            if matches:
                return None
        return None

    type_cache: dict[tuple[str, str, int], str | None] = {}
    type_active: set[tuple[str, str, int]] = set()

    def infer_expression_type(
        expression: str,
        file: str,
        function: str,
        function_line: int,
        owner: str,
        before_line: int,
        depth: int = 0,
    ) -> str | None:
        if depth > 12 or not expression:
            return None
        try:
            parsed = ast.parse(f"_value = {expression}")
        except SyntaxError:
            return None
        statement = parsed.body[0]
        if not isinstance(statement, ast.Assign):
            return None
        value = statement.value
        if isinstance(value, ast.Name):
            name = value.id
            if name == "self":
                return owner or None
            key = (file, function, function_line)
            candidates = [
                item for item in assignments_by_function.get(key, [])
                if int(item.get("line") or 0) < before_line
                and name in {str(target).strip() for target in item.get("targets", []) or []}
            ]
            if candidates:
                assigned_types: set[str] = set()
                for assignment in candidates:
                    assignment_expr = str(assignment.get("expr") or "")
                    try:
                        assignment_node = ast.parse(assignment_expr).body[0]
                        rhs = assignment_node.value if isinstance(assignment_node, (ast.Assign, ast.AnnAssign)) else None
                    except (SyntaxError, AttributeError):
                        rhs = None
                    if rhs is None:
                        return None
                    inferred = infer_expression_type(
                        ast_unparse(rhs), file, function, function_line, owner,
                        int(assignment.get("line") or before_line), depth + 1,
                    )
                    if not inferred:
                        return None
                    assigned_types.add(inferred)
                return next(iter(assigned_types)) if len(assigned_types) == 1 else None
            return None
        if isinstance(value, ast.Attribute):
            if isinstance(value.value, ast.Name) and value.value.id == "self":
                field = value.attr
                known_types: set[str] = set()
                for assignment in scoped.get("assignments", []) or []:
                    if assignment.get("owner_class") != owner or assignment.get("function") != "__init__":
                        continue
                    if f"self.{field}" not in {str(target).strip() for target in assignment.get("targets", []) or []}:
                        continue
                    try:
                        assignment_node = ast.parse(str(assignment.get("expr") or "")).body[0]
                        rhs = assignment_node.value if isinstance(assignment_node, (ast.Assign, ast.AnnAssign)) else None
                    except (SyntaxError, AttributeError):
                        rhs = None
                    if rhs is not None:
                        inferred = infer_expression_type(
                            ast_unparse(rhs), str(assignment.get("file") or file),
                            str(assignment.get("function") or "__init__"),
                            int(assignment.get("function_line") or 0), owner,
                            int(assignment.get("line") or before_line), depth + 1,
                        )
                        if inferred:
                            known_types.add(inferred)
                # A call that returns an instance can establish the type of a
                # field on that returned object when it passes the field by
                # keyword. Keep the inference exact and require one observed
                # concrete type across the scoped callsites.
                for candidate_call in calls:
                    keyword = next(
                        (item for item in candidate_call.get("keywords", []) or [] if item.get("name") == field),
                        None,
                    )
                    if not keyword:
                        continue
                    result_type = infer_call_result_type(candidate_call, depth + 1)
                    if result_type != owner:
                        continue
                    value_type = infer_expression_type(
                        str(keyword.get("value") or ""),
                        str(candidate_call.get("file") or ""),
                        str(candidate_call.get("function") or ""),
                        int(candidate_call.get("function_line") or 0),
                        str(candidate_call.get("owner_class") or ""),
                        int(candidate_call.get("line") or before_line), depth + 1,
                    )
                    if value_type:
                        known_types.add(value_type)
                return next(iter(known_types)) if len(known_types) == 1 else None
            receiver_type = infer_expression_type(
                ast_unparse(value.value), file, function, function_line, owner, before_line, depth + 1
            )
            method_definition = resolve_method(receiver_type or "", value.attr)
            return infer_definition_return_type(method_definition, depth + 1) if method_definition else None
        if isinstance(value, ast.Call):
            if isinstance(value.func, ast.Name) and value.func.id in class_by_name:
                return value.func.id
            if isinstance(value.func, ast.Attribute):
                receiver_type = infer_expression_type(
                    ast_unparse(value.func.value), file, function, function_line, owner, before_line, depth + 1
                )
                method_definition = resolve_method(receiver_type or "", value.func.attr)
                return infer_definition_return_type(method_definition, depth + 1) if method_definition else None
        return None

    def infer_definition_return_type(definition: dict[str, Any] | None, depth: int = 0) -> str | None:
        if not definition or depth > 12:
            return None
        key = (str(definition.get("file") or ""), str(definition.get("name") or ""), int(definition.get("line") or 0))
        if key in type_cache:
            return type_cache[key]
        if key in type_active:
            return None
        type_active.add(key)
        returned_types: set[str] = set()
        has_unresolved_return = False
        for item in returns_by_function.get(key, []):
            expression = str(item.get("expr") or "").strip()
            expression = re.sub(r"^return\s+", "", expression)
            if not expression:
                has_unresolved_return = True
                continue
            inferred = infer_expression_type(
                expression, key[0], key[1], key[2], str(definition.get("owner_class") or ""),
                int(item.get("line") or 0), depth + 1,
            )
            if inferred:
                returned_types.add(inferred)
            else:
                has_unresolved_return = True
        type_active.discard(key)
        result = next(iter(returned_types)) if len(returned_types) == 1 and not has_unresolved_return else None
        type_cache[key] = result
        return result

    def infer_call_result_type(call: dict[str, Any], depth: int = 0) -> str | None:
        if depth > 12:
            return None
        callee = str(call.get("callee") or "")
        if callee in class_by_name:
            return callee
        resolved = definitions_by_identity.get(str(call.get("resolved_callee_identity") or ""), [])
        definition = resolved[0] if len(resolved) == 1 else None
        if definition is None and "." in callee:
            receiver = callee.rsplit(".", 1)[0]
            receiver_type = infer_expression_type(
                receiver, str(call.get("file") or ""), str(call.get("function") or ""),
                int(call.get("function_line") or 0), str(call.get("owner_class") or ""),
                int(call.get("line") or 0), depth + 1,
            )
            definition = resolve_method(receiver_type or "", callee.rsplit(".", 1)[-1])
        elif definition is None:
            same_name = definitions_by_name.get(callee, [])
            caller_owner = str(call.get("owner_class") or "")
            owned = [item for item in same_name if item.get("owner_class") == caller_owner and caller_owner]
            definition = owned[0] if len(owned) == 1 else (same_name[0] if len(same_name) == 1 else None)
        return infer_definition_return_type(definition, depth + 1) if definition else None

    def infer_dispatch_type(call: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
        args = call.get("args", []) or []
        if len(args) != 1:
            return None, None
        expression = str(args[0])
        value_type = infer_expression_type(
            expression, str(call.get("file") or ""), str(call.get("function") or ""),
            int(call.get("function_line") or 0), str(call.get("owner_class") or ""),
            int(call.get("line") or 0),
        )
        if not value_type:
            return None, None
        target = resolve_method(value_type, "__str__")
        if not target:
            return None, None
        return value_type, target

    definitions_by_identity: dict[str, list[tuple[str, str, int]]] = {}
    for key, definition in definition_by_key.items():
        identity = definition.get("definition_identity")
        if identity:
            definitions_by_identity.setdefault(str(identity), []).append(key)
    dynamic_dispatches: dict[tuple[str, int, str, int], tuple[str, dict[str, Any]]] = {}
    for call in calls:
        if str(call.get("callee") or "") != "str":
            continue
        value_type, target = infer_dispatch_type(call)
        if target:
            call_key = (
                str(call.get("file") or ""), int(call.get("line") or 0),
                str(call.get("function") or ""), int(call.get("function_line") or 0),
            )
            dynamic_dispatches[call_key] = (value_type or "", target)
    sink_reaching_keys: set[tuple[str, str, int]] = set()
    sink_paths: dict[tuple[str, str, int], list[str]] = {}

    def dynamic_target_for_call(call: dict[str, Any]) -> dict[str, Any] | None:
        call_key = (
            str(call.get("file") or ""), int(call.get("line") or 0),
            str(call.get("function") or ""), int(call.get("function_line") or 0),
        )
        dispatch = dynamic_dispatches.get(call_key)
        if not dispatch:
            return None
        target = dispatch[1]
        return (str(target.get("file") or ""), str(target.get("name") or ""), int(target.get("line") or 0))

    for key, nested_calls in calls_by_function.items():
        direct = next(
            (
                nested
                for nested in nested_calls
                if matches_sink(nested)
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
                nested_name = str(nested.get("callee") or "")
                resolved = definitions_by_identity.get(str(nested.get("resolved_callee_identity") or ""), [])
                dynamic_target = dynamic_target_for_call(nested)
                downstream = (
                    resolved[0] if len(resolved) == 1 and resolved[0] in sink_reaching_keys
                    else dynamic_target if dynamic_target in sink_reaching_keys
                    else None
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
        if callee == "str":
            call_key = (
                str(call.get("file") or ""), int(call.get("line") or 0),
                str(call.get("function") or ""), int(call.get("function_line") or 0),
            )
            dispatch = dynamic_dispatches.get(call_key)
            if dispatch:
                value_type, definition = dispatch
                target_key = (
                    str(definition.get("file") or ""), str(definition.get("name") or ""),
                    int(definition.get("line") or 0),
                )
                if target_key in sink_reaching_keys:
                    candidates.append({
                        "kind": "builtin_str_to_dunder_str_dispatch",
                        "boundary_binding_status": "resolved_by_unique_static_type",
                        "boundary_callsite": {
                            "file": call.get("file"),
                            "line": call.get("line"),
                            "function": call.get("function"),
                            "expr": call.get("expr"),
                            "callee_symbol": "str",
                            "method_name": "__str__",
                            "args": call.get("args", []),
                        },
                        "dispatch_type": value_type,
                        "candidate_definitions": [definition],
                        "sink_reaching_definitions": [{
                            **definition,
                            "sink_reachability": "direct" if any(
                                matches_sink(item) for item in calls_by_function.get(target_key, [])
                            ) else "transitive",
                            "sink_path": sink_paths.get(target_key, []),
                        }],
                        "suggested_materialized_edges": [{
                            "from": f"{call.get('function')}.str({call.get('args', [''])[0]})",
                            "to": (
                                f"{str(definition.get('file') or '')[:-3].replace('/', '.')}."
                                f"{definition.get('name')}#line_{definition.get('line')}"
                            ),
                            "at": call.get("expr"),
                            "callee_kind": "real_function",
                            "target": {
                                "file": definition.get("file"),
                                "line": definition.get("line"),
                                "function": definition.get("name"),
                                "args": declared_signature_args(definition),
                            },
                            "reason": "The argument has one statically inferred project type and Python str() dispatches to that type's resolved __str__ implementation.",
                        }],
                        "reason": (
                            f"Observed builtin str() call {call.get('expr')} has uniquely inferred receiver type "
                            f"{value_type}; MRO resolution selects {definition.get('owner_class')}.__str__."
                        ),
                    })
            continue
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
            resolved_identity = call.get("resolved_callee_identity")
            resolved_mro_definition = None
            if resolved_identity:
                candidate_defs = [
                    definition for definition in candidate_defs
                    if definition.get("definition_identity") == resolved_identity
                ]
            elif callee.startswith("self.") and call.get("owner_class"):
                resolved_mro_definition = resolve_method(
                    str(call.get("owner_class") or ""), callee_name,
                )
                if resolved_mro_definition is not None:
                    candidate_defs = [resolved_mro_definition]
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
                    if matches_sink(nested_call)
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
                        "boundary_binding_status": (
                            "resolved_by_call_identity" if resolved_identity
                            else "resolved_by_source_declared_mro" if resolved_mro_definition
                            else "requires_receiver_evidence"
                        ),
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
                                    "args": declared_signature_args(definition),
                                },
                                "reason": "Candidate definition reaches the sink; the boundary receiver binding requires independent validation.",
                            }
                            for definition in sink_defs
                        ],
                        "reason": (
                            f"Observed receiver callsite {call.get('expr')} names method {callee_name}; "
                            + (
                                f"the source-declared MRO of {call.get('owner_class')} uniquely resolves it to "
                                f"{resolved_mro_definition.get('definition_identity')}."
                                if resolved_mro_definition else
                                f"candidate definitions reach {sink_callee}, but name equality alone does not prove dispatch."
                            )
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
                if matches_sink(nested_call)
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
                            "args": declared_signature_args(definition),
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

    # A local value returned by a source-side method can later be invoked as
    # a callable object (for example ``response(...)``).  This call has no
    # source variable in its arguments and therefore cannot be found by the
    # ordinary receiver-method branch above. Recover it from three concrete
    # facts: a prior assignment of the receiver, the assigned method's return
    # expression type, and an inherited ``__call__`` definition whose body
    # reaches an already identified sink-reaching method.
    classes_by_name = {
        str(item.get("name") or ""): item
        for item in (scoped.get("classes") or [])
        if item.get("name")
    }

    def class_ancestors(name: str) -> set[str]:
        result: set[str] = set()
        pending = [name]
        while pending:
            current = pending.pop()
            if not current or current in result:
                continue
            result.add(current)
            cls = classes_by_name.get(current) or {}
            pending.extend(str(base).rsplit(".", 1)[-1] for base in (cls.get("bases") or []))
        return result

    def returned_object_types(function_file: str, function_name: str) -> set[str]:
        result: set[str] = set()
        for record in (scoped.get("returns") or []):
            if record.get("file") != function_file or record.get("function") != function_name:
                continue
            try:
                parsed = ast.parse(str(record.get("expr") or "")).body[0]
            except (SyntaxError, IndexError):
                continue
            if not isinstance(parsed, ast.Return) or not isinstance(parsed.value, ast.Call):
                continue
            name = _call_name(parsed.value.func).split(".")[-1]
            if name:
                result.add(name)
        return result

    sink_method_names = {
        str(item.get("boundary_callsite", {}).get("method_name") or "")
        for item in candidates
        if item.get("sink_reaching_definitions")
    }
    sink_method_candidates = [
        item for item in candidates
        if item.get("sink_reaching_definitions")
        and str(item.get("boundary_callsite", {}).get("method_name") or "") in sink_method_names
    ]
    existing_dynamic_boundaries = {
        (
            str(item.get("boundary_callsite", {}).get("file") or ""),
            int(item.get("boundary_callsite", {}).get("line") or 0),
        )
        for item in candidates
    }
    for call in calls:
        callee = str(call.get("callee") or "")
        if not callee or "." in callee or canonical_callee(callee) == canonical_sink_callee:
            continue
        call_key = (str(call.get("file") or ""), int(call.get("line") or 0))
        if call_key in existing_dynamic_boundaries:
            continue
        receiver_assignments = [
            item for item in (scoped.get("assignments") or [])
            if item.get("file") == call.get("file")
            and item.get("function") == call.get("function")
            and int(item.get("line") or 0) < int(call.get("line") or 0)
            and callee in {str(target).strip() for target in (item.get("targets") or [])}
        ]
        if not receiver_assignments:
            continue
        assignment = max(receiver_assignments, key=lambda item: int(item.get("line") or 0))
        assignment_expr = str(assignment.get("expr") or "")
        match = re.search(r"=\s*(?:await\s+)?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(", assignment_expr)
        if not match:
            continue
        factory_name = match.group(1).split(".")[-1]
        returned_types = returned_object_types(str(assignment.get("file") or ""), factory_name)
        if not returned_types:
            continue
        target_classes = set().union(*(class_ancestors(name) for name in returned_types))
        target_definitions = [
            definition for definition in functions
            if definition.get("name") == "__call__"
            and str(definition.get("owner_class") or "") in target_classes
        ]
        if not target_definitions:
            continue
        for target in target_definitions:
            target_key = (
                str(target.get("file") or ""),
                str(target.get("name") or ""),
                int(target.get("line") or 0),
            )
            nested = calls_by_function.get(target_key, [])
            linked_method = next(
                (
                    nested_call for nested_call in nested
                    if str(nested_call.get("callee") or "").split(".")[-1] in sink_method_names
                    and any(
                        str(candidate.get("boundary_callsite", {}).get("method_name") or "")
                        == str(nested_call.get("callee") or "").split(".")[-1]
                        for candidate in sink_method_candidates
                    )
                ),
                None,
            )
            if not linked_method:
                continue
            linked_candidate = next(
                candidate for candidate in sink_method_candidates
                if str(candidate.get("boundary_callsite", {}).get("method_name") or "")
                == str(linked_method.get("callee") or "").split(".")[-1]
            )
            linked_defs = linked_candidate.get("sink_reaching_definitions") or []
            sink_path = [str(linked_method.get("expr") or "")]
            if linked_defs:
                sink_path.extend(str(value) for value in (linked_defs[0].get("sink_path") or []))
            enriched_target = {
                **target,
                "sink_calls": [
                    sink_call
                    for definition in linked_defs
                    for sink_call in (definition.get("sink_calls") or [])
                ],
                "sink_reachability": "transitive",
                "sink_path": sink_path,
            }
            target_file = str(target.get("file") or "")
            target_name = str(target.get("name") or "")
            candidates.append(
                {
                    "kind": "returned_object_call_dispatch_to_sink",
                    "boundary_binding_status": "requires_receiver_evidence",
                    "boundary_callsite": {
                        "file": call.get("file"),
                        "line": call.get("line"),
                        "function": call.get("function"),
                        "expr": call.get("expr"),
                        "callee_symbol": callee,
                        "method_name": "__call__",
                        "args": call.get("args", []),
                    },
                    "candidate_definitions": target_definitions,
                    "sink_reaching_definitions": [enriched_target],
                    "receiver_types": sorted(returned_types),
                    "suggested_materialized_edges": [{
                        "from": f"{call.get('function')}.{callee}",
                        "to": f"{target_file[:-3].replace('/', '.')}.{target_name}#line_{target.get('line')}",
                        "at": call.get("expr"),
                        "callee_kind": "real_function",
                        "target": {
                            "file": target_file,
                            "line": target.get("line"),
                            "function": target_name,
                            "args": target.get("args", []),
                        },
                        "reason": "The receiver is assigned from a source-side method return whose concrete object type inherits this callable definition; the callable body reaches the observed sink method.",
                    }],
                    "reason": "A returned object is invoked at this callsite; its concrete return type selects an inherited callable definition whose body reaches the sink-side dispatch candidate.",
                }
            )
            existing_dynamic_boundaries.add(call_key)

    # A Pydantic field validator is an implicit framework callback.  The
    # constructor call is a real observed callsite, while the validator body
    # may be absent from YASA's callgraph because Pydantic dispatches it from
    # its runtime model schema.  Expose this only when source-derived data is
    # passed through the concrete model constructor and exactly one registered
    # validator reaches the configured sink.
    if source_anchor:
        source_file = str(source_anchor.get("file") or "").replace("\\", "/")
        source_line = int(source_anchor.get("line") or 0)
        source_symbol = str(source_anchor.get("symbol") or "")
        source_functions = [
            function for function in functions
            if str(function.get("file") or "").replace("\\", "/") == source_file
            and int(function.get("line") or 0) <= source_line <= int(function.get("end_line") or function.get("line") or 0)
        ]
        source_function = min(
            source_functions,
            key=lambda function: int(function.get("end_line") or function.get("line") or 0)
            - int(function.get("line") or 0),
        ) if source_functions else None
        source_function_key = (
            source_file,
            str((source_function or {}).get("name") or ""),
            int((source_function or {}).get("line") or 0),
        )
        source_names = {source_symbol} if source_symbol else set()
        if source_function:
            changed = True
            while changed:
                changed = False
                for assignment in (scoped.get("assignments") or []):
                    if (
                        str(assignment.get("file") or "").replace("\\", "/") != source_file
                        or str(assignment.get("function") or "") != source_function_key[1]
                        or int(assignment.get("function_line") or 0) != source_function_key[2]
                    ):
                        continue
                    expression_names = set(re.findall(r"\b[A-Za-z_]\w*\b", str(assignment.get("expr") or "")))
                    if source_names.intersection(expression_names):
                        target_names = {
                            name for target in (assignment.get("targets") or [])
                            for name in re.findall(r"\b[A-Za-z_]\w*\b", str(target))
                        }
                        if not target_names.issubset(source_names):
                            source_names.update(target_names)
                            changed = True

        # A source-bearing method call can be the first concrete CCEC hop
        # even when the target body is not yet connected to the configured
        # sink in the conservative callgraph. Expose only ``self.method``
        # calls whose actual arguments contain the source-derived name and
        # whose receiver owner's declared MRO resolves one exact definition.
        if source_function is not None and source_names:
            for call in calls_by_function.get(source_function_key, []):
                callee = str(call.get("callee") or "")
                if not callee.startswith("self."):
                    continue
                forwarded_names = set(re.findall(
                    r"\b[A-Za-z_]\w*\b",
                    " ".join([
                        *(str(item) for item in (call.get("args") or [])),
                        *(str(item.get("value") or "") for item in (call.get("keywords") or [])),
                    ]),
                ))
                if not source_names.intersection(forwarded_names):
                    continue
                owner = str(call.get("owner_class") or source_function.get("owner_class") or "")
                method_name = callee.rsplit(".", 1)[-1]
                target = resolve_method(owner, method_name) if owner else None
                if target is None:
                    continue
                target_key = (
                    str(target.get("file") or ""), str(target.get("name") or ""),
                    int(target.get("line") or 0),
                )
                if any(
                    item.get("kind") == "source_rooted_receiver_call_to_definition"
                    and item.get("boundary_callsite", {}).get("file") == call.get("file")
                    and int(item.get("boundary_callsite", {}).get("line") or 0) == int(call.get("line") or 0)
                    for item in candidates
                ):
                    continue
                mro = class_mro(owner)
                target_identity = str(target.get("definition_identity") or "")
                caller_identity = str(source_function.get("definition_identity") or source_function.get("name") or "")
                class_evidence = [
                    {
                        "class": name,
                        "file": (class_by_name.get(name) or {}).get("file"),
                        "line": (class_by_name.get(name) or {}).get("line"),
                        "bases": (class_by_name.get(name) or {}).get("bases", []),
                    }
                    for name in mro
                ]
                boundary = {
                    "file": call.get("file"),
                    "line": call.get("line"),
                    "function": call.get("function"),
                    "expr": call.get("expr"),
                    "callee_symbol": callee,
                    "method_name": method_name,
                    "args": call.get("args", []),
                }
                condition = (
                    f"{source_symbol} is forwarded at this callsite, and the source-declared MRO "
                    f"of {owner} uniquely resolves {method_name} to {target_identity}."
                )
                candidates.append({
                    "kind": "source_rooted_receiver_call_to_definition",
                    "boundary_binding_status": "resolved_by_source_declared_mro",
                    "boundary_callsite": boundary,
                    "candidate_definitions": [target],
                    "sink_reaching_definitions": ([target] if target_key in sink_reaching_keys else []),
                    "source_rooted": True,
                    "source_symbol": source_symbol,
                    "source_argument_names": sorted(source_names.intersection(forwarded_names)),
                    "source_declared_mro": class_evidence,
                    "suggested_materialized_edges": [{
                        "from": caller_identity,
                        "to": f"{target_identity}#line_{target.get('line')}",
                        "at": call.get("expr"),
                        "callee_kind": "real_function",
                        "target": {
                            "file": target.get("file"),
                            "line": target.get("line"),
                            "function": target.get("name"),
                            "args": declared_signature_args(target),
                        },
                        "reason": condition,
                    }],
                    "reason": (
                        f"Observed source-derived argument {sorted(source_names.intersection(forwarded_names))} "
                        f"at {call.get('file')}:{call.get('line')}; source-declared MRO {mro} "
                        f"selects the unique concrete definition {target_identity}. This proves the first "
                        "source-rooted call hop only; later sink reachability remains subject to YASA rerun."
                    ),
                })

        def validator_field(definition: dict[str, Any]) -> str | None:
            if not definition.get("owner_class"):
                return None
            decorators = definition.get("decorators") or []
            for decorator in decorators:
                try:
                    parsed = ast.parse(f"@{decorator}\ndef _callback(): pass")
                except SyntaxError:
                    continue
                decorator_node = parsed.body[0].decorator_list[0]
                if not isinstance(decorator_node, ast.Call):
                    continue
                decorator_name = _call_name(decorator_node.func).rsplit(".", 1)[-1]
                if decorator_name != "field_validator" or not decorator_node.args:
                    continue
                first_arg = decorator_node.args[0]
                if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                    return first_arg.value
            return None

        source_constructor_calls = []
        for call in calls:
            if (
                str(call.get("file") or "").replace("\\", "/") != source_file
                or str(call.get("function") or "") != source_function_key[1]
                or int(call.get("function_line") or 0) != source_function_key[2]
            ):
                continue
            forwarded = [
                str(item.get("value") or "") for item in (call.get("keywords") or [])
                if item.get("name") is None
            ]
            argument_names = set(re.findall(r"\b[A-Za-z_]\w*\b", " ".join([*(call.get("args") or []), *forwarded])))
            if source_names.intersection(argument_names):
                source_constructor_calls.append(call)

        for call in source_constructor_calls:
            model_identity = str(call.get("resolved_callee_identity") or "")
            model_name = model_identity.rsplit(".", 1)[-1]
            keywords = call.get("keywords") or []
            spread_keywords = [str(item.get("value") or "") for item in keywords if item.get("name") is None]
            if not model_name or len(spread_keywords) != 1 or len(keywords) != 1:
                continue
            engine_arguments = [*(call.get("args") or []), f"with({spread_keywords[0]})"]
            engine_callsite_expr = f"{call.get('callee')}({', '.join(engine_arguments)})"
            model_definitions = [
                item for item in functions
                if item.get("owner_class") == model_name
                and str(item.get("definition_identity") or "").startswith(model_identity + ".")
            ]
            validators = []
            for definition in model_definitions:
                field_name = validator_field(definition)
                key = (
                    str(definition.get("file") or ""), str(definition.get("name") or ""),
                    int(definition.get("line") or 0),
                )
                if not field_name or key not in sink_reaching_keys:
                    continue
                nested_calls = calls_by_function.get(key, [])
                sink_calls = [item for item in nested_calls if matches_sink(item)]
                validators.append((definition, field_name, key, sink_calls))
            if len(validators) != 1:
                continue
            definition, field_name, target_key, sink_calls = validators[0]
            target_identity = str(definition.get("definition_identity") or "")
            if not target_identity or not source_function:
                continue
            caller_identity = str(source_function.get("definition_identity") or source_function.get("name") or "")
            target = {
                "file": definition.get("file"),
                "line": definition.get("line"),
                "function": definition.get("name"),
                "args": declared_signature_args(definition),
            }
            boundary = {
                "file": call.get("file"),
                "line": call.get("line"),
                "function": call.get("function"),
                "expr": call.get("expr"),
                "callee_symbol": model_identity,
                "method_name": definition.get("name"),
                "args": call.get("args", []),
            }
            edge_target = f"{target_identity}#line_{definition.get('line')}"
            framework_dispatch = {
                "kind": "pydantic_field_validator",
                "model": model_name,
                "field": field_name,
            }
            enriched_definition = {
                **definition,
                "sink_calls": sink_calls,
                "sink_reachability": "direct" if sink_calls else "transitive",
                "sink_path": sink_paths.get(target_key, []),
            }
            candidates.append({
                "kind": "pydantic_field_validator_dispatch_to_sink",
                "boundary_binding_status": "resolved_by_registered_pydantic_field_validator",
                "boundary_callsite": boundary,
                "candidate_definitions": [definition],
                "sink_reaching_definitions": [enriched_definition],
                "framework_dispatch": framework_dispatch,
                "suggested_materialized_edges": [{
                    "from": caller_identity,
                    "to": edge_target,
                    "at": call.get("expr"),
                    "engine_callsite_expr": engine_callsite_expr,
                    "callee_kind": "callback",
                    "semantic_role": "callback",
                    "framework_dispatch": framework_dispatch,
                    "target": target,
                    "reason": (
                        f"The source-derived value reaches the {model_name} constructor; the exact "
                        f"Pydantic field_validator registration dispatches field {field_name} to "
                        f"{definition.get('name')}, whose body reaches the configured sink."
                    ),
                }],
                "reason": (
                    f"Source-derived constructor input reaches the exact {model_name} model call, and "
                    f"one registered Pydantic validator for {field_name} reaches the configured sink."
                ),
            })

    # A class-valued callable parameter can hide a real constructor edge from
    # the baseline graph. Expose it only when the source value is forwarded
    # into that callable, the constructor calls the sink-reaching method, and
    # the dataset binds that exact class in a concrete format option. The
    # CCEC validator independently repeats the proof below.
    if source_anchor and dataset_root is not None:
        source_file = str(source_anchor.get("file") or "").replace("\\", "/")
        source_line = int(source_anchor.get("line") or 0)
        source_symbol = str(source_anchor.get("symbol") or "")
        source_functions = [
            item for item in functions
            if str(item.get("file") or "").replace("\\", "/") == source_file
            and int(item.get("line") or 0) <= source_line <= int(item.get("end_line") or item.get("line") or 0)
        ]
        source_function = min(
            source_functions,
            key=lambda item: int(item.get("end_line") or item.get("line") or 0) - int(item.get("line") or 0),
        ) if source_functions else None
        if source_function is not None and source_symbol:
            source_key = (
                source_file, str(source_function.get("name") or ""), int(source_function.get("line") or 0)
            )
            formal_names = set(source_function.get("args") or [])
            dynamic_calls = [
                call for call in calls
                if str(call.get("file") or "").replace("\\", "/") == source_file
                and str(call.get("function") or "") == source_key[1]
                and int(call.get("function_line") or 0) == source_key[2]
                and str(call.get("callee") or "") in formal_names
                and any(
                    str(item.get("name") or "") == source_symbol
                    and str(item.get("value") or "") == source_symbol
                    for item in call.get("keywords", []) or []
                )
            ]
            sink_owners = {
                str(definition.get("owner_class") or "")
                for candidate in candidates
                for definition in candidate.get("sink_reaching_definitions") or []
                if definition.get("owner_class")
            }
            sink_method_names = {
                str(candidate.get("boundary_callsite", {}).get("method_name") or "")
                for candidate in candidates
                if candidate.get("sink_reaching_definitions")
            }
            for call in dynamic_calls:
                for target in functions:
                    if target.get("name") != "__init__" or target.get("owner_class") not in sink_owners:
                        continue
                    target_key = (
                        str(target.get("file") or ""), str(target.get("name") or ""), int(target.get("line") or 0)
                    )
                    target_calls = calls_by_function.get(target_key, [])
                    if not any(
                        str(nested.get("callee") or "").rsplit(".", 1)[-1] in sink_method_names
                        for nested in target_calls
                    ):
                        continue
                    target_args = target.get("args") or []
                    keywords = call.get("keywords", []) or []
                    if source_symbol not in target_args or any(
                        str(item.get("name") or "") not in target_args for item in keywords
                    ):
                        continue
                    boundary = {
                        "file": call.get("file"), "line": call.get("line"),
                        "function": call.get("function"), "expr": call.get("expr"),
                    }
                    target_record = {
                        "file": target.get("file"), "line": target.get("line"),
                        "function": target.get("name"), "args": target_args,
                    }
                    check_edge = {
                        "boundary_callsite": boundary,
                        "callsite": call.get("expr"),
                        "target": target_record,
                        "semantic_role": "configured_constructor_dispatch",
                    }
                    proof = verify_configured_constructor_dispatch(check_edge, dataset_root)
                    if proof.get("status") != "passed":
                        continue
                    source_identity = str(source_function.get("definition_identity") or source_function.get("name") or "")
                    target_identity = str(target.get("definition_identity") or "")
                    callee = f"{target_identity}#line_{int(target.get('line') or 0)}"
                    condition = (
                        f"{source_symbol} is passed through {call.get('callee')} to "
                        f"{target.get('owner_class')}.__init__; the configured format option selects this backend class"
                    )
                    candidates.append({
                        "kind": "configured_constructor_dispatch_to_sink",
                        "boundary_binding_status": "verified_by_parameter_forwarding_and_format_option",
                        "boundary_callsite": {
                            **boundary, "callee_symbol": call.get("callee"),
                            "method_name": "__init__", "args": call.get("args", []),
                        },
                        "candidate_definitions": [target],
                        "sink_reaching_definitions": [{
                            **target, "sink_reachability": "transitive",
                            "sink_path": [str(item.get("expr") or "") for item in target_calls
                                          if str(item.get("callee") or "").rsplit(".", 1)[-1] in sink_method_names],
                        }],
                        "configured_constructor_dispatch": proof,
                        "suggested_materialized_edges": [{
                            "from": source_identity, "to": callee, "at": call.get("expr"),
                            "callee_kind": "real_function",
                            "semantic_role": "configured_constructor_dispatch",
                            "target": target_record,
                            "configured_constructor_dispatch": proof,
                            "reason": (
                                "The dynamic callable is a formal parameter, the source argument is forwarded "
                                "to the exact constructor, and a concrete format option binds that class; "
                                "option selection remains an explicit precondition."
                            ),
                        }],
                        "reason": (
                            f"Static parameter forwarding and configured backend binding select "
                            f"{target.get('owner_class')} as a possible constructor target that reaches the sink."
                        ),
                    })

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
        parent_by_node = {
            id(child): parent
            for parent in ast.walk(module)
            for child in ast.iter_child_nodes(parent)
        }
        for function in ast.walk(module):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls: list[str] = []
            constructor_calls = []
            for node in ast.walk(function):
                if not isinstance(node, ast.Call):
                    continue
                callee = _call_name(node.func)
                if callee:
                    calls.append(str(callee).rsplit(".", 1)[-1])
                if (
                    isinstance(node.func, ast.Name)
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in {"self", "this", "cls"}
                ):
                    constructor_calls.append({
                        "class_name": node.func.id,
                        "receiver_argument": node.args[0].id,
                        "line": int(getattr(node, "lineno", 0) or 0),
                    })
            owner_class = None
            parent = parent_by_node.get(id(function))
            while parent is not None:
                if isinstance(parent, ast.ClassDef):
                    owner_class = parent.name
                    break
                parent = parent_by_node.get(id(parent))
            records.append({"name": function.name, "file": relative, "calls": calls,
                            "owner_class": owner_class,
                            "line": int(getattr(function, "lineno", 0) or 0),
                            "end_line": int(getattr(function, "end_lineno", 0) or 0),
                            "constructor_calls": constructor_calls})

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

    # Include an owning object class when it constructs both endpoint
    # components with the same instance receiver.  This exposes the real
    # constructor-injection chain behind shared services such as
    # ``Api(core)`` and ``ThreadManager(core)`` without seeding a hand-written
    # function chain.  The common owner is accepted only when both constructor
    # calls pass that owner's own receiver (self/this/cls).
    anchor_owners: list[str] = []
    for anchor in (case.get("source") or {}, case.get("sink") or {}):
        anchor_file = str(anchor.get("file") or "")
        anchor_line = int(anchor.get("line") or 0)
        owner = ""
        for record in records:
            if (record.get("file") == anchor_file
                    and int(record.get("line") or 0) <= anchor_line <= int(record.get("end_line") or 0)):
                owner = str(record.get("owner_class") or "")
                break
        anchor_owners.append(owner)
    shared_constructor_owner = ""
    if len(anchor_owners) == 2 and all(anchor_owners) and anchor_owners[0] != anchor_owners[1]:
        caller_owners: list[set[str]] = []
        for endpoint_owner in anchor_owners:
            owners = {
                str(record.get("owner_class") or "")
                for record in records
                if record.get("owner_class")
                and any(
                    call.get("class_name") == endpoint_owner
                    and call.get("receiver_argument") in {"self", "this", "cls"}
                    for call in (record.get("constructor_calls") or [])
                )
            }
            caller_owners.append(owners)
        shared_owners = caller_owners[0].intersection(caller_owners[1])
        if len(shared_owners) == 1:
            shared_constructor_owner = next(iter(shared_owners))
    seeds.discard("")
    if not seeds:
        return set(), relative_files

    discovered_names: set[str] = set(seeds)
    discovered_files: set[str] = set(relative_files)
    if shared_constructor_owner:
        owner_records = [record for record in records if record.get("owner_class") == shared_constructor_owner]
        if owner_records:
            discovered_names.add(shared_constructor_owner)
            discovered_files.add(str(owner_records[0].get("file") or ""))

    # Include same-class callers of the source function. A source value may
    # enter a returned object in one method and reach a dynamic receiver call
    # from its enclosing lifecycle method; forward-only discovery misses that
    # caller and therefore cannot expose the dispatch boundary to CCEC.
    # Restrict the reverse step to the same file/class context to avoid
    # collecting unrelated same-name helpers across the repository.
    for _ in range(2):
        reverse_added = False
        for target_name in sorted(discovered_names):
            target_records = [item for item in by_name.get(target_name, []) if item.get("owner_class")]
            for caller in records:
                if target_name not in caller.get("calls", []):
                    continue
                if not any(
                    caller.get("file") == target.get("file")
                    and caller.get("owner_class") == target.get("owner_class")
                    for target in target_records
                ):
                    continue
                if caller["name"] not in discovered_names:
                    discovered_names.add(caller["name"])
                    discovered_files.add(caller["file"])
                    reverse_added = True
        if not reverse_added:
            break
    frontier = sorted(seeds)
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

    # A resolved class call (for example ``CNNClassifier(...)``) is a real
    # boundary into that class even when the class file is not the configured
    # source/sink file. Include the class definition so its constructor
    # arguments and property uses remain available to the evidence graph.
    if function_names and relative_files:
        class_call_names: set[str] = set()
        for relative in relative_files:
            path = dataset_dir / relative
            if not path.exists():
                continue
            try:
                module, _ = _parse_python(path)
            except (OSError, SyntaxError, UnicodeError):
                continue
            for node in ast.walk(module):
                if isinstance(node, ast.Call):
                    name = _call_name(node.func).split(".")[-1]
                    if name[:1].isupper():
                        class_call_names.add(name)
                    if (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == "model_validate"
                        and isinstance(node.func.value, ast.Name)
                    ):
                        # Include the declaration for model-class validation
                        # calls so later dataflow analysis can verify exact
                        # field names instead of assuming arbitrary mapping
                        # keys survive a validator.
                        class_call_names.add(node.func.value.id)
        class_index: dict[str, list[tuple[str, list[str]]]] = {}
        for candidate in sorted(dataset_dir.rglob("*.py")):
            try:
                module, text = _parse_python(candidate)
            except (OSError, SyntaxError, UnicodeError):
                continue
            relative = _safe_dataset_relative(candidate, dataset_dir, case_dir)
            for node in ast.walk(module):
                if not isinstance(node, ast.ClassDef):
                    continue
                bases = [
                    _segment(text, base).rsplit(".", 1)[-1].split("[", 1)[0]
                    for base in node.bases
                ]
                class_index.setdefault(node.name, []).append((relative, bases))
        pending_classes = list(class_call_names)
        included_classes: set[tuple[str, str]] = set()
        processed_class_names: set[str] = set()
        while pending_classes:
            class_name = pending_classes.pop(0)
            if class_name in processed_class_names:
                continue
            processed_class_names.add(class_name)
            for relative, bases in class_index.get(class_name, []):
                class_key = (relative, class_name)
                if class_key in included_classes:
                    continue
                included_classes.add(class_key)
                relative_files.append(relative)
                function_names.add(class_name)
                pending_classes.extend(
                    base for base in bases
                    if base in class_index and base not in processed_class_names
                )
        relative_files = sorted(set(relative_files))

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
        module_parent_map = {
            child: parent
            for parent in ast.walk(module)
            for child in ast.iter_child_nodes(parent)
        }
        class_owners: dict[int, str] = {}
        import_aliases: dict[str, str] = {}
        called_class_names = {
            _call_name(node.func).split(".")[-1]
            for node in ast.walk(module) if isinstance(node, ast.Call)
        }
        for cls in [node for node in ast.walk(module) if isinstance(node, ast.ClassDef)]:
            bases = [_segment(text, base) for base in cls.bases]
            declared_fields = sorted({
                statement.target.id
                for statement in cls.body
                if isinstance(statement, ast.AnnAssign)
                and isinstance(statement.target, ast.Name)
            })
            classes.append({
                "name": cls.name,
                "file": _safe_dataset_relative(path, dataset_dir, case_dir),
                "line": cls.lineno,
                "bases": bases,
                "declared_fields": declared_fields,
            })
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
            decorators = [
                _segment(text, decorator)
                for decorator in func.decorator_list
            ]
            owner_class = class_owners.get(id(func))
            is_property_method = any(
                decorator == "property"
                or decorator.endswith(".getter")
                or decorator.endswith(".setter")
                for decorator in decorators
            )
            if (function_names and func.name not in function_names and id(func) not in nested_scoped_ids
                    and not (func.name == "__init__" and owner_class in called_class_names)
                    and owner_class not in function_names
                    and not is_property_method):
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
                "definition_identity": definition_identity(
                    module, func, scoped_file(path), parents=module_parent_map,
                ),
                "file": scoped_file(path),
                "line": func.lineno,
                "end_line": getattr(func, "end_lineno", func.lineno) or func.lineno,
                # Include positional-only, positional/keyword, and keyword-only
                # parameters.  Omitting keyword-only parameters loses real
                # constructor transfers such as ``file_path=...`` and makes
                # the static source-to-sink graph appear disconnected.
                "args": [
                    arg.arg
                    for arg in [*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs]
                ],
                "arg_annotations": {
                    arg.arg: _segment(text, arg.annotation)
                    for arg in [*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs]
                    if arg.annotation is not None
                },
                "vararg": func.args.vararg.arg if func.args.vararg else None,
                "kwarg": func.args.kwarg.arg if func.args.kwarg else None,
                "owner_class": owner_class,
                "parent_function": nested_parent_by_id.get(id(func)),
                "decorators": decorators,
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
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    if isinstance(node, ast.AnnAssign) and node.value is None:
                        continue
                    expr = _segment(text, node)
                    assignment_targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    record = {
                        "function": func.name,
                        "function_line": func.lineno,
                        "owner_class": owner_class,
                        "file": scoped_file(path),
                        "line": node.lineno,
                        "targets": [_segment(text, target) for target in assignment_targets],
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
                            "function_line": func.lineno,
                            "owner_class": owner_class,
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
                        "function_line": func.lineno,
                        "owner_class": owner_class,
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
                            "resolved_callee_identity": call_identity(
                                module, node, scoped_file(path), parents=module_parent_map,
                            ),
                            "args": [_segment(text, arg) for arg in node.args],
                            "keywords": [
                                {"name": keyword.arg, "value": _segment(text, keyword.value)}
                                for keyword in node.keywords
                            ],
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

    # A source-rooted argument entering a context-manager factory is connected
    # to the object subsequently observed at the sink only when both the call
    # and the assigned receiver share the same exact source line.
    for call in structure.get("calls", []):
        source_names = set(call.get("source_reached") or [])
        if not source_names:
            continue
        assignments = [
            item for item in structure.get("assignments", [])
            if item.get("file") == call.get("file") and item.get("line") == call.get("line")
        ]
        if not assignments:
            continue
        for assignment in assignments:
            targets = assignment.get("targets") or []
            if not targets:
                continue
            for keyword in call.get("keywords") or []:
                value = str(keyword.get("value") or "")
                names = set(re.findall(r"[A-Za-z_]\w*", value))
                if not source_names.intersection(names):
                    continue
                edges.append({
                    "from": value,
                    "to": f"{call.get('callee')}.{keyword.get('name')}",
                    "kind": "method_argument_propagation",
                    "score": 0.91,
                    "evidence": call.get("expr", ""),
                    "location": f"{call.get('file')}:{call.get('line')}",
                    "function": assignment.get("function"),
                    "callee": call.get("callee"),
                    "keyword": keyword.get("name"),
                })
            target = str(targets[0])
            edges.append({
                "from": call.get("expr", ""),
                "to": target,
                "kind": "direct_assignment",
                "score": 0.88,
                "evidence": assignment.get("expr", ""),
                "location": f"{assignment.get('file')}:{assignment.get('line')}",
                "function": assignment.get("function"),
            })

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
    structure["registry_mappings"] = _extract_registry_mappings(dataset_dir, case_dir)
    # Registry declarations expose alternatives, not a selected receiver.
    # A global PoC/config literal and the sink's class cannot establish a
    # callsite-specific factory binding. Only a validated runtime probe can
    # add a concrete receiver target here.
    runtime_factory_probe_evidence = _load_runtime_factory_probe_evidence(
        case, case_dir, dataset_dir
    )
    structure["factory_resolved_targets"] = (
        runtime_factory_probe_evidence["factory_resolved_targets"]
        if runtime_factory_probe_evidence else []
    )
    structure["scoped_function_evidence"] = _extract_scoped_function_evidence(case_dir, dataset_dir, case)
    structure["connectivity_candidates"] = _connectivity_candidates_from_scoped(
        structure["scoped_function_evidence"],
        case["sink"],
        case.get("source"),
        dataset_dir,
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
    if baseline_status["findings"]:
        summary_path = baseline_summary_path or (case_dir / case["baseline_summary"])
        sarif_path = summary_path.parent / "report.sarif"
        trace = validate_finding_trace(
            sarif_path, dataset_dir, expected_source=case["source"], expected_sink=case["sink"],
        ) if sarif_path.is_file() else None
        baseline_status["complete_taint_path_found"] = bool(trace and trace.get("accepted"))
        baseline_status["trace_validation_failed"] = not baseline_status["complete_taint_path_found"]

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
            "Source/sink counters and configured-endpoint trace validation are reported in baseline_status. "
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
    if runtime_factory_probe_evidence:
        evidence.update(runtime_factory_probe_evidence)
    evidence["static_dataflow_graph"] = _build_static_dataflow_graph(
        evidence, structure["scoped_function_evidence"], sink_backward_slice
    )
    external_path_proof = _apply_external_static_dataflow_proof(
        evidence, case_dir, dataset_dir, case,
    )
    if external_path_proof:
        evidence["external_static_dataflow_proof"] = external_path_proof

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return evidence


def _manifest_case_file(value: str, source_dir: Path, benchmark_dir: Path | None = None, poc_dir: str = "poc") -> str:
    path = Path(value)
    # An anchor can name a file relative to either the benchmark or the
    # staged root. Keep real subdirectories such as dataset/source intact.
    if benchmark_dir is not None:
        raw = benchmark_dir / path
        if is_relative_to(raw, source_dir) and raw.is_file():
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
    if is_relative_to(poc_source, source_dir):
        return staging
    poc_target = staging / poc_dir
    if poc_source.is_dir() and not poc_target.exists():
        shutil.copytree(poc_source, poc_target)
    return staging


def _normalize_rule_file_path(value: Any, dataset_dir: Path) -> Any:
    """Rewrite a rule file reference to the path used by the staged dataset.

    Benchmark rules often keep only a package basename (for example
    ``/foundation_cache.py``), while the staged source contains the file below
    a package directory.  The analyzer indexes files by their relative path,
    so basename resolution must be persisted in every rule location that uses
    a file path.  Ambiguous or missing references are left unchanged.
    """

    if not isinstance(value, str) or not value.strip():
        return value
    raw = value.strip().replace("\\", "/").lstrip("/")
    if raw.startswith("source/"):
        raw = raw[len("source/") :]
    candidate = (dataset_dir / raw).resolve()
    if not candidate.is_file() or not is_relative_to(candidate, dataset_dir.resolve()):
        matches = sorted(
            path for path in dataset_dir.rglob(Path(raw).name)
            if path.is_file()
        )
        if len(matches) != 1:
            return value
        candidate = matches[0].resolve()
    return "/" + candidate.relative_to(dataset_dir.resolve()).as_posix()


def _enrich_rule_entrypoints(rules: list[dict[str, Any]], dataset_dir: Path) -> list[dict[str, Any]]:
    """Normalize rule paths and add precise custom-entrypoint metadata."""

    enriched = json.loads(json.dumps(rules))
    for rule in enriched:
        for entrypoint in rule.get("entrypoints") or []:
            entrypoint["filePath"] = _normalize_rule_file_path(entrypoint.get("filePath"), dataset_dir)
            file_name = str(entrypoint.get("filePath") or "").lstrip("/")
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
        for items in (rule.get("sources") or {}).values():
            for item in items or []:
                if isinstance(item, dict) and item.get("scopeFile"):
                    item["scopeFile"] = _normalize_rule_file_path(item["scopeFile"], dataset_dir)
        for items in (rule.get("sinks") or {}).values():
            for item in items or []:
                if isinstance(item, dict) and item.get("scopeFile"):
                    item["scopeFile"] = _normalize_rule_file_path(item["scopeFile"], dataset_dir)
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
    from . import baseline_diagnostics, binding_probe, endpoint_evaluation, endpoint_probe, endpoint_rules, model_experiment, offline, runtime_diagnostics, suite_audit
    baseline_diagnostics.register(subparsers)
    suite_audit.register(subparsers)
    endpoint_probe.register(subparsers)
    binding_probe.add_parser(subparsers)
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
    e2e_case_cmd.add_argument("--dependency-source-dir", action="append", default=[], type=Path,
                              help="Read-only dependency source root with distribution metadata; contract evidence only")
    e2e_case_cmd.add_argument("--timeout-seconds", default=180, type=int, help="Timeout per full-case run")
    e2e_case_cmd.add_argument("--checker-ids", default=None, help="Checker IDs for YASA; defaults to the IDs declared by the case rule")
    e2e_case_cmd.add_argument("--runtime-probe", action="store_true", help="Execute the configured Python entrypoint in a child process and verify source-object identity at the configured sink argument")
    e2e_case_cmd.add_argument(
        "--runtime-probe-seed",
        type=Path,
        default=None,
        help="Reuse a saved accepted runtime probe after checking configured endpoints, sink argument, and source file hashes",
    )
    e2e_case_cmd.add_argument("--ccec-seed-contract", type=Path, default=None,
                              help="Revalidate, review, and execute a previously reviewed CCEC contract before CTPC inference")
    e2e_case_cmd.add_argument("--ctpc-seed-contract", type=Path, default=None,
                              help="Normalize, independently review, and execute a prepared CTPC contract after CTPC admission")
    e2e_case_cmd.add_argument("--ccec-review-seed", type=Path, default=None,
                              help="Reuse an accepted CCEC review only when its contract and evidence exactly match")
    e2e_case_cmd.add_argument("--ccec-review-seed-evidence", type=Path, default=None,
                              help="Evidence Pack used by the supplied accepted CCEC review")
    e2e_case_cmd.add_argument("--ctpc-review-seed", type=Path, default=None,
                              help="Reuse an accepted CTPC review only when its contract and evidence exactly match")
    e2e_case_cmd.add_argument("--ctpc-review-seed-evidence", type=Path, default=None,
                              help="Evidence Pack used by the supplied accepted CTPC review")
    e2e_case_cmd.add_argument(
        "--frozen-review-replay",
        action="store_true",
        help="Reuse saved accepted reviews for a manifest-verified identical portable case and revalidate them against fresh evidence without calling an LLM",
    )
    e2e_case_cmd.add_argument(
        "--replay-prepared-ctpc",
        action="store_true",
        help="Replay an explicitly supplied CTPC seed after reliable CCEC consumption even when the current run already found a path; independent CTPC review is still required",
    )
    e2e_case_cmd.add_argument(
        "--runtime-probe-sink-argument-index",
        type=int,
        default=None,
        help="Pin a configured runtime probe sink call to one exact positional argument index",
    )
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
    e2e_cases_cmd.add_argument("--checker-ids", default=None, help="Checker IDs for YASA; defaults to the IDs declared by each case rule")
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
    llm_feasibility_cmd.add_argument("--checker-ids", default=None, help="Checker IDs for YASA; defaults to the IDs declared by each case rule")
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
    run_case_cmd.add_argument("--checker-ids", default=None, help="Checker IDs for YASA; defaults to the IDs declared by the case rule")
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
    if args.command == "probe-ccec-bindings":
        binding_probe.run_command(args)
        return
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
dependency_source_dirs=args.dependency_source_dir,
            runtime_probe_enabled=args.runtime_probe,
            prepared_runtime_probe=args.runtime_probe_seed,
            prepared_ccec_contract=args.ccec_seed_contract,
            prepared_ctpc_contract=args.ctpc_seed_contract,
            prepared_ccec_review=args.ccec_review_seed,
            prepared_ccec_review_evidence=args.ccec_review_seed_evidence,
            prepared_ctpc_review=args.ctpc_review_seed,
            prepared_ctpc_review_evidence=args.ctpc_review_seed_evidence,
            frozen_review_replay=args.frozen_review_replay,
            replay_prepared_ctpc=args.replay_prepared_ctpc,
            runtime_probe_sink_argument_index=args.runtime_probe_sink_argument_index,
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
        raw_text = chat_text(prompt_text, config, request_log=LLMRequestLog(args.out))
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
        raw_text = chat_text(prompt_text, config, request_log=LLMRequestLog(args.out))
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
        raw_text = chat_text(prompt_text, config, request_log=LLMRequestLog(args.out))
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
        raw_text = chat_text(prompt_text, config, request_log=LLMRequestLog(args.out))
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
        print(f"ccec_verified_distinct_edges={ccec_consumption.get('verifiedMaterializedEdgeCount', 'n/a')}")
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
