"""Validation helpers for CTPC candidates."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from .path_compat import ast_unparse


REQUIRED_SAMPLES = {
    "must-flow": "finding",
    "must-not-flow": "no_finding",
    "must-kill": "no_finding",
}


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _segment(text: str, node: ast.AST) -> str:
    return ast.get_source_segment(text, node) or node.__class__.__name__


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return f"{_name(node.func)}(...)"
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


def _names_in(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _iter_assignments(module: ast.Module) -> list[ast.Assign]:
    return [node for node in ast.walk(module) if isinstance(node, ast.Assign)]


def _assigned_name(stmt: ast.Assign) -> str | None:
    if len(stmt.targets) != 1:
        return None
    target = stmt.targets[0]
    if isinstance(target, ast.Name):
        return target.id
    return None


def _is_source_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and (_name(node.func) == "source" or _name(node.func).endswith("_source"))


def _has_sink_call(module: ast.Module) -> bool:
    for node in ast.walk(module):
        if isinstance(node, ast.Call) and (
            _name(node.func) in {
                "sink",
                "open",
                "_query",
                "self._query",
                # CTPC validation samples may use the concrete sink named by
                # the contract rather than the generic ``sink`` stub.
                "pickle.loads",
                "yaml.load",
                "yaml.unsafe_load",
                "marshal.loads",
            }
            or _name(node.func).endswith(".execute")
        ):
            return True
    return False


def _has_key_whitelist_return(module: ast.Module, tainted_names: set[str]) -> bool:
    for node in ast.walk(module):
        if not isinstance(node, ast.If):
            continue
        if not tainted_names.intersection(_names_in(node.test)):
            continue
        has_return = any(isinstance(stmt, ast.Return) for stmt in node.body)
        has_literal_set = any(isinstance(child, (ast.Set, ast.Tuple, ast.List)) for child in ast.walk(node.test))
        resets_tainted = any(
            isinstance(stmt, ast.Assign)
            and tainted_names.intersection(_names_in(stmt.targets[0]))
            and isinstance(stmt.value, (ast.Constant, getattr(ast, "Str", ast.Constant)))
            for stmt in node.body
            if isinstance(stmt, ast.Assign) and stmt.targets
        )
        if has_literal_set and (has_return or resets_tainted):
            return True
    return False


def _has_filesystem_kill_guard(module: ast.Module, tainted_names: set[str]) -> bool:
    for node in ast.walk(module):
        if not isinstance(node, ast.If):
            continue
        if not tainted_names.intersection(_names_in(node.test)):
            continue
        test_text = ast_unparse(node.test) if hasattr(ast, "unparse") else ""
        rejects_path_traversal = ".." in test_text or "basename" in test_text or "normpath" in test_text
        has_return = any(isinstance(stmt, (ast.Return, ast.Raise)) for stmt in node.body)
        if rejects_path_traversal and has_return:
            return True
    for node in ast.walk(module):
        if not isinstance(node, ast.Call):
            continue
        call_name = _name(node.func)
        if not (call_name.endswith("save") or call_name.endswith("write")):
            continue
        for keyword in node.keywords:
            if keyword.arg == "keep_filename" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                return True
    return False


def _has_semantic_kill_guard(module: ast.Module) -> bool:
    """Recognize callback-local validators that reject unsafe values."""
    for node in ast.walk(module):
        if not isinstance(node, ast.If):
            continue
        test_text = ast_unparse(node.test) if hasattr(ast, "unparse") else ""
        lowered = test_text.lower() + " " + " ".join(_name(child).lower() for child in ast.walk(node.test) if isinstance(child, ast.Call))
        suspicious_literal_guard = any(
            isinstance(child, ast.Constant) and child.value in {"'", '"', ";", "..", "\\x00"}
            for child in ast.walk(node.test)
        )
        if not suspicious_literal_guard and not any(token in lowered for token in ("safe", "valid", "allowed", "sanitize", "whitelist", "isidentifier", "isalnum", "isdigit", "isinstance")):
            continue
        if any(isinstance(stmt, (ast.Continue, ast.Return, ast.Raise, ast.Assign)) for stmt in node.body):
            return True
    return False


def _propagate_call_arguments(module: ast.Module, tainted_names: set[str]) -> dict[str, set[str]]:
    """Propagate taint through the small wrapper calls used by CTPC samples.

    Validation programs intentionally keep the source-to-sink path tiny.  A
    source value is commonly passed to ``Wrapper.deserialize(value)`` and the
    wrapper then calls the concrete sink with its parameter.  The old
    validator only recognized assignments in the caller, so it treated the
    concrete sink argument as untainted and rejected valid CTPC contracts.
    This bounded fix follows observed positional arguments into matching local
    function parameters; it does not infer new benchmark edges.
    """
    functions = {
        node.name: node
        for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    tainted_params: dict[str, set[str]] = {name: set() for name in functions}
    changed = True
    while changed:
        changed = False
        for call in (node for node in ast.walk(module) if isinstance(node, ast.Call)):
            method_name = _name(call.func).split(".")[-1]
            target = functions.get(method_name)
            if target is None:
                continue
            positional = list(target.args.posonlyargs) + list(target.args.args)
            # Attribute calls (``wrapper.deserialize(x)``) supply ``self``
            # implicitly, so the first declared parameter is not matched to
            # the first explicit argument.
            if isinstance(call.func, ast.Attribute) and positional and positional[0].arg in {"self", "cls"}:
                positional = positional[1:]
            for index, argument in enumerate(call.args):
                if index >= len(positional) or not _names_in(argument).intersection(tainted_names):
                    continue
                tainted_params.setdefault(target.name, set()).add(positional[index].arg)
                if positional[index].arg not in tainted_names:
                    tainted_names.add(positional[index].arg)
                    changed = True
    return tainted_params


def analyze_validation_code(path: Path) -> dict[str, Any]:
    """Extract the small structural facts used by the prototype validator."""

    text = path.read_text(encoding="utf-8")
    try:
        module = ast.parse(text)
    except SyntaxError as exc:
        return {
            "path": str(path),
            "syntax_ok": False,
            "syntax_error": f"{exc.msg} at line {exc.lineno}",
            "features": {},
            "predicted": "invalid",
            "evidence": [],
        }

    tainted_names: set[str] = set()
    dict_vars_with_tainted_key: set[str] = set()
    dict_vars_with_tainted_value: set[str] = set()
    escaped_vars_preserving_keys: set[str] = set()
    formatted_query_vars: set[str] = set()
    sanitized_names: set[str] = set()
    filesystem_path_vars: set[str] = set()
    filesystem_features = {
        "constructor_keyword_capture": False,
        "file_name_split": False,
        "file_attrs_assigned": False,
        "fname_from_file_attrs": False,
        "path_join_with_fname": False,
        "open_path": False,
    }
    evidence: list[dict[str, Any]] = []

    for stmt in _iter_assignments(module):
        target = _assigned_name(stmt)
        if target and _is_source_call(stmt.value):
            tainted_names.add(target)
            evidence.append({"kind": "source_assignment", "line": stmt.lineno, "expr": _segment(text, stmt)})

    # Follow source values through the local wrapper used by the validation
    # samples (for example ``w.deserialize(payload)`` -> ``data``).
    tainted_params = _propagate_call_arguments(module, tainted_names)

    # Seed tainted-key dictionaries before the second pass. ``ast.walk`` does
    # not guarantee source order, so discovering ``args = {key: ...}`` only
    # while iterating the mixed assignment list can make a later dict
    # comprehension appear uncovered even though the source structure is
    # present. This pass uses the already-known source names and makes the
    # structural validator order-independent.
    for stmt in _iter_assignments(module):
        target = _assigned_name(stmt)
        if not target or not isinstance(stmt.value, ast.Dict):
            continue
        key_names = {
            name
            for key in stmt.value.keys
            if key is not None
            for name in _names_in(key)
        }
        if tainted_names.intersection(key_names):
            dict_vars_with_tainted_key.add(target)

    for stmt in _iter_assignments(module):
        target = _assigned_name(stmt)
        if not target:
            continue

        if _is_source_call(stmt.value):
            continue

        if isinstance(stmt.value, ast.Dict):
            key_names = set()
            value_names = set()
            for key in stmt.value.keys:
                if key is not None:
                    key_names.update(_names_in(key))
            for value in stmt.value.values:
                value_names.update(_names_in(value))
            if tainted_names.intersection(key_names):
                dict_vars_with_tainted_key.add(target)
                evidence.append({"kind": "tainted_dict_key", "line": stmt.lineno, "expr": _segment(text, stmt)})
            if tainted_names.intersection(value_names):
                dict_vars_with_tainted_value.add(target)
                evidence.append({"kind": "tainted_dict_value", "line": stmt.lineno, "expr": _segment(text, stmt)})
            continue

        value_names = _names_in(stmt.value)
        if isinstance(stmt.value, ast.Call):
            call_name = _name(stmt.value.func).lower()
            if any(token in call_name for token in ("sanitize", "escape", "basename", "normpath", "coerce", "int")) and tainted_names.intersection(value_names):
                sanitized_names.add(target)
                evidence.append({"kind": "sanitizer_kill", "line": stmt.lineno, "expr": _segment(text, stmt)})
                continue
        if tainted_names.intersection(value_names) or filesystem_path_vars.intersection(value_names):
            if isinstance(stmt.value, ast.Call):
                call_name = _name(stmt.value.func)
                keyword_names = {
                    keyword.arg: _names_in(keyword.value)
                    for keyword in stmt.value.keywords
                    if keyword.arg is not None
                }
                if "join" in call_name or "path" in target.lower():
                    filesystem_path_vars.add(target)
                    evidence.append({"kind": "filesystem_path_assignment", "line": stmt.lineno, "expr": _segment(text, stmt)})
                    continue
                if any(tainted_names.intersection(names) for names in keyword_names.values()):
                    filesystem_path_vars.add(target)
                    evidence.append({"kind": "constructor_keyword_capture", "line": stmt.lineno, "expr": _segment(text, stmt)})
                    continue
            if isinstance(stmt.value, ast.BinOp) or "path" in target.lower() or "fname" in target.lower():
                filesystem_path_vars.add(target)
                evidence.append({"kind": "filesystem_direct_assignment", "line": stmt.lineno, "expr": _segment(text, stmt)})
                continue

        if isinstance(stmt.value, ast.DictComp):
            generators = stmt.value.generators
            iter_exprs = [_segment(text, generator.iter) for generator in generators]
            source_dicts = {_name(generator.iter.func.value) for generator in generators if isinstance(generator.iter, ast.Call)}
            key_names = _names_in(stmt.value.key)
            if source_dicts.intersection(dict_vars_with_tainted_key) and key_names:
                escaped_vars_preserving_keys.add(target)
                evidence.append({"kind": "dict_comprehension_key_preserved", "line": stmt.lineno, "expr": _segment(text, stmt)})
            if iter_exprs:
                evidence.append({"kind": "dict_comprehension", "line": stmt.lineno, "expr": _segment(text, stmt)})
            continue

        if isinstance(stmt.value, ast.JoinedStr):
            if tainted_names.intersection(value_names):
                formatted_query_vars.add(target)
                evidence.append({"kind": "fstring_query", "line": stmt.lineno, "expr": _segment(text, stmt)})

        if isinstance(stmt.value, ast.BinOp) and isinstance(stmt.value.op, ast.Mod):
            rhs_names = _names_in(stmt.value.right)
            if rhs_names.intersection(escaped_vars_preserving_keys) or rhs_names.intersection(dict_vars_with_tainted_key):
                formatted_query_vars.add(target)
                evidence.append({"kind": "percent_format_mapping_key", "line": stmt.lineno, "expr": _segment(text, stmt)})

    # Key-preserving comprehensions are commonly returned directly from a
    # helper (``return {key: ... for key, val in args.items()}``) rather than
    # assigned to a local variable. Inspect all DictComp nodes so the static
    # validator covers that form as well.
    for node in ast.walk(module):
        if not isinstance(node, ast.DictComp):
            continue
        source_dicts = {
            _name(generator.iter.func.value)
            for generator in node.generators
            if isinstance(generator.iter, ast.Call)
            and isinstance(generator.iter.func, ast.Attribute)
        }
        if source_dicts.intersection(dict_vars_with_tainted_key) and _names_in(node.key):
            escaped_vars_preserving_keys.add("<returned_dict_comprehension>")
            evidence.append({
                "kind": "dict_comprehension_key_preserved",
                "line": node.lineno,
                "expr": _segment(text, node),
            })

    for node in ast.walk(module):
        if isinstance(node, ast.Call):
            call_name = _name(node.func)
            keyword_names = {
                keyword.arg: _names_in(keyword.value)
                for keyword in node.keywords
                if keyword.arg is not None
            }
            if tainted_names.intersection(keyword_names.get("file_name", set())):
                filesystem_features["constructor_keyword_capture"] = True
                evidence.append({"kind": "constructor_keyword_capture", "line": node.lineno, "expr": _segment(text, node)})
            if call_name.endswith("splitext") and node.args and "file_name" in _names_in(node.args[0]):
                filesystem_features["file_name_split"] = True
                evidence.append({"kind": "file_name_split", "line": node.lineno, "expr": _segment(text, node)})
            if call_name.endswith("join") and node.args and any("fname" in _names_in(arg) for arg in node.args):
                filesystem_features["path_join_with_fname"] = True
                filesystem_path_vars.add("path")
                evidence.append({"kind": "path_join_keep_filename", "line": node.lineno, "expr": _segment(text, node)})
            if call_name == "open" and node.args and "path" in _names_in(node.args[0]):
                filesystem_features["open_path"] = True
                evidence.append({"kind": "filesystem_sink_argument", "line": node.lineno, "expr": _segment(text, node)})
        if isinstance(node, ast.Assign):
            expr = _segment(text, node)
            if "self._file_base" in expr or "self._ext" in expr:
                filesystem_features["file_attrs_assigned"] = True
                evidence.append({"kind": "file_attrs_assigned", "line": node.lineno, "expr": expr})
            if "fname" in expr and ("self._file_base" in expr or "self._ext" in expr):
                filesystem_features["fname_from_file_attrs"] = True
                filesystem_path_vars.add("fname")
                evidence.append({"kind": "fname_from_file_attrs", "line": node.lineno, "expr": expr})

    kill_guard = _has_key_whitelist_return(module, tainted_names) or _has_filesystem_kill_guard(module, tainted_names) or _has_semantic_kill_guard(module)
    sink_hit = _has_sink_call(module)
    tainted_sink_args = False
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(module):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    def enclosing_function(node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        current = parents.get(node)
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return current
            current = parents.get(current)
        return None

    for node in ast.walk(module):
        if not isinstance(node, ast.Call):
            continue
        call_name = _name(node.func)
        if call_name not in {
            "sink", "open", "_query", "self._query", "pickle.loads",
            "yaml.load", "yaml.unsafe_load", "marshal.loads",
        } and not call_name.endswith(".execute"):
            continue
        owner = enclosing_function(node)
        if owner is not None:
            # Function-local parameters shadow same-named caller variables.
            # Only mark the sink argument tainted when the corresponding
            # wrapper invocation carried a tainted value into that parameter.
            local_params = tainted_params.get(owner.name, set())
            owner_args = {arg.arg for arg in owner.args.args}
            local_names = set().union(*(_names_in(arg) for arg in node.args))
            local_tainted = local_names.intersection(local_params)
            caller_tainted = local_names.intersection(tainted_names - owner_args)
            tainted_sink_args = tainted_sink_args or bool(local_tainted or caller_tainted)
        elif any(_names_in(arg).intersection(tainted_names) for arg in node.args):
            tainted_sink_args = True
    filesystem_sink_hit = False
    for node in ast.walk(module):
        if not isinstance(node, ast.Call):
            continue
        call_name = _name(node.func)
        if call_name not in {"sink", "open", "_query", "self._query"} and not call_name.endswith(".execute"):
            continue
        arg_names = set()
        for arg in node.args:
            arg_names.update(_names_in(arg))
        filesystem_sink_hit = bool(filesystem_path_vars.intersection(arg_names) or tainted_names.intersection(arg_names))
        if call_name.endswith(".execute") and any(isinstance(arg, ast.JoinedStr) for arg in node.args):
            if any(
                _assigned_name(stmt) not in sanitized_names
                and tainted_names.intersection(_names_in(stmt.value))
                for stmt in _iter_assignments(module)
            ):
                formatted_query_vars.add("<execute-fstring>")
        if call_name.endswith(".execute") and dict_vars_with_tainted_key:
            formatted_query_vars.add("<execute-dict-key>")
    filesystem_chain_hit = all(filesystem_features.values())
    filesystem_risk_hit = filesystem_features["constructor_keyword_capture"] and (
        filesystem_sink_hit or filesystem_chain_hit
    )
    finding = bool(
        ((formatted_query_vars and sink_hit) or filesystem_risk_hit or tainted_sink_args)
        and not kill_guard
    )

    features = {
        "source_hit": bool(tainted_names),
        "sink_hit": sink_hit,
        "tainted_sink_args": tainted_sink_args,
        "tainted_names": sorted(tainted_names),
        "dict_vars_with_tainted_key": sorted(dict_vars_with_tainted_key),
        "dict_vars_with_tainted_value": sorted(dict_vars_with_tainted_value),
        "escaped_vars_preserving_keys": sorted(escaped_vars_preserving_keys),
        "formatted_query_vars": sorted(formatted_query_vars),
        "filesystem_path_vars": sorted(filesystem_path_vars),
        "filesystem_sink_hit": filesystem_sink_hit,
        "filesystem_features": filesystem_features,
        "kill_guard": kill_guard,
    }

    return {
        "path": str(path),
        "syntax_ok": True,
        "features": features,
        "predicted": "finding" if finding else "no_finding",
        "evidence": evidence,
    }


def _contract_sample_flow(path: Path, ctpc: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Simulate only explicitly declared CTPC assignment and call edges."""
    text = path.read_text(encoding="utf-8")
    try:
        module = ast.parse(text)
    except SyntaxError:
        return {"available": False, "finding": False, "covered_edges": [], "tainted_names": []}
    source = evidence.get("source") or {}
    sink = evidence.get("sink") or {}
    source_symbol = str(source.get("symbol") or "")
    sink_callee = str(sink.get("callee") or "")
    sink_argument = str(sink.get("argument") or "")
    if not source_symbol or not sink_callee:
        return {"available": False, "finding": False, "covered_edges": [], "tainted_names": []}

    def call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def callee_matches(actual: str, expected: str) -> bool:
        return actual == expected or actual.endswith("." + expected) or expected.endswith("." + actual)

    tainted = {source_symbol} if any(isinstance(n, ast.Name) and n.id == source_symbol for n in ast.walk(module)) else set()
    covered: set[str] = set()
    edges = ctpc.get("propagation_edges") or []
    statements = sorted((n for n in ast.walk(module) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.With, ast.AsyncWith))),
                        key=lambda node: node.lineno)
    # Iterate to a fixed point to handle short local assignment chains.
    for _ in range(max(1, len(edges) + 1)):
        changed = False
        for stmt in statements:
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                value = stmt.items[0].context_expr if stmt.items else None
                targets = [item.optional_vars for item in stmt.items if item.optional_vars is not None]
            else:
                value = stmt.value
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            target_names = set().union(*(_names_in(target) for target in targets))
            value_names = _names_in(value)
            value_text = _segment(text, value)
            for edge in edges:
                pattern = edge.get("pattern") or {}
                kind = str(pattern.get("kind") or "")
                event = str(edge.get("event") or "")
                source_expr = str((edge.get("from") or {}).get("expr") or "")
                dest_expr = str((edge.get("to") or {}).get("access_path") or (edge.get("to") or {}).get("expr") or "")
                if kind == "method_argument_propagation" and event == "function_call" and isinstance(value, ast.Call):
                    expected_callee = str(pattern.get("callee") or "")
                    actual_callee = call_name(value.func)
                    if not expected_callee or not callee_matches(actual_callee, expected_callee):
                        continue
                    selected = []
                    keyword_name = pattern.get("keyword")
                    if keyword_name:
                        selected = [kw.value for kw in value.keywords if kw.arg == keyword_name]
                    elif isinstance(pattern.get("argument_index"), int) and pattern["argument_index"] < len(value.args):
                        selected = [value.args[pattern["argument_index"]]]
                    if any(tainted.intersection(_names_in(arg)) for arg in selected):
                        covered.add(str(edge.get("edge_id") or ""))
                        if actual_callee not in tainted:
                            tainted.add(actual_callee)
                            changed = True
                elif kind == "direct_assignment" and event == "assignment":
                    source_tokens = set(re.findall(r"[A-Za-z_]\w*", source_expr))
                    source_reached = bool(tainted.intersection(source_tokens) or any(
                        token == source_expr or token in source_expr or source_expr in token
                        for token in tainted if source_expr
                    ))
                    if source_reached and target_names:
                        covered.add(str(edge.get("edge_id") or ""))
                        if not target_names.issubset(tainted):
                            tainted.update(target_names)
                            changed = True

    sink_found = False
    sink_value_tainted = False
    for node in ast.walk(module):
        if not isinstance(node, ast.Call) or not callee_matches(call_name(node.func), sink_callee):
            continue
        sink_found = True
        receiver = call_name(node.func).rsplit(".", 1)[0] if "." in call_name(node.func) else ""
        sink_value_tainted = sink_value_tainted or bool(set(re.findall(r"[A-Za-z_]\w*", sink_argument)) & tainted)
        sink_value_tainted = sink_value_tainted or bool(receiver and receiver in tainted)
    kill = _has_semantic_kill_guard(module)
    return {
        "available": True,
        "source_hit": source_symbol in tainted,
        "sink_hit": sink_found,
        "sink_tainted": sink_value_tainted,
        "kill_guard": kill,
        "finding": bool(source_symbol in tainted and sink_found and sink_value_tainted and not kill),
        "covered_edges": sorted(item for item in covered if item),
        "tainted_names": sorted(tainted),
    }




def _edge_coverage(ctpc: dict[str, Any], sample_analyses: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    must_flow = sample_analyses.get("must-flow", {})
    features = must_flow.get("features", {})
    coverage: list[dict[str, Any]] = []
    for edge in ctpc.get("propagation_edges", []):
        if ctpc.get("schema_version") == "ctpc.v2":
            edge_from = edge.get("from", {}).get("expr")
            edge_to = edge.get("to", {}).get("access_path") or edge.get("to", {}).get("expr")
            edge_kind = edge.get("pattern", {}).get("kind")
            condition = edge.get("pattern", {})
        else:
            edge_from = edge.get("from")
            edge_to = edge.get("to")
            edge_kind = edge.get("kind")
            condition = edge.get("condition")
        covered = False
        reason = "not observed in must-flow sample"
        if edge_kind == "dict_literal_key":
            covered = bool(features.get("dict_vars_with_tainted_key"))
            reason = "tainted source variable appears in dict key position"
        elif edge_kind == "dict_comprehension_key_preserved":
            covered = bool(features.get("escaped_vars_preserving_keys") or (features.get("dict_vars_with_tainted_key") and features.get("formatted_query_vars")))
            reason = "dict comprehension preserves keys from tainted-key mapping"
        elif edge_kind == "percent_mapping_key":
            covered = bool(features.get("formatted_query_vars"))
            reason = "percent formatting consumes mapping with preserved tainted keys"
        elif edge_kind == "sink_argument":
            covered = bool(features.get("tainted_sink_args") and features.get("sink_hit"))
            reason = "must-flow sample passes a source-derived value to the declared concrete sink"
        elif edge_kind in {
            "direct_assignment",
            "constructor_keyword_capture",
            "path_join_keep_filename",
            "filesystem_path_assignment",
            "filesystem_sink_argument",
        }:
            filesystem_features = features.get("filesystem_features") or {}
            covered = bool(
                features.get("filesystem_path_vars")
                or features.get("filesystem_sink_hit")
                or any(filesystem_features.values())
            )
            reason = "filesystem validation sample propagates source-derived filename/path into sink argument"
        elif edge_kind == "method_argument_propagation":
            covered = bool(features.get("formatted_query_vars") and features.get("sink_hit"))
            reason = "must-flow sample carries a tainted value through the observed method argument into the sink"
        elif edge_kind == "return_fact_from_argument":
            covered = bool(features.get("escaped_vars_preserving_keys") or features.get("formatted_query_vars"))
            reason = "must-flow sample preserves the tainted mapping fact through the returned helper value"
        elif edge_kind == "dict_comprehension_key_preserved":
            covered = bool(features.get("escaped_vars_preserving_keys") or (features.get("dict_vars_with_tainted_key") and features.get("formatted_query_vars")))
            reason = "must-flow sample preserves tainted mapping keys into the consuming query"
        coverage.append(
            {
                "edge_id": edge.get("edge_id"),
                "from": edge_from,
                "to": edge_to,
                "pattern_kind": edge_kind,
                "covered": covered,
                "reason": reason,
                "condition": condition,
            }
        )
    return coverage


def _status(sample_results: list[dict[str, Any]], edge_coverage: list[dict[str, Any]]) -> str:
    if any(not item["syntax_ok"] for item in sample_results):
        return "rejected"
    if any(not item["passed"] for item in sample_results):
        return "rejected"
    if any(not item["covered"] for item in edge_coverage):
        return "needs_revision"
    return "accepted"


def _feedback(status: str, sample_results: list[dict[str, Any]], edge_coverage: list[dict[str, Any]]) -> list[str]:
    messages: list[str] = []
    for item in sample_results:
        if not item["syntax_ok"]:
            messages.append(f"{item['sample']} has invalid Python syntax: {item.get('syntax_error')}")
        elif not item["passed"]:
            messages.append(
                f"{item['sample']} expected {item['expected']} but CTPC simulation predicted {item['predicted']}"
            )
    for item in edge_coverage:
        if not item["covered"]:
            messages.append(f"Propagation edge {item['from']} -> {item['to']} is not covered by must-flow sample")
    if status == "accepted":
        messages.append("CTPC passes the current three-way structural validation set.")
    return messages


def validate_ctpc(ctpc_path: Path, validation_dir: Path, out_dir: Path) -> dict[str, Any]:
    ctpc = _load_json(ctpc_path)
    sample_analyses: dict[str, dict[str, Any]] = {}
    sample_results: list[dict[str, Any]] = []

    for sample, expected in REQUIRED_SAMPLES.items():
        sample_dir = validation_dir / sample
        expected_path = sample_dir / "expected.json"
        code_path = sample_dir / "case.py"
        declared_expected = _load_json(expected_path).get("expected") if expected_path.exists() else None
        analysis = analyze_validation_code(code_path)
        sample_analyses[sample] = analysis
        passed = analysis["predicted"] == expected and analysis["syntax_ok"]
        sample_results.append(
            {
                "sample": sample,
                "expected": expected,
                "declared_expected": declared_expected,
                "predicted": analysis["predicted"],
                "passed": passed,
                "syntax_ok": analysis["syntax_ok"],
                "syntax_error": analysis.get("syntax_error"),
                "features": analysis.get("features", {}),
                "evidence": analysis.get("evidence", []),
            }
        )

    coverage = _edge_coverage(ctpc, sample_analyses)
    status = _status(sample_results, coverage)
    report = {
        "ctpc": str(ctpc_path),
        "validation_dir": str(validation_dir),
        "status": status,
        "sample_results": sample_results,
        "edge_coverage": coverage,
        "feedback": _feedback(status, sample_results, coverage),
        "next_runner": {
            "kind": "yasa-in-the-loop",
            "state": "available_via_build_validation_rules_and_run_yasa_validation",
            "purpose": "confirm structural simulation with baseline/enhanced YASA findings for each validation sample",
        },
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "validation_report.json"
    md_path = out_dir / "validation_report.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_validation_markdown(report), encoding="utf-8")
    return report


def build_yasa_validation_rules(validation_dir: Path, out_dir: Path) -> dict[str, Path]:
    """Write one YASA rule file per validation sample."""

    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for sample in REQUIRED_SAMPLES:
        sample_dir = validation_dir / sample
        case_path = sample_dir / "case.py"
        if not case_path.exists():
            raise FileNotFoundError(case_path)
        module = ast.parse(case_path.read_text(encoding="utf-8"))
        function_names = [node.name for node in ast.walk(module) if isinstance(node, ast.FunctionDef)]
        source_fsig = next((name for name in function_names if name == "source" or name.endswith("_source")), "source")
        entrypoint = "test" if "test" in function_names else ("main" if "main" in function_names else function_names[-1])
        sink_fsig = "sink"
        sink_arg = "0"
        for node in ast.walk(module):
            if not isinstance(node, ast.Call):
                continue
            call_name = _name(node.func)
            if call_name in {"_query", "self._query"}:
                sink_fsig = "_query"
                sink_arg = "0"
                break
            if call_name == "open":
                sink_fsig = "open"
                sink_arg = "0"
                break
        rule = [
            {
                "checkerIds": ["taint_flow_python_input_inner"],
                "sources": {
                    "FuncCallReturnValueTaintSource": [
                        {
                            "fsig": source_fsig,
                            "values": ["0"],
                            "scopeFile": "all",
                            "scopeFunc": "all",
                        }
                    ]
                },
                "sinks": {
                    "FuncCallTaintSink": [
                        {
                            "args": [sink_arg],
                            "attribute": f"lapis-{sample}-sink",
                            "fsig": sink_fsig,
                        }
                    ]
                },
                "entrypoints": [
                    {
                        "filePath": "/case.py",
                        "functionName": entrypoint,
                        "attribute": f"lapis-{sample}",
                    }
                ],
                "outputAtTaint": {
                    "traceStrategy": "full",
                },
            }
        ]
        out_path = out_dir / f"{sample}.json"
        out_path.write_text(json.dumps(rule, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written[sample] = out_path
    return written


def render_validation_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# LAPIS CTPC Validation Report",
        "",
        f"- Status: `{report['status']}`",
        f"- CTPC: `{report['ctpc']}`",
        f"- Validation dir: `{report['validation_dir']}`",
        "",
        "## Three-Way Samples",
        "",
    ]
    for item in report["sample_results"]:
        passed = "PASS" if item["passed"] else "FAIL"
        lines.extend(
            [
                f"### {item['sample']} - {passed}",
                "",
                f"- Expected: `{item['expected']}`",
                f"- Predicted: `{item['predicted']}`",
                f"- Syntax OK: `{item['syntax_ok']}`",
                f"- Features: `{json.dumps(item['features'], ensure_ascii=False)}`",
                "",
            ]
        )
    lines.extend(["## Propagation Edge Coverage", ""])
    for item in report["edge_coverage"]:
        covered = "covered" if item["covered"] else "missing"
        lines.append(f"- `{item['from']} -> {item['to']}`: {covered}. {item['reason']}")
    lines.extend(["", "## Feedback", ""])
    for message in report["feedback"]:
        lines.append(f"- {message}")
    lines.extend(
        [
            "",
            "## Next Runner",
            "",
            (
                "当前报告使用结构模拟器完成 CTPC 的第一轮闭环验证；下一步将把同一个 "
                "validation_report 接口替换为 YASA baseline/enhanced 双运行结果，用真实 "
                "finding/no-finding 判决驱动 CTPC 接受、拒绝和反馈迭代。"
            ),
            "",
        ]
    )
    return "\n".join(lines)
