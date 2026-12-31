"""Static proof helpers for configured class-valued constructor dispatches."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from .path_compat import ast_unparse


def _relative_file(root: Path, value: str) -> Path | None:
    raw = Path(str(value).replace("\\", "/"))
    candidates = [raw] if raw.is_absolute() else [root / raw]
    parts = raw.parts
    if parts and parts[0] in {"source", "dataset"}:
        candidates.append(root.joinpath(*parts[1:]))
    for candidate in candidates:
        if candidate.is_file():
            try:
                return candidate.resolve().relative_to(root.resolve())
            except ValueError:
                return None
    return None


def _read_tree(root: Path, relative: Path) -> ast.Module | None:
    try:
        return ast.parse((root / relative).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return None


def _node_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _node_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _subscript_value(node: ast.AST) -> ast.AST:
    # Python 3.8 wraps simple subscript expressions in ast.Index.
    return node.value if isinstance(node, ast.Index) else node


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}


def _owner_class(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> str:
    current = parents.get(node)
    while current is not None:
        if isinstance(current, ast.ClassDef):
            return current.name
        current = parents.get(current)
    return ""


def _function_for_call(tree: ast.Module, line: int, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    matches = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == name and node.lineno <= line <= getattr(node, "end_lineno", node.lineno)
    ]
    return min(matches, key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno) if matches else None


def _configured_target_mappings(root: Path, target_class: str, target_file: Path) -> list[dict[str, Any]]:
    target_module = ".".join(target_file.with_suffix("").parts)
    mappings: list[dict[str, Any]] = []
    for file_path in root.rglob("*.py"):
        try:
            relative = file_path.resolve().relative_to(root.resolve())
        except ValueError:
            continue
        tree = _read_tree(root, relative)
        if tree is None:
            continue
        imports: dict[str, str] = {}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imports[alias.asname or alias.name.split(".")[0]] = alias.name
        for dictionary in (node for node in ast.walk(tree) if isinstance(node, ast.Dict)):
            for key, value in zip(dictionary.keys, dictionary.values):
                if not isinstance(key, ast.Attribute) or key.attr == "":
                    continue
                if not isinstance(key.value, ast.Name) or key.value.id != "InputFormat":
                    continue
                if not isinstance(value, ast.Call):
                    continue
                if _node_name(value.func).rsplit(".", 1)[-1] != "FormatOption":
                    continue
                backend = next((item.value for item in value.keywords if item.arg == "backend"), None)
                backend_name = _node_name(backend).rsplit(".", 1)[-1]
                imported = imports.get(backend_name, "")
                imported_module = imported.rsplit(".", 1)[0] if imported else ""
                same_file_target = relative == target_file and backend_name == target_class
                import_target = backend_name == target_class and imported_module.endswith(target_module)
                if same_file_target or import_target:
                    mappings.append({
                        "file": relative.as_posix(),
                        "line": int(value.lineno),
                        "key": ast_unparse(key),
                        "backend": ast_unparse(backend) if backend is not None else "",
                        "option_call": ast_unparse(value),
                        "target_class": target_class,
                    })
    return mappings


def verify_configured_constructor_dispatch(
    edge: dict[str, Any], dataset_root: Path | None
) -> dict[str, Any]:
    """Verify that a dynamic callable parameter is bound to a sink-reaching class.

    This recognizes only a source value passed into a callable formal, an
    explicit upstream ``InputDocument`` forwarding chain, and a concrete
    format-option mapping to the target class. The result is conditional on
    that configured format option being selected; it is not runtime evidence.
    """
    if dataset_root is None:
        return {"status": "unavailable", "reason": "dataset_root_unavailable"}
    root = dataset_root.resolve()
    boundary = edge.get("boundary_callsite")
    target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
    if isinstance(boundary, dict):
        call_file_value = str(boundary.get("file") or "")
        call_line = int(boundary.get("line") or 0)
        caller_name = str(boundary.get("function") or "")
        expression = str(boundary.get("expr") or edge.get("callsite") or "")
    else:
        parts = str(boundary or "").split(":", 3)
        if len(parts) != 4:
            return {"status": "rejected", "reason": "canonical_callsite_missing"}
        call_file_value, raw_line, caller_name, expression = parts
        try:
            call_line = int(raw_line)
        except ValueError:
            return {"status": "rejected", "reason": "canonical_callsite_line_invalid"}
    call_file = _relative_file(root, call_file_value)
    target_file = _relative_file(root, str(target.get("file") or ""))
    if call_file is None or target_file is None or not call_line:
        return {"status": "rejected", "reason": "callsite_or_target_file_missing"}
    call_tree = _read_tree(root, call_file)
    target_tree = _read_tree(root, target_file)
    if call_tree is None or target_tree is None:
        return {"status": "rejected", "reason": "source_parse_failed"}
    call_fn = _function_for_call(call_tree, call_line, caller_name)
    if call_fn is None:
        return {"status": "rejected", "reason": "dynamic_caller_not_found"}
    call_nodes = [
        node for node in ast.walk(call_fn)
        if isinstance(node, ast.Call) and node.lineno == call_line and ast_unparse(node) == expression
    ]
    if len(call_nodes) != 1:
        return {"status": "rejected", "reason": "dynamic_callsite_not_unique"}
    call = call_nodes[0]
    if not isinstance(call.func, ast.Name):
        return {"status": "rejected", "reason": "callable_parameter_not_a_name"}
    callable_name = call.func.id
    formal_names = [arg.arg for arg in [*call_fn.args.posonlyargs, *call_fn.args.args, *call_fn.args.kwonlyargs]]
    if callable_name not in formal_names:
        return {"status": "rejected", "reason": "dynamic_callable_not_a_formal_parameter"}
    target_function_name = str(target.get("function") or "")
    target_line = int(target.get("line") or 0)
    target_defs = [
        node for node in ast.walk(target_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == target_function_name and node.lineno == target_line
    ]
    if len(target_defs) != 1 or target_function_name != "__init__":
        return {"status": "rejected", "reason": "target_is_not_exact_constructor"}
    target_def = target_defs[0]
    parents = _parents(target_tree)
    target_class = _owner_class(target_def, parents)
    if not target_class:
        return {"status": "rejected", "reason": "constructor_owner_missing"}
    target_parameters = [arg.arg for arg in [*target_def.args.posonlyargs, *target_def.args.args, *target_def.args.kwonlyargs]]
    source_values = [
        keyword.value.id for keyword in call.keywords
        if keyword.arg in target_parameters and isinstance(keyword.value, ast.Name)
    ]
    if not source_values:
        return {"status": "rejected", "reason": "source_value_not_forwarded_to_constructor"}
    source_symbol = source_values[0]
    call_source_parameters = [arg.arg for arg in [*call_fn.args.posonlyargs, *call_fn.args.args, *call_fn.args.kwonlyargs]]
    if source_symbol not in call_source_parameters:
        return {"status": "rejected", "reason": "forwarded_value_not_source_function_parameter"}

    # Confirm the class-valued parameter is passed through InputDocument and
    # selected from a concrete default option mapping in the same source tree.
    source_parents = _parents(call_tree)
    source_owner = _owner_class(call_fn, source_parents)
    constructor_forwarded = False
    for node in ast.walk(call_tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name != "__init__":
            continue
        if source_owner and _owner_class(node, source_parents) != source_owner:
            continue
        for nested in ast.walk(node):
            if not isinstance(nested, ast.Call) or not isinstance(nested.func, ast.Attribute):
                continue
            if nested.func.attr != caller_name:
                continue
            arg_names = [arg.id for arg in nested.args if isinstance(arg, ast.Name)]
            if callable_name in arg_names and source_symbol in arg_names:
                constructor_forwarded = True
                break
        if constructor_forwarded:
            break
    if not constructor_forwarded:
        return {"status": "rejected", "reason": "input_document_constructor_forwarding_missing"}

    # Confirm the upstream format-option path feeds the backend parameter
    # used by this InputDocument class. Names must agree within each function.
    option_forwarding = False
    for node in ast.walk(call_tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name != "docs":
            continue
        options_bound = False
        backend_bound = False
        input_document_call = False
        for nested in ast.walk(node):
            if isinstance(nested, ast.Assign) and len(nested.targets) == 1 and isinstance(nested.targets[0], ast.Name):
                target_name = nested.targets[0].id
                value = nested.value
                if (target_name == "options" and isinstance(value, ast.Subscript)
                        and isinstance(value.value, ast.Name) and value.value.id == "format_options"
                        and isinstance(_subscript_value(value.slice), ast.Name)
                        and _subscript_value(value.slice).id == "format"):
                    options_bound = True
                if (target_name == "backend" and isinstance(value, ast.Attribute)
                        and isinstance(value.value, ast.Name) and value.value.id == "options"
                        and value.attr == "backend"):
                    backend_bound = True
            if isinstance(nested, ast.Call) and _node_name(nested.func).rsplit(".", 1)[-1] == "InputDocument":
                keywords = {item.arg: item.value for item in nested.keywords if item.arg}
                if (isinstance(keywords.get("backend"), ast.Name) and keywords["backend"].id == "backend"
                        and isinstance(keywords.get("path_or_stream"), ast.Name)
                        and keywords["path_or_stream"].id == source_symbol):
                    input_document_call = True
        if options_bound and backend_bound and input_document_call:
            option_forwarding = True
            break
    if not option_forwarding:
        return {"status": "rejected", "reason": "format_option_to_inputdocument_forwarding_missing"}

    mappings = _configured_target_mappings(root, target_class, target_file)
    if not mappings:
        return {"status": "rejected", "reason": "concrete_format_option_binding_missing"}
    default_route = False
    converter_files: set[Path] = set()
    for mapping in mappings:
        mapping_file = _relative_file(root, str(mapping.get("file") or ""))
        if mapping_file is not None:
            converter_files.add(mapping_file)
    for relative in converter_files:
        converter_tree = _read_tree(root, relative)
        if converter_tree is None:
            continue
        defaults = [node for node in ast.walk(converter_tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_get_default_option"]
        constructors = [node for node in ast.walk(converter_tree)
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "__init__"
                        and _owner_class(node, _parents(converter_tree)) == "DocumentConverter"]
        converter_methods = [node for node in ast.walk(converter_tree)
                             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        has_default_lookup = any(
            isinstance(call, ast.Call) and _node_name(call.func).rsplit(".", 1)[-1] == "_get_default_option"
            and any(keyword.arg == "format" and isinstance(keyword.value, ast.Name)
                    for keyword in call.keywords)
            for constructor in constructors for call in ast.walk(constructor)
        )
        has_runtime_forward = any(
            isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "docs"
            and any(isinstance(arg, ast.Attribute) and arg.attr == "format_to_options" for arg in call.args)
            for method in converter_methods for call in ast.walk(method)
        )
        if defaults and constructors and has_default_lookup and has_runtime_forward:
            default_route = True
            break
    if not default_route:
        return {"status": "rejected", "reason": "default_format_option_route_not_verified"}
    return {
        "status": "passed",
        "reason": "configured_constructor_dispatch_verified",
        "dispatch_kind": "default_format_option_backend_constructor",
        "callable_parameter": callable_name,
        "source_parameter": source_symbol,
        "target_class": target_class,
        "target": {"file": target_file.as_posix(), "line": target_line, "function": target_function_name},
        "configured_mappings": mappings,
        "inputdocument_option_forwarding_verified": True,
        "default_option_route_verified": True,
        "conditional_on_configured_format_selection": True,
        "proves_runtime_dispatch": False,
    }
