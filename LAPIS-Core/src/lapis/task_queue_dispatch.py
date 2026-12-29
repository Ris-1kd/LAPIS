"""Source-backed evidence for registered, deferred task dispatch.

This module recognizes a narrow structural pattern rather than assuming that a
decorator or a queue name implies execution: a decorated function is registered
under a derived task name, a delay wrapper stores that name and serialized
arguments, and a worker resolves the same registry entry and invokes it with the
deserialized arguments.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any

from .path_compat import ast_unparse
from .python_binding import definition_identity


TASK_QUEUE_DISPATCH_ROLE = "registered_task_queue_dispatch"


def _module_name(relative: str) -> str:
    path = Path(relative)
    parts = list(path.parts)
    if parts and parts[-1] == "__init__.py":
        parts = parts[:-1]
    elif parts and parts[-1].endswith(".py"):
        parts[-1] = parts[-1][:-3]
    return ".".join(parts)


def _resolve_from_import(relative: str, node: ast.ImportFrom) -> str:
    package = _module_name(relative).rsplit(".", 1)[0]
    if node.level:
        package_parts = package.split(".") if package else []
        keep = max(0, len(package_parts) - node.level + 1)
        parts = package_parts[:keep]
        if node.module:
            parts.extend(node.module.split("."))
        return ".".join(parts)
    return str(node.module or "")


def _module_file(root: Path, module: str) -> Path | None:
    if not module:
        return None
    stem = root.joinpath(*module.split("."))
    for candidate in (stem.with_suffix(".py"), stem / "__init__.py"):
        if candidate.is_file():
            try:
                candidate.resolve().relative_to(root.resolve())
            except ValueError:
                return None
            return candidate.resolve()
    return None


def _relative(root: Path, path: Path) -> str | None:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _read_tree(path: Path) -> tuple[ast.Module, str] | None:
    try:
        text = path.read_text(encoding="utf-8")
        return ast.parse(text, filename=str(path)), text
    except (OSError, UnicodeError, SyntaxError):
        return None


def _imports(tree: ast.Module, relative: str) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for statement in tree.body:
        if not isinstance(statement, ast.ImportFrom):
            continue
        module = _resolve_from_import(relative, statement)
        for alias in statement.names:
            if alias.name == "*":
                continue
            local = alias.asname or alias.name
            result[local] = {
                "module": module,
                "name": alias.name,
                "symbol": (module + "." + alias.name).strip("."),
            }
    return result


def _functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _classes(tree: ast.AST) -> list[ast.ClassDef]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]


def _function_at(tree: ast.AST, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    matches = [node for node in _functions(tree)
               if int(node.lineno) <= line <= int(getattr(node, "end_lineno", node.lineno) or node.lineno)]
    return min(matches, key=lambda node: int(getattr(node, "end_lineno", node.lineno) or node.lineno) - int(node.lineno)) if matches else None


def _owner_class(tree: ast.AST, function: ast.AST) -> str | None:
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    current = parents.get(function)
    while current is not None:
        if isinstance(current, ast.ClassDef):
            return current.name
        current = parents.get(current)
    return None


def _code(text: str, node: ast.AST) -> str:
    return ast.get_source_segment(text, node) or ast_unparse(node)


def _assignment_nodes(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                yield node, target, node.value
        elif isinstance(node, ast.AnnAssign):
            yield node, node.target, node.value


def _subscript_name(node: ast.AST) -> tuple[str | None, str | None]:
    if not isinstance(node, ast.Subscript) or not isinstance(node.value, ast.Name):
        return None, None
    return node.value.id, _slice_expression(node.slice)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    return next((item.value for item in call.keywords if item.arg == name), None)


def _slice_value(node: ast.AST) -> ast.AST:
    return node.value if isinstance(node, ast.Index) else node


def _slice_expression(node: ast.AST) -> str:
    return ast_unparse(_slice_value(node))


def _call_is_json_dump(value: ast.AST | None, argument_name: str) -> bool:
    return (isinstance(value, ast.Call) and _call_name(value.func) == "dumps"
            and isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Name) and value.func.value.id == "json"
            and len(value.args) == 1 and isinstance(value.args[0], ast.Name)
            and value.args[0].id == argument_name)


def _call_is_json_load(value: ast.AST | None, task_name: str, field: str) -> bool:
    return (isinstance(value, ast.Call) and _call_name(value.func) == "loads"
            and isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Name) and value.func.value.id == "json"
            and len(value.args) == 1 and isinstance(value.args[0], ast.Attribute)
            and isinstance(value.args[0].value, ast.Name) and value.args[0].value.id == task_name
            and value.args[0].attr == field)


def _registry_binding(tree: ast.Module, relative: str) -> dict[str, str] | None:
    imports = _imports(tree, relative)
    for local, resolved in imports.items():
        if resolved.get("name") == "registry":
            return {"local": local, "module": resolved["module"], "symbol": resolved["symbol"]}
    return None


def _registry_semantics(root: Path, symbol_module: str) -> dict[str, Any] | None:
    path = _module_file(root, symbol_module)
    if path is None:
        return None
    parsed = _read_tree(path)
    if parsed is None:
        return None
    tree, text = parsed
    registry_class_name = None
    for statement in tree.body:
        targets = statement.targets if isinstance(statement, ast.Assign) else (
            [statement.target] if isinstance(statement, ast.AnnAssign) else [])
        value = getattr(statement, "value", None)
        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Name):
            continue
        if any(isinstance(target, ast.Name) and target.id == "registry" for target in targets):
            registry_class_name = value.func.id
            break
    if not registry_class_name:
        return None
    classes = [item for item in _classes(tree) if item.name == registry_class_name]
    if len(classes) != 1:
        return None
    cls = classes[0]
    methods = {item.name: item for item in cls.body
               if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))}
    setter, getter = methods.get("__setitem__"), methods.get("__getitem__")
    if setter is None or getter is None:
        return None
    setter_args = [item.arg for item in [*setter.args.posonlyargs, *setter.args.args]]
    getter_args = [item.arg for item in [*getter.args.posonlyargs, *getter.args.args]]
    if len(setter_args) < 3 or len(getter_args) < 2:
        return None
    mapping_name = None
    setter_ok = False
    for node, target, value in _assignment_nodes(setter):
        if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute)
                and isinstance(target.value.value, ast.Name) and target.value.value.id == setter_args[0]
                and isinstance(value, ast.Name) and value.id == setter_args[2]):
            mapping_name = target.value.attr
            if _slice_expression(target.slice) == setter_args[1]:
                setter_ok = True
                setter_ref = {"file": _relative(root, path), "line": node.lineno, "code": _code(text, node)}
                break
    getter_ok = False
    getter_ref = None
    for node in ast.walk(getter):
        if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Subscript):
            continue
        value = node.value
        if (mapping_name and isinstance(value.value, ast.Attribute)
                and isinstance(value.value.value, ast.Name) and value.value.value.id == getter_args[0]
                and value.value.attr == mapping_name and _slice_expression(value.slice) == getter_args[1]):
            getter_ok = True
            getter_ref = {"file": _relative(root, path), "line": node.lineno, "code": _code(text, node)}
            break
    if not (setter_ok and getter_ok):
        return None
    return {
        "registry_module": symbol_module,
        "registry_class": registry_class_name,
        "mapping_attribute": mapping_name,
        "setitem": setter_ref,
        "getitem": getter_ref,
    }


def _verify_task_decorator(
    root: Path,
    task_tree: ast.Module,
    task_relative: str,
    task_function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> dict[str, Any] | None:
    imports = _imports(task_tree, task_relative)
    decorator_ref = None
    decorator_module = None
    decorator_name = None
    for decorator in task_function.decorator_list:
        expression = decorator.func if isinstance(decorator, ast.Call) else decorator
        if not isinstance(expression, ast.Name):
            continue
        resolved = imports.get(expression.id)
        if not resolved:
            continue
        path = _module_file(root, resolved["module"])
        if path is None:
            continue
        parsed = _read_tree(path)
        if parsed is None:
            continue
        tree, text = parsed
        defs = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == resolved["name"]]
        if len(defs) == 1:
            decorator_ref = (path, tree, text, defs[0])
            decorator_module = resolved["module"]
            decorator_name = resolved["name"]
            break
    if decorator_ref is None:
        return None
    decorator_path, decorator_tree, decorator_text, decorator_function = decorator_ref
    parameters = [item.arg for item in [*decorator_function.args.posonlyargs, *decorator_function.args.args]]
    if not parameters:
        return None
    function_parameter = parameters[0]
    nested = [node for node in ast.walk(decorator_function)
              if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
              and node is not decorator_function]
    wrapper = None
    delay_assignment = None
    nested_by_name = {candidate.name: candidate for candidate in nested}
    for statement, target, value in _assignment_nodes(decorator_function):
        if (isinstance(target, ast.Attribute) and target.attr == "delay"
                and isinstance(target.value, ast.Name) and target.value.id == function_parameter
                and isinstance(value, ast.Name) and value.id in nested_by_name):
            wrapper = nested_by_name[value.id]
            delay_assignment = statement
            break
    if wrapper is None or delay_assignment is None:
        return None
    registry = _registry_binding(decorator_tree, _relative(root, decorator_path) or "")
    if not registry:
        return None
    task_model_imports = _imports(decorator_tree, _relative(root, decorator_path) or "")
    task_name_variable = None
    task_name_ref = None
    for statement, target, value in _assignment_nodes(decorator_function):
        if not isinstance(target, ast.Name):
            continue
        rendered = ast_unparse(value)
        if (function_parameter + ".__module__" in rendered
                and function_parameter + ".__name__" in rendered and "+" in rendered):
            task_name_variable = target.id
            task_name_ref = {"file": _relative(root, decorator_path), "line": statement.lineno,
                             "code": _code(decorator_text, statement)}
            break
    registration_ref = None
    for statement, target, value in _assignment_nodes(decorator_function):
        registered_name, registered_key = _subscript_name(target)
        if (registered_name == registry["local"] and registered_key == task_name_variable
                and isinstance(value, ast.Name) and value.id == function_parameter):
            registration_ref = {"file": _relative(root, decorator_path), "line": statement.lineno,
                                "code": _code(decorator_text, statement)}
            break
    if not task_name_variable or not task_name_ref or not registration_ref:
        return None
    stored_ref = None
    stored_call = None
    task_model_symbol = None
    for call in (node for node in ast.walk(wrapper) if isinstance(node, ast.Call)):
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "create"
                and isinstance(call.func.value, ast.Attribute) and call.func.value.attr == "objects"):
            continue
        task_name_value = _keyword(call, "task_name")
        args_value = _keyword(call, "args")
        kwargs_value = _keyword(call, "kwargs")
        task_model_local = (
            call.func.value.value.id if isinstance(call.func.value.value, ast.Name) else None
        )
        task_model_import = task_model_imports.get(task_model_local or "")
        if (isinstance(task_name_value, ast.Name) and task_name_value.id == task_name_variable
                and _call_is_json_dump(args_value, "args") and _call_is_json_dump(kwargs_value, "kwargs")
                and task_model_import and task_model_import.get("name") == "Task"):
            stored_ref = {"file": _relative(root, decorator_path), "line": call.lineno,
                          "code": _code(decorator_text, call)}
            stored_call = call
            task_model_symbol = task_model_import["symbol"]
            break
    if stored_ref is None:
        return None
    eager_call_ref = None
    for call in (node for node in ast.walk(wrapper) if isinstance(node, ast.Call)):
        if (isinstance(call.func, ast.Name) and call.func.id == function_parameter
                and any(isinstance(arg, ast.Starred) and isinstance(arg.value, ast.Name) and arg.value.id == "args"
                        for arg in call.args)
                and any(keyword.arg == "kwargs" and isinstance(keyword.value, ast.Name)
                        and keyword.value.id == "kwargs" for keyword in call.keywords)):
            eager_call_ref = {"file": _relative(root, decorator_path), "line": call.lineno,
                              "code": _code(decorator_text, call)}
            break
    registry_semantics = _registry_semantics(root, registry["module"])
    if registry_semantics is None:
        return None
    return {
        "decorator": {"file": _relative(root, decorator_path), "line": decorator_function.lineno,
                      "function": decorator_name, "delay_assignment": {
                          "file": _relative(root, decorator_path), "line": delay_assignment.lineno,
                          "code": _code(decorator_text, delay_assignment)},
                      "task_name": task_name_ref, "registry_registration": registration_ref,
                      "task_record_create": stored_ref, "eager_invocation": eager_call_ref},
        "registry": dict(registry, semantics=registry_semantics),
        "task_model_symbol": task_model_symbol,
        "task_record_args_roundtrip": {
            "written": stored_ref,
            "serialized_positional": True,
            "serialized_keywords": True,
            "model_task_name": ast_unparse(_keyword(stored_call, "task_name")),
        },
        "wrapper_name": wrapper.name,
    }


def _verify_worker(
    root: Path, modules: dict[str, tuple[Path, ast.Module, str]], registry_symbol: str,
    task_model_symbol: str,
) -> dict[str, Any] | None:
    for relative, (path, tree, text) in modules.items():
        binding = _registry_binding(tree, relative)
        if not binding or binding["symbol"] != registry_symbol:
            continue
        task_model_imports = _imports(tree, relative)
        if not any(item.get("symbol") == task_model_symbol and item.get("name") == "Task"
                   for item in task_model_imports.values()):
            continue
        for consumer in _functions(tree):
            assigned_function = None
            task_variable = None
            lookup_statement = None
            for statement, target, value in _assignment_nodes(consumer):
                registry_name, key = _subscript_name(value)
                if (isinstance(target, ast.Name) and registry_name == binding["local"]
                        and isinstance(_slice_value(value.slice), ast.Attribute)
                        and _slice_value(value.slice).attr == "task_name"
                        and isinstance(_slice_value(value.slice).value, ast.Name)):
                    assigned_function = target.id
                    task_variable = _slice_value(value.slice).value.id
                    lookup_statement = statement
                    break
            if not assigned_function or not task_variable or lookup_statement is None:
                continue
            task_query_names = set()
            task_query_refs = []
            for statement, target, value in _assignment_nodes(consumer):
                if not isinstance(target, ast.Name):
                    continue
                query_found = any(
                    isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "all" and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "objects" and isinstance(node.func.value.value, ast.Name)
                    and task_model_imports.get(node.func.value.value.id, {}).get("symbol") == task_model_symbol
                    for node in ast.walk(value)
                )
                if query_found:
                    task_query_names.add(target.id)
                    task_query_refs.append({"file": relative, "line": statement.lineno,
                                            "code": _code(text, statement)})
            task_loop_ref = None
            for loop in (node for node in ast.walk(consumer) if isinstance(node, (ast.For, ast.AsyncFor))):
                loop_names = {node.id for node in ast.walk(loop.target) if isinstance(node, ast.Name)}
                if task_variable not in loop_names:
                    continue
                iterable_names = {node.id for node in ast.walk(loop.iter) if isinstance(node, ast.Name)}
                direct_query = any(
                    isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "all" and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "objects" and isinstance(node.func.value.value, ast.Name)
                    and task_model_imports.get(node.func.value.value.id, {}).get("symbol") == task_model_symbol
                    for node in ast.walk(loop.iter)
                )
                if direct_query or iterable_names.intersection(task_query_names):
                    task_loop_ref = {"file": relative, "line": loop.lineno, "code": _code(text, loop)}
                    break
            if task_loop_ref is None:
                continue
            loaded: dict[str, ast.stmt] = {}
            for statement, target, value in _assignment_nodes(consumer):
                if isinstance(target, ast.Name):
                    for field in ("args", "kwargs"):
                        if _call_is_json_load(value, task_variable, field):
                            loaded[field] = statement
            if set(loaded) != {"args", "kwargs"}:
                continue
            dispatch_call = None
            dispatch_function_name = None
            for call in (node for node in ast.walk(consumer) if isinstance(node, ast.Call)):
                if not isinstance(call.func, ast.Attribute) or call.func.attr != "run_in_thread":
                    continue
                has_function = any(isinstance(arg, ast.Name) and arg.id == assigned_function for arg in call.args)
                has_args = any(isinstance(arg, ast.Starred) and isinstance(arg.value, ast.Name)
                               and arg.value.id == "args" for arg in call.args)
                has_kwargs = any(keyword.arg is None and isinstance(keyword.value, ast.Name)
                                 and keyword.value.id == "kwargs" for keyword in call.keywords)
                if has_function and has_args and has_kwargs:
                    dispatch_call = call
                    dispatch_function_name = call.func.attr
                    break
            if dispatch_call is None:
                continue
            owner = _owner_class(tree, consumer)
            dispatchers = [function for function in _functions(tree)
                           if function.name == dispatch_function_name
                           and _owner_class(tree, function) == owner]
            if len(dispatchers) != 1:
                continue
            dispatcher = dispatchers[0]
            parameters = [item.arg for item in [*dispatcher.args.posonlyargs, *dispatcher.args.args]]
            if len(parameters) < 3 or dispatcher.args.vararg is None or dispatcher.args.kwarg is None:
                continue
            function_parameter = parameters[2] if parameters[0] in {"self", "cls"} else parameters[1]
            args_parameter = dispatcher.args.vararg.arg
            kwargs_parameter = dispatcher.args.kwarg.arg
            nested_target = None
            invocation = None
            for nested in _functions(dispatcher):
                if nested is dispatcher:
                    continue
                if nested.args.vararg is None or nested.args.kwarg is None:
                    continue
                for call in (node for node in ast.walk(nested) if isinstance(node, ast.Call)):
                    if (isinstance(call.func, ast.Name) and call.func.id == function_parameter
                            and any(isinstance(arg, ast.Starred) and isinstance(arg.value, ast.Name)
                                    and arg.value.id == nested.args.vararg.arg for arg in call.args)
                            and any(keyword.arg is None and isinstance(keyword.value, ast.Name)
                                    and keyword.value.id == nested.args.kwarg.arg for keyword in call.keywords)):
                        nested_target, invocation = nested, call
                        break
                if nested_target is not None:
                    break
            if nested_target is None or invocation is None:
                continue
            thread_forwarding = False
            thread_ref = None
            for call in (node for node in ast.walk(dispatcher) if isinstance(node, ast.Call)):
                if _call_name(call.func) != "Thread":
                    continue
                target_value = _keyword(call, "target")
                args_value = _keyword(call, "args")
                kwargs_value = _keyword(call, "kwargs")
                if (isinstance(target_value, ast.Name) and target_value.id == nested_target.name
                        and isinstance(args_value, ast.Name) and args_value.id == args_parameter
                        and isinstance(kwargs_value, ast.Name) and kwargs_value.id == kwargs_parameter):
                    thread_forwarding = True
                    thread_ref = {"file": relative, "line": call.lineno, "code": _code(text, call)}
                    break
            if not thread_forwarding:
                continue
            loop_refs = []
            for function in _functions(tree):
                if function.name != "run_forever":
                    continue
                for call in (node for node in ast.walk(function) if isinstance(node, ast.Call)):
                    if isinstance(call.func, ast.Attribute) and call.func.attr == "_run_forever":
                        loop_refs.append({"file": relative, "line": call.lineno, "code": _code(text, call)})
            for function in _functions(tree):
                if function.name != "_run_forever":
                    continue
                for call in (node for node in ast.walk(function) if isinstance(node, ast.Call)):
                    if isinstance(call.func, ast.Attribute) and call.func.attr == "create_workers":
                        loop_refs.append({"file": relative, "line": call.lineno, "code": _code(text, call)})
                        break
            if not loop_refs:
                continue
            refs = {
                "task_query": task_query_refs[0] if task_query_refs else task_loop_ref,
                "task_loop": task_loop_ref,
                "registry_lookup": {"file": relative, "line": lookup_statement.lineno,
                                    "code": _code(text, lookup_statement)},
                "args_load": {"file": relative, "line": loaded["args"].lineno,
                              "code": _code(text, loaded["args"])},
                "kwargs_load": {"file": relative, "line": loaded["kwargs"].lineno,
                                "code": _code(text, loaded["kwargs"])},
                "worker_dispatch": {"file": relative, "line": dispatch_call.lineno,
                                    "code": _code(text, dispatch_call)},
                "worker_invocation": {"file": relative, "line": invocation.lineno,
                                      "code": _code(text, invocation)},
                "thread_forwarding": thread_ref,
                "worker_loop": loop_refs,
            }
            return {"file": relative, "function": definition_identity(tree, consumer, relative),
                    "references": refs}
    return None


def _target_reaches_sink(
    root: Path, target: dict[str, Any], sink_anchor: dict[str, Any],
) -> dict[str, Any] | None:
    target_path = (root / str(target.get("file") or "")).resolve()
    sink_path = (root / str(sink_anchor.get("file") or "")).resolve()
    try:
        target_path.relative_to(root.resolve())
        sink_path.relative_to(root.resolve())
    except ValueError:
        return None
    target_parsed = _read_tree(target_path)
    sink_parsed = _read_tree(sink_path)
    if target_parsed is None or sink_parsed is None:
        return None
    target_tree, target_text = target_parsed
    sink_tree, _ = sink_parsed
    target_function = next((node for node in target_tree.body
                            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and node.name == target.get("function")
                            and int(node.lineno) == int(target.get("line") or 0)), None)
    sink_function = _function_at(sink_tree, int(sink_anchor.get("line") or 0))
    if target_function is None or sink_function is None:
        return None
    target_relative = str(target.get("file") or "")
    sink_relative = str(sink_anchor.get("file") or "")
    sink_identity = definition_identity(sink_tree, sink_function, sink_relative)
    imports = _imports(target_tree, target_relative)
    for call in (node for node in ast.walk(target_function) if isinstance(node, ast.Call)):
        resolved = None
        if isinstance(call.func, ast.Name):
            if target_path == sink_path and call.func.id == sink_function.name:
                same_owner = _owner_class(target_tree, target_function) == _owner_class(sink_tree, sink_function)
                candidates = [node for node in target_tree.body
                              if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                              and node.name == call.func.id]
                if (same_owner and len(candidates) == 1
                        and int(candidates[0].lineno) == int(sink_function.lineno)):
                    resolved = sink_identity
            imported = imports.get(call.func.id)
            if imported and imported.get("symbol") == sink_identity:
                resolved = sink_identity
        if resolved == sink_identity:
            return {"file": target_relative, "line": call.lineno, "code": _code(target_text, call),
                    "target_function": target.get("function"), "sink_function": sink_identity,
                    "sink_anchor": {"file": sink_relative, "line": int(sink_anchor.get("line") or 0)}}
    return None


def discover_registered_task_dispatches(
    dataset_root: Path, source_anchor: dict[str, Any], *, call_line: int | None = None,
    sink_anchor: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Find source callsites whose registered task queue has a complete source path.

    The result proves only source-level dispatch structure. It does not claim
    that a worker process was observed at runtime.
    """
    root = dataset_root.resolve()
    source_relative = str(source_anchor.get("file") or "").replace("\\", "/")
    source_path = (root / source_relative).resolve()
    try:
        source_path.relative_to(root)
    except ValueError:
        return []
    parsed_source = _read_tree(source_path)
    if parsed_source is None:
        return []
    source_tree, source_text = parsed_source
    source_line = int(source_anchor.get("line") or 0)
    caller_function = _function_at(source_tree, source_line)
    if caller_function is None:
        return []
    source_relative = _relative(root, source_path) or source_relative
    module_cache: dict[str, tuple[Path, ast.Module, str]] = {}
    for path in root.rglob("*.py"):
        relative = _relative(root, path)
        if not relative:
            continue
        parsed = _read_tree(path)
        if parsed is not None:
            module_cache[relative] = (path.resolve(), parsed[0], parsed[1])
    caller_identity = definition_identity(source_tree, caller_function, source_relative)
    results = []
    source_imports = _imports(source_tree, source_relative)
    for call in (node for node in ast.walk(caller_function) if isinstance(node, ast.Call)):
        if call_line is not None and int(call.lineno) != int(call_line):
            continue
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "delay"
                and isinstance(call.func.value, ast.Name)):
            continue
        task_symbol = call.func.value.id
        task_import = source_imports.get(task_symbol)
        if not task_import:
            continue
        task_path = _module_file(root, task_import["module"])
        task_relative = _relative(root, task_path) if task_path else None
        if task_path is None or task_relative is None:
            continue
        parsed_task = _read_tree(task_path)
        if parsed_task is None:
            continue
        task_tree, task_text = parsed_task
        task_definitions = [node for node in task_tree.body
                            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and node.name == task_import["name"]]
        if len(task_definitions) != 1:
            continue
        task_function = task_definitions[0]
        decorator_proof = _verify_task_decorator(root, task_tree, task_relative, task_function)
        if decorator_proof is None:
            continue
        worker = _verify_worker(root, module_cache, decorator_proof["registry"]["symbol"],
                                decorator_proof["task_model_symbol"])
        if worker is None:
            continue
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(item.arg is None for item in call.keywords):
            continue
        target_parameters = [item.arg for item in [*task_function.args.posonlyargs, *task_function.args.args]]
        target_parameters += [item.arg for item in task_function.args.kwonlyargs]
        target_varargs = task_function.args.vararg is not None
        target_kwargs = task_function.args.kwarg is not None
        positional_required = len([*task_function.args.posonlyargs, *task_function.args.args]) - len(task_function.args.defaults)
        if len(call.args) < positional_required or (len(call.args) > len(target_parameters) and not target_varargs):
            continue
        call_keywords = {item.arg for item in call.keywords if item.arg is not None}
        if (not call_keywords.issubset(set(target_parameters)) and not target_kwargs):
            continue
        positional_names = [item.arg for item in [*task_function.args.posonlyargs, *task_function.args.args]]
        if call_keywords.intersection(positional_names[:len(call.args)]):
            continue
        callsite = {"file": source_relative, "line": int(call.lineno), "function": caller_function.name,
                    "expr": _code(source_text, call), "task_symbol": task_symbol}
        target_relative = task_relative
        target = {"file": target_relative, "line": int(task_function.lineno), "function": task_function.name,
                  "args": [item.arg for item in [*task_function.args.posonlyargs, *task_function.args.args,
                                                 *task_function.args.kwonlyargs]]}
        target_identity = definition_identity(task_tree, task_function, target_relative)
        sink_reachability = _target_reaches_sink(root, target, sink_anchor) if sink_anchor else None
        if sink_anchor is not None and sink_reachability is None:
            continue
        callsite["import"] = {"file": source_relative, "line": next(
            (node.lineno for node in source_tree.body if isinstance(node, ast.ImportFrom)
             and any((alias.asname or alias.name) == task_symbol for alias in node.names)), 0),
                              "symbol": task_import["symbol"]}
        if not callsite["import"]["line"]:
            continue
        references = [
            {"role": "enqueue_callsite", **callsite},
            {"role": "task_definition", "file": target_relative, "line": task_function.lineno,
             "code": _code(task_text, task_function), "function": target_identity},
            {"role": "task_decorator", **decorator_proof["decorator"]},
            {"role": "registry_registration", **decorator_proof["decorator"]["registry_registration"]},
            {"role": "task_record_create", **decorator_proof["decorator"]["task_record_create"]},
            {"role": "registry_lookup", **worker["references"]["registry_lookup"]},
            {"role": "task_query", **worker["references"]["task_query"]},
            {"role": "task_iteration", **worker["references"]["task_loop"]},
            {"role": "task_args_load", **worker["references"]["args_load"]},
            {"role": "task_kwargs_load", **worker["references"]["kwargs_load"]},
            {"role": "worker_dispatch", **worker["references"]["worker_dispatch"]},
            {"role": "worker_invocation", **worker["references"]["worker_invocation"]},
            {"role": "worker_loop", **worker["references"]["worker_loop"][0]},
        ]
        if sink_reachability is not None:
            references.append({"role": "task_to_sink_call", **sink_reachability})
        file_hashes = {}
        for reference in references:
            rel = str(reference.get("file") or "")
            if rel and rel not in file_hashes:
                try:
                    file_hashes[rel] = hashlib.sha256((root / rel).read_bytes()).hexdigest()
                except OSError:
                    continue
        results.append({
            "schema_version": "lapis.registered_task_dispatch.v1",
            "kind": TASK_QUEUE_DISPATCH_ROLE,
            "source_dispatch_verified": True,
            "proves_runtime_dispatch": False,
            "caller": caller_identity,
            "callsite": callsite,
            "target": target,
            "target_identity": target_identity,
            "sink_anchor": dict(sink_anchor) if sink_anchor is not None else None,
            "task_registration": decorator_proof,
            "worker": worker,
            "sink_reachability": sink_reachability,
            "argument_mapping": {
                "call_arguments": [_code(source_text, item) for item in call.args],
                "target_parameters": target["args"],
                "positional_args_serialized_and_deserialized_in_order": True,
                "keyword_args_serialized_and_deserialized_by_name": True,
                "worker_unpacks_args_and_kwargs": True,
            },
            "references": references,
            "source_file_hashes": file_hashes,
        })
    return results


def verify_registered_task_dispatch_edge(edge: dict[str, Any], dataset_root: Path | None) -> dict[str, Any]:
    """Recompute the source proof for one proposed CCEC task-dispatch edge."""
    if dataset_root is None or edge.get("semantic_role") != TASK_QUEUE_DISPATCH_ROLE:
        return {"status": "unverified", "reason": "registered_task_dispatch_not_applicable"}
    boundary = str(edge.get("boundary_callsite") or "")
    parts = boundary.split(":", 3)
    if len(parts) != 4:
        return {"status": "rejected", "reason": "canonical_task_dispatch_callsite_missing"}
    source_file, line_text, caller_name, expression = parts
    try:
        line = int(line_text)
    except ValueError:
        return {"status": "rejected", "reason": "canonical_task_dispatch_line_invalid"}
    proofs = discover_registered_task_dispatches(
        dataset_root, {"file": source_file, "line": line}, call_line=line,
        sink_anchor=(edge.get("framework_dispatch") or {}).get("sink_anchor"),
    )
    target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
    matches = [proof for proof in proofs
               if proof.get("caller") == edge.get("caller")
               and proof.get("callsite", {}).get("function") == caller_name
               and proof.get("callsite", {}).get("expr") == expression
               and proof.get("target", {}).get("file") == target.get("file")
               and int(proof.get("target", {}).get("line") or 0) == int(target.get("line") or 0)
               and proof.get("target", {}).get("function") == target.get("function")
               and proof.get("target", {}).get("args") == target.get("args")]
    if len(matches) != 1:
        return {"status": "rejected", "reason": "registered_task_dispatch_source_proof_not_unique",
                "matching_proof_count": len(matches)}
    return {"status": "passed", "reason": "registered_task_name_and_argument_dispatch_verified_from_source",
            "proof": matches[0]}
