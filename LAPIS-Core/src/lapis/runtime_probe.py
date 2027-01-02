"""Run an opt-in Python identity probe for a configured source-to-sink path."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib
import inspect
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .path_compat import ast_unparse, is_relative_to
from .source_hash import source_file_sha256


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _qualified_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _ensure_importlib_resources_files_compat() -> None:
    """Provide ``resources.files`` on Python 3.8 for unpacked source snapshots."""
    resources = importlib.import_module("importlib.resources")
    if hasattr(resources, "files"):
        return

    def files(package: Any) -> Path:
        module = importlib.import_module(package) if isinstance(package, str) else package
        filename = getattr(module, "__file__", None)
        if not filename:
            raise TypeError("Python 3.8 resource fallback supports file-backed packages")
        return Path(filename).resolve().parent

    resources.files = files


def _assignment_targets(node: ast.AST, name: str) -> bool:
    targets: list[ast.AST] = []
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
        targets = [node.target]
    return any(isinstance(item, ast.Name) and item.id == name for target in targets for item in ast.walk(target))


def _resolve_runtime_expression(node: ast.AST, local_values: dict[str, Any], missing: Any) -> Any:
    """Resolve a small, side-effect-free expression subset at an observed sink."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return local_values.get(node.id, missing)
    if isinstance(node, ast.JoinedStr):
        pieces: list[str] = []
        for value_node in node.values:
            value = _resolve_runtime_expression(value_node, local_values, missing)
            if value is missing:
                return missing
            pieces.append(value if isinstance(value_node, ast.Constant) and isinstance(value, str) else str(value))
        return "".join(pieces)
    if isinstance(node, ast.FormattedValue):
        value = _resolve_runtime_expression(node.value, local_values, missing)
        if value is missing:
            return missing
        if node.conversion == ord("r"):
            value = repr(value)
        elif node.conversion == ord("a"):
            value = ascii(value)
        elif node.conversion == ord("s"):
            value = str(value)
        if node.format_spec is not None:
            format_spec = _resolve_runtime_expression(node.format_spec, local_values, missing)
            if format_spec is missing:
                return missing
            try:
                return format(value, str(format_spec))
            except (TypeError, ValueError):
                return missing
        return str(value)
    return missing


def _contains_identity(value: Any, target: Any, seen: set[int], budget: list[int]) -> bool:
    if value is target:
        return True
    if budget[0] <= 0 or id(value) in seen:
        return False
    seen.add(id(value))
    budget[0] -= 1
    if isinstance(value, dict):
        return any(_contains_identity(item, target, seen, budget) for pair in value.items() for item in pair)
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_identity(item, target, seen, budget) for item in value)
    return False


def _contains_primitive_value(value: Any, target: Any, seen: set[int], budget: list[int]) -> bool:
    """Find an exact primitive value or a bounded substring-preserving path."""
    if value is target:
        return True
    if budget[0] <= 0 or id(value) in seen:
        return False
    if isinstance(target, (str, bytes)) and 4 <= len(target) <= 4096:
        if isinstance(value, type(target)) and len(value) <= 1_000_000 and target in value:
            return True
    seen.add(id(value))
    budget[0] -= 1
    if isinstance(value, dict):
        return any(_contains_primitive_value(item, target, seen, budget)
                   for pair in value.items() for item in pair)
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_primitive_value(item, target, seen, budget) for item in value)
    return False


def _contained_objects(value: Any, limit: int = 512) -> list[Any]:
    """Return a bounded identity set for values decoded from an exact tracked input."""
    pending = [value]
    seen_containers: set[int] = set()
    members: list[Any] = []
    while pending and len(members) < limit:
        current = pending.pop()
        members.append(current)
        if not isinstance(current, (dict, list, tuple, set, frozenset)) or id(current) in seen_containers:
            continue
        seen_containers.add(id(current))
        if isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        else:
            pending.extend(current)
    return members


def _identity_paths(
    value: Any,
    target: Any,
    prefix: str,
    seen: set[int],
    budget: list[int],
    depth: int = 0,
) -> list[str]:
    """Return bounded access paths to one object without invoking properties."""
    if value is target:
        return [prefix or "$root"]
    if budget[0] <= 0 or depth >= 10 or id(value) in seen:
        return []
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return []
    seen.add(id(value))
    budget[0] -= 1
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.extend(_identity_paths(item, target, f"{prefix}[{key!r}]", seen, budget, depth + 1))
            if len(found) >= 32:
                break
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found.extend(_identity_paths(item, target, f"{prefix}[{index}]", seen, budget, depth + 1))
            if len(found) >= 32:
                break
    elif isinstance(value, (set, frozenset)):
        for item in value:
            found.extend(_identity_paths(item, target, f"{prefix}[*]", seen, budget, depth + 1))
            if len(found) >= 32:
                break
    else:
        try:
            namespace = object.__getattribute__(value, "__dict__")
        except (AttributeError, TypeError):
            namespace = None
        if isinstance(namespace, dict):
            for name, item in namespace.items():
                found.extend(_identity_paths(item, target, f"{prefix}.{name}" if prefix else str(name), seen, budget, depth + 1))
                if len(found) >= 32:
                    break
    return found[:32]


def _select_identity(value: Any, selector: dict[str, Any] | None) -> tuple[Any, str | None]:
    """Select either the source object or one unique literal from its containers."""
    if not selector:
        return value, None
    if selector.get("kind") != "unique_string" or not isinstance(selector.get("value"), str):
        return None, "identity selector must be unique_string with a string value"
    wanted = selector["value"]
    matches: list[str] = []
    found: Any = None
    visited: set[int] = set()
    pending = [value]
    budget = 10000
    while pending and budget > 0:
        current = pending.pop()
        if id(current) in visited:
            continue
        visited.add(id(current))
        budget -= 1
        if isinstance(current, str) and current == wanted:
            found = current
            matches.append("matched")
        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, (list, tuple, set, frozenset)):
            pending.extend(current)
    if len(matches) != 1:
        return None, f"identity selector matched {len(matches)} source values; exactly one is required"
    return found, None


def _worker(config_path: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    dataset_dir = Path(config["dataset_dir"]).resolve()
    source = config["source"]
    sink = config["sink"]
    source_path = (dataset_dir / str(source["file"])).resolve()
    sink_path = (dataset_dir / str(sink["file"])).resolve()
    if not is_relative_to(source_path, dataset_dir) or not is_relative_to(sink_path, dataset_dir):
        raise ValueError("runtime probe endpoints must resolve inside the configured dataset")

    source_tree = ast.parse(source_path.read_text(encoding="utf-8"))
    sink_tree = ast.parse(sink_path.read_text(encoding="utf-8"))
    source_line = int(source["line"])
    source_symbol = str(source["symbol"])
    source_assignments = [
        node for node in ast.walk(source_tree)
        if getattr(node, "lineno", None) == source_line
        and _assignment_targets(node, source_symbol)
        and isinstance(getattr(node, "value", None), ast.Call)
    ]
    source_kind = "assignment_call"
    source_function_name: str | None = None
    source_call_name: str | None = None
    if len(source_assignments) == 1:
        source_call_name = _dotted_name(source_assignments[0].value.func)
        if not source_call_name:
            raise ValueError("source call is not a directly observable Python function")
    elif not source_assignments:
        parameter_sources = [
            node for node in ast.walk(source_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno == source_line
            and any(arg.arg == source_symbol for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs])
        ]
        if len(parameter_sources) != 1:
            raise ValueError("source endpoint is neither one unambiguous call assignment nor one function parameter")
        source_kind = "entrypoint_parameter"
        source_function_name = parameter_sources[0].name
    else:
        raise ValueError("source endpoint matches multiple Python call assignments")

    sink_line = int(sink["line"])
    sink_callee = str(sink["callee"])
    sink_argument = str(sink.get("argument") or "")
    sink_argument_expression = str(sink.get("expression") or sink_argument)
    configured_index = sink.get("argument_index")
    if configured_index is not None:
        try:
            configured_index = int(configured_index)
        except (TypeError, ValueError) as exc:
            raise ValueError("sink argument_index must be an integer") from exc
        expected_call = None
        if sink.get("expr"):
            try:
                expected_call = ast.dump(ast.parse(str(sink["expr"]), mode="eval").body)
            except (SyntaxError, ValueError, TypeError):
                raise ValueError("configured sink expr is not one Python expression")
        sink_calls = [
            node for node in ast.walk(sink_tree)
            if isinstance(node, ast.Call) and node.lineno == sink_line
            and (_qualified_name(node.func) == sink_callee or _name(node.func) == sink_callee)
            and (expected_call is None or ast.dump(node) == expected_call)
            and 0 <= configured_index < len(node.args)
        ]
        if len(sink_calls) != 1:
            raise ValueError("sink endpoint and argument_index do not identify one exact call argument")
        selected_arg = sink_calls[0].args[configured_index]
        sink_argument_node = selected_arg.value if isinstance(selected_arg, ast.Starred) else selected_arg
    else:
        sink_calls = [
            node for node in ast.walk(sink_tree)
            if isinstance(node, ast.Call) and node.lineno == sink_line
            and (_qualified_name(node.func) == sink_callee or _name(node.func) == sink_callee)
            and any(
                ast_unparse(arg.value) == sink_argument_expression if isinstance(arg, ast.Starred)
                else ast_unparse(arg) == sink_argument_expression
                for arg in node.args
            )
        ]
        sink_argument_node = None
    if len(sink_calls) != 1:
        raise ValueError("sink endpoint does not identify one exact call argument")
    enclosing = [
        node for node in ast.walk(sink_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= sink_line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if not enclosing:
        raise ValueError("sink call has no enclosing Python function")
    sink_scope = min(enclosing, key=lambda node: int(getattr(node, "end_lineno", node.lineno)) - node.lineno).name
    if configured_index is None:
        for arg in sink_calls[0].args:
            candidate = arg.value if isinstance(arg, ast.Starred) else arg
            if ast_unparse(candidate) == sink_argument_expression:
                sink_argument_node = candidate
                break
    if sink_argument_node is None:
        raise ValueError("sink endpoint does not identify one exact call argument")

    entrypoint = str(config["entrypoint"])
    invocation = config.get("invocation") or {}
    if not isinstance(invocation, dict):
        raise ValueError("runtime invocation must be a JSON object")
    module_search_paths = invocation.get("module_search_paths") or []
    if not isinstance(module_search_paths, list):
        raise ValueError("runtime module_search_paths must be a JSON list")
    for relative_path in module_search_paths:
        search_path = (dataset_dir / str(relative_path)).resolve()
        if not is_relative_to(search_path, dataset_dir) or not search_path.is_dir():
            raise ValueError("runtime module search path must be an existing directory inside the dataset")
        if str(search_path) not in sys.path:
            sys.path.insert(0, str(search_path))
    relative_module = source_path.relative_to(dataset_dir).with_suffix("")
    module_name = ".".join(relative_module.parts)
    module_candidates = [dataset_dir, source_path.parent]
    for path in module_candidates:
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    _ensure_importlib_resources_files_compat()
    module = importlib.import_module(module_name)
    if Path(module.__file__).resolve() != source_path:
        raise ValueError("imported source module does not match the configured source file")
    entry: Any = module
    for component in entrypoint.split("."):
        entry = getattr(entry, component, None)
        if entry is None:
            break
    if not callable(entry):
        raise ValueError("configured entrypoint is not callable in the source module")
    entrypoint_args = invocation.get("entrypoint_args") or []
    entrypoint_kwargs = invocation.get("entrypoint_kwargs") or {}
    if not isinstance(entrypoint_args, list) or not isinstance(entrypoint_kwargs, dict):
        raise ValueError("runtime entrypoint arguments must be a JSON list and object")
    receiver_context = None
    receiver_factory = invocation.get("receiver_factory")
    if receiver_factory is not None:
        if not isinstance(receiver_factory, dict):
            raise ValueError("runtime receiver_factory must be a JSON object")
        factory_module_name = str(receiver_factory.get("module") or "")
        factory_class_name = str(receiver_factory.get("class") or "")
        factory_method_name = str(receiver_factory.get("method") or "")
        factory_args = receiver_factory.get("args") or []
        factory_kwargs = receiver_factory.get("kwargs") or {}
        if not factory_module_name or not factory_class_name or not factory_method_name:
            raise ValueError("runtime receiver_factory needs module, class, and method")
        if not isinstance(factory_args, list) or not isinstance(factory_kwargs, dict):
            raise ValueError("runtime receiver_factory args must be a list and kwargs must be an object")
        factory_module = importlib.import_module(factory_module_name)
        factory_class: Any = factory_module
        for component in factory_class_name.split("."):
            factory_class = getattr(factory_class, component, None)
            if factory_class is None:
                break
        factory_method = getattr(factory_class, factory_method_name, None)
        if not callable(factory_method):
            raise ValueError("runtime receiver factory method is not callable")
        receiver_context = factory_method(*factory_args, **factory_kwargs)
        if not callable(getattr(receiver_context, "__enter__", None)):
            raise ValueError("runtime receiver factory method must return a context manager")
        receiver = receiver_context.__enter__()
        setup_method_name = str(receiver_factory.get("setup_method") or "")
        if setup_method_name:
            setup_method = getattr(receiver, setup_method_name, None)
            if not callable(setup_method):
                receiver_context.__exit__(None, None, None)
                raise ValueError("runtime receiver setup method is not callable")
            setup_method()
        call_entrypoint_args = [receiver, *entrypoint_args]
    else:
        call_entrypoint_args = entrypoint_args
    try:
        bound_entrypoint = inspect.signature(entry).bind(*call_entrypoint_args, **entrypoint_kwargs)
    except TypeError as exc:
        if receiver_context is not None:
            receiver_context.__exit__(None, None, None)
        raise ValueError(f"configured runtime entrypoint arguments do not match its signature: {exc}") from exc

    source_frame_parents: dict[int, int] = {}
    returned_by_caller: dict[int, Any] = {}
    pending_source_lines: set[int] = set()
    captured_source: dict[str, Any] = {
        "observed": False,
        "value": None,
        "return_identity_matches": False,
        "parameter_binding_matches_entrypoint_argument": False,
    }
    sink_hits: list[dict[str, Any]] = []
    path_observations: list[dict[str, Any]] = []
    identity_transforms: list[dict[str, Any]] = []
    selector = invocation.get("identity_selector")
    selected_identity: dict[str, Any] = {"value": None, "error": None, "observed": False}
    tracked_identities: list[Any] = []
    pending_json_decodes: dict[int, dict[str, Any]] = {}
    no_value = object()
    stop_at_sink = invocation.get("stop_at_sink") is True
    stopped_at_sink = False

    class StopAtObservedSink(Exception):
        pass

    def trace(frame: Any, event: str, arg: Any) -> Any:
        frame_id = id(frame)
        frame_path = Path(frame.f_code.co_filename).resolve()
        source_call_candidate = False
        if (
            event == "call" and source_kind == "assignment_call" and source_call_name
            and frame.f_code.co_name == source_call_name.rsplit(".", 1)[-1]
        ):
            caller = frame.f_back
            source_call_candidate = bool(
                caller is not None
                and Path(caller.f_code.co_filename).resolve() == source_path
                and caller.f_lineno == source_line
            )
        is_json_loads_frame = frame.f_globals.get("__name__") == "json" and frame.f_code.co_name == "loads"
        if (
            not is_relative_to(frame_path, dataset_dir)
            and not source_call_candidate
            and frame_id not in source_frame_parents
            and frame_id not in pending_json_decodes
            and not is_json_loads_frame
        ):
            return None
        if (
            event == "call" and source_kind == "assignment_call" and source_call_name
            and frame.f_code.co_name == source_call_name.rsplit(".", 1)[-1]
        ):
            caller = frame.f_back
            caller_is_exact_source_line = bool(
                caller is not None
                and Path(caller.f_code.co_filename).resolve() == source_path
                and caller.f_lineno == source_line
            )
            if caller_is_exact_source_line:
                source_frame_parents[frame_id] = id(caller)
        if (
            event == "call" and source_kind == "entrypoint_parameter"
            and frame_path == source_path and frame.f_code.co_name == source_function_name
        ):
            candidate = frame.f_locals.get(source_symbol, no_value)
            configured_argument = bound_entrypoint.arguments.get(source_symbol, no_value)
            if candidate is not no_value:
                captured_source.update(
                    observed=True,
                    value=candidate,
                    parameter_binding_matches_entrypoint_argument=(candidate is configured_argument),
                )
                tracked, selection_error = _select_identity(candidate, selector)
                selected_identity.update(value=tracked, error=selection_error, observed=tracked is not None)
                if tracked is not None:
                    tracked_identities.append(tracked)
        if event == "call" and frame.f_globals.get("__name__") == "json" and frame.f_code.co_name == "loads":
            decode_input = frame.f_locals.get("s", no_value)
            if any(decode_input is tracked for tracked in tracked_identities):
                caller = frame.f_back
                pending_json_decodes[frame_id] = {
                    "file": Path(caller.f_code.co_filename).resolve().relative_to(dataset_dir).as_posix()
                    if caller is not None and is_relative_to(Path(caller.f_code.co_filename).resolve(), dataset_dir)
                    else None,
                    "line": caller.f_lineno if caller is not None else None,
                    "function": caller.f_code.co_name if caller is not None else None,
                    "kind": "json.loads",
                }
        elif event == "return" and frame_id in source_frame_parents:
            returned_by_caller[source_frame_parents.pop(frame_id)] = arg
        if event == "return" and frame_id in pending_json_decodes:
            transform = pending_json_decodes.pop(frame_id)
            if arg is not None:
                transformed_members = _contained_objects(arg)
                tracked_identities.extend(transformed_members)
                transform["result_type"] = type(arg).__name__
                transform["tracked_result_object_count"] = len(transformed_members)
                identity_transforms.append(transform)

        if event == "line" and frame_path == source_path:
            if frame.f_lineno == source_line:
                pending_source_lines.add(frame_id)
            elif frame_id in pending_source_lines:
                pending_source_lines.remove(frame_id)
                candidate = frame.f_locals.get(source_symbol, no_value)
                returned = returned_by_caller.pop(frame_id, no_value)
                if candidate is not no_value:
                    captured_source.update(
                        observed=True,
                        value=candidate,
                        return_identity_matches=returned is candidate,
                    )
                    tracked, selection_error = _select_identity(candidate, selector)
                    selected_identity.update(value=tracked, error=selection_error, observed=tracked is not None)
                    if tracked is not None:
                        tracked_identities.append(tracked)

        if event == "line" and selected_identity["observed"] and is_relative_to(frame_path, dataset_dir):
            locals_with_identity: dict[str, list[str]] = {}
            for name, value in frame.f_locals.items():
                paths = []
                for tracked in tracked_identities:
                    paths.extend(_identity_paths(value, tracked, str(name), set(), [10000]))
                    if len(paths) >= 8:
                        break
                if paths:
                    locals_with_identity[str(name)] = list(dict.fromkeys(paths))[:8]
            if locals_with_identity:
                observation = {
                    "file": frame_path.relative_to(dataset_dir).as_posix(),
                    "line": frame.f_lineno,
                    "function": frame.f_code.co_name,
                    "locals": locals_with_identity,
                }
                if not path_observations or path_observations[-1] != observation:
                    path_observations.append(observation)
                    if len(path_observations) > 500:
                        del path_observations[:100]

        if (
            event == "line" and frame_path == sink_path
            and frame.f_lineno == sink_line and frame.f_code.co_name == sink_scope
        ):
            argument_value = _resolve_runtime_expression(sink_argument_node, frame.f_locals, no_value)
            tracked = tracked_identities or [captured_source["value"]]
            identity_reached = (
                captured_source["observed"] and argument_value is not no_value
                and any(_contains_identity(argument_value, item, set(), [10000]) for item in tracked)
            )
            primitive_value_reached = (
                captured_source["observed"] and argument_value is not no_value
                and any(_contains_primitive_value(argument_value, item, set(), [10000]) for item in tracked)
            )
            execution_stack = []
            current = frame
            stack_budget = 32
            while current is not None and stack_budget:
                current_path = Path(current.f_code.co_filename).resolve()
                if is_relative_to(current_path, dataset_dir):
                    execution_stack.append({
                        "file": current_path.relative_to(dataset_dir).as_posix(),
                        "line": current.f_lineno,
                        "function": current.f_code.co_name,
                    })
                current = current.f_back
                stack_budget -= 1
            sink_hits.append({
                "line": frame.f_lineno,
                "scope": frame.f_code.co_name,
                "source_identity_at_argument": identity_reached,
                "source_value_contained_at_argument": primitive_value_reached,
                "source_value_match": "identity" if identity_reached else "primitive_fragment" if primitive_value_reached else None,
                "argument_type": type(argument_value).__name__ if argument_value is not no_value else None,
                "execution_stack": execution_stack,
                "identity_paths": list(dict.fromkeys(
                    path for item in tracked
                    for path in _identity_paths(argument_value, item, sink_argument, set(), [10000])
                ))[:32] if identity_reached else [],
            })
            # `stop_at_sink` is an execution-safety boundary for the exact
            # configured sink call.  Whether the source identity was proven
            # controls the report's acceptance, not whether the sink runs.
            if stop_at_sink:
                raise StopAtObservedSink()
        return trace

    sys.settrace(trace)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                result_value = entry(*call_entrypoint_args, **entrypoint_kwargs)
            except StopAtObservedSink:
                stopped_at_sink = True
                result_value = None
    finally:
        sys.settrace(None)
        if receiver_context is not None:
            receiver_context.__exit__(None, None, None)

    source_file_rel = source_path.relative_to(dataset_dir).as_posix()
    sink_file_rel = sink_path.relative_to(dataset_dir).as_posix()
    identity_at_sink = any(hit["source_identity_at_argument"] for hit in sink_hits)
    primitive_value_at_sink = any(hit["source_value_contained_at_argument"] for hit in sink_hits)
    source_hash = source_file_sha256(source_path)
    sink_hash = source_file_sha256(sink_path)
    source_binding_proven = (
        captured_source["parameter_binding_matches_entrypoint_argument"]
        if source_kind == "entrypoint_parameter"
        else captured_source["return_identity_matches"]
    )
    return {
        "schema_version": "lapis.runtime_identity_probe.v1",
        "status": "accepted" if captured_source["observed"] and source_binding_proven and (identity_at_sink or primitive_value_at_sink) else "incomplete",
        "accepted": bool(captured_source["observed"] and source_binding_proven and (identity_at_sink or primitive_value_at_sink)),
        "probe_kind": "runtime_object_identity_from_configured_source_binding_to_sink_argument",
        "entrypoint": entrypoint,
        "source": {
            "kind": source_kind,
            "file": source_file_rel,
            "line": source_line,
            "symbol": source_symbol,
            "call": source_call_name,
            "assignment_observed": source_kind == "assignment_call" and captured_source["observed"],
            "call_return_identity_matches_assignment": captured_source["return_identity_matches"],
            "parameter_binding_observed": bool(
                source_kind == "entrypoint_parameter" and captured_source["observed"]
            ),
            "parameter_binding_matches_entrypoint_argument": captured_source[
                "parameter_binding_matches_entrypoint_argument"
            ],
            "identity_selector": selector,
            "selected_identity_observed": selected_identity["observed"],
            "identity_selector_error": selected_identity["error"],
            "sha256": source_hash,
        },
        "sink": {
            "file": sink_file_rel,
            "line": sink_line,
            "callee": sink_callee,
            "argument": sink_argument,
            "invocation_count": len(sink_hits),
            "scope": sink_scope,
            "source_identity_at_argument": identity_at_sink,
            "source_value_contained_at_argument": primitive_value_at_sink,
            "sha256": sink_hash,
            "observations": sink_hits,
        },
        "identity_path_observations": path_observations,
        "identity_transforms": identity_transforms,
        "entrypoint_arguments": {
            "positional_count": len(call_entrypoint_args),
            "keyword_names": sorted(entrypoint_kwargs),
            "receiver_factory": (
                f"{receiver_factory.get('module')}.{receiver_factory.get('class')}"
                if isinstance(receiver_factory, dict) else None
            ),
        },
        "result_type": type(result_value).__name__,
        "stopped_at_sink": stopped_at_sink,
        "sink_call_prevented": stopped_at_sink,
        "limitation": (
            "proof covers this configured entrypoint execution; it follows identities through bounded built-in containers "
            "and object dictionaries, records bounded string/bytes preservation at the sink, records the exact execution "
            "stack at that sink, records json.loads only when its exact input is tracked, and binds function-parameter "
            "sources only to the configured entrypoint argument; stop_at_sink always prevents the exact configured sink "
            "call, while acceptance still requires source identity at that argument"
        ),
    }


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _callback_worker(config_path: Path) -> dict[str, Any]:
    """Exercise a real no-argument trait callback with a harmless PATH fixture."""
    config = json.loads(config_path.read_text(encoding="utf-8"))
    dataset_dir = Path(config["dataset_dir"]).resolve()
    source = config["source"]
    sink = config["sink"]
    invocation = config["invocation"]
    source_path = (dataset_dir / str(source["file"])).resolve()
    sink_path = (dataset_dir / str(sink["file"])).resolve()
    if not is_relative_to(source_path, dataset_dir) or not is_relative_to(sink_path, dataset_dir):
        raise ValueError("runtime callback probe endpoints must resolve inside the configured dataset")
    if source_path != sink_path:
        raise ValueError("runtime callback probe currently requires source and sink in one module")

    source_tree = ast.parse(source_path.read_text(encoding="utf-8"))
    source_line = int(source["line"])
    source_symbol = str(source["symbol"])
    source_assignments = [
        node for node in ast.walk(source_tree)
        if getattr(node, "lineno", None) == source_line
        and _assignment_targets(node, source_symbol)
        and isinstance(getattr(node, "value", None), ast.Call)
    ]
    if len(source_assignments) != 1:
        raise ValueError("runtime callback source is not one unambiguous call assignment")
    source_call = source_assignments[0].value
    source_call_name = _dotted_name(source_call.func)
    if not source_call_name:
        raise ValueError("runtime callback source call has no exact callee name")
    source_scope_nodes = [
        node for node in ast.walk(source_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= source_line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if not source_scope_nodes:
        raise ValueError("runtime callback source has no enclosing function")
    source_scope_node = min(
        source_scope_nodes,
        key=lambda node: int(getattr(node, "end_lineno", node.lineno)) - node.lineno,
    )
    source_scope = source_scope_node.name

    sink_tree = source_tree
    sink_line = int(sink["line"])
    expected_callee = str(sink["callee"])
    sink_expression = ast.parse(str(sink["argument"]), mode="eval").body
    sink_calls = [
        node for node in ast.walk(sink_tree)
        if isinstance(node, ast.Call) and node.lineno == sink_line
        and _dotted_name(node.func) == expected_callee
        and node.args and ast.dump(node.args[0]) == ast.dump(sink_expression)
    ]
    if len(sink_calls) != 1:
        raise ValueError("runtime callback sink does not identify one exact call argument")
    sink_call_start = sink_calls[0].lineno
    sink_call_end = int(getattr(sink_calls[0], "end_lineno", sink_call_start))
    sink_scope_nodes = [
        node for node in ast.walk(sink_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= sink_line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if not sink_scope_nodes:
        raise ValueError("runtime callback sink has no enclosing function")
    sink_scope_node = min(
        sink_scope_nodes,
        key=lambda node: int(getattr(node, "end_lineno", node.lineno)) - node.lineno,
    )
    sink_scope = sink_scope_node.name

    parents = {child: parent for parent in ast.walk(source_tree) for child in ast.iter_child_nodes(parent)}

    def owner_class(node: ast.AST) -> str | None:
        parent = parents.get(node)
        while parent is not None:
            if isinstance(parent, ast.ClassDef):
                return parent.name
            parent = parents.get(parent)
        return None

    expected_owner = str(invocation.get("owner_class") or "")
    if not expected_owner or owner_class(source_scope_node) != expected_owner or owner_class(sink_scope_node) != expected_owner:
        raise ValueError("runtime callback invocation owner does not match both configured endpoints")

    executable_name = str(invocation.get("executable_name") or "")
    if not executable_name or Path(executable_name).name != executable_name:
        raise ValueError("runtime callback executable fixture name must be a plain basename")
    if source_call_name.rsplit(".", 1)[-1] != "which" or len(source_call.args) != 1:
        raise ValueError("safe PATH fixture requires one shutil.which-style source argument")
    if not isinstance(source_call.args[0], ast.Constant) or source_call.args[0].value != executable_name:
        raise ValueError("safe PATH fixture name does not match the source which() argument")
    if expected_callee != "subprocess.Popen":
        raise ValueError("safe executable fixture is only supported for the subprocess.Popen sink")

    relative_source = source_path.relative_to(dataset_dir).with_suffix("")
    module_name = ".".join(relative_source.parts)
    module_candidates = [source_path.parent, dataset_dir]
    for path in module_candidates:
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    _ensure_importlib_resources_files_compat()
    module = importlib.import_module(module_name)
    if Path(module.__file__).resolve() != source_path:
        raise ValueError("imported callback module does not match the configured source file")
    owner = getattr(module, expected_owner, None)
    if not inspect.isclass(owner):
        raise ValueError("configured runtime callback owner is not a class in the source module")
    trigger_attribute = str(invocation.get("trigger_attribute") or "")
    if not trigger_attribute or not trigger_attribute.isidentifier():
        raise ValueError("runtime callback trigger attribute is invalid")

    source_values: list[Any] = []
    source_return_matches: list[bool] = []
    callback_stacks: list[list[dict[str, Any]]] = []
    sink_callsite_hits: list[dict[str, Any]] = []
    sink_invocations: list[dict[str, Any]] = []
    no_value = object()

    def stack_from(frame: Any) -> list[dict[str, Any]]:
        result = []
        budget = 20
        current = frame
        while current is not None and budget:
            frame_path = Path(current.f_code.co_filename).resolve()
            item: dict[str, Any] = {
                "function": current.f_code.co_name,
                "line": current.f_lineno,
            }
            if is_relative_to(frame_path, dataset_dir):
                item["file"] = frame_path.relative_to(dataset_dir).as_posix()
            result.append(item)
            current = current.f_back
            budget -= 1
        return result

    def trace(frame: Any, event: str, arg: Any) -> Any:
        frame_path = Path(frame.f_code.co_filename).resolve()
        if frame_path == source_path and event == "call" and frame.f_code.co_name == source_scope:
            stack = stack_from(frame.f_back)
            if any(item.get("file") == source_path.relative_to(dataset_dir).as_posix()
                   and item.get("function") == sink_scope for item in stack):
                callback_stacks.append(stack)
        if (frame_path == source_path and event == "line"
                and frame.f_code.co_name == source_scope and frame.f_lineno == source_line + 1):
            source_values.append(frame.f_locals.get(source_symbol, no_value))
        if (frame_path == source_path and event == "return"
                and frame.f_code.co_name == source_scope and source_values):
            source_return_matches.append(arg is source_values[-1])
        if (frame_path == sink_path and event == "line"
                and frame.f_code.co_name == sink_scope and frame.f_lineno == sink_line):
            sink_callsite_hits.append({"file": sink_path.relative_to(dataset_dir).as_posix(), "line": frame.f_lineno})
        if (event == "call" and frame.f_globals.get("__name__") == "subprocess"
                and frame.f_code.co_name == "__init__"):
            actual_args = frame.f_locals.get("args", no_value)
            caller = frame.f_back
            exact_caller = bool(
                caller is not None and Path(caller.f_code.co_filename).resolve() == sink_path
                and caller.f_code.co_name == sink_scope
                and sink_call_start <= caller.f_lineno <= sink_call_end
            )
            if isinstance(actual_args, list) and actual_args:
                sink_invocations.append({
                    "argv": actual_args,
                    "callsite_exact": exact_caller,
                    "source_identity_at_argument": bool(source_values) and actual_args[0] is source_values[-1],
                })
        return trace

    with tempfile.TemporaryDirectory(prefix="lapis-runtime-safe-executable-") as fixture_root:
        bin_dir = Path(fixture_root) / "bin"
        bin_dir.mkdir()
        executable = bin_dir / executable_name
        executable.write_text("#!/bin/sh\nprintf 'Inkscape 1.2.3\\n'\n", encoding="utf-8")
        executable.chmod(0o700)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = os.pathsep.join([str(bin_dir), old_path])
        try:
            sys.settrace(trace)
            try:
                instance = owner()
                result_value = getattr(instance, trigger_attribute)
            finally:
                sys.settrace(None)
        finally:
            os.environ["PATH"] = old_path

    source_file_rel = source_path.relative_to(dataset_dir).as_posix()
    sink_file_rel = sink_path.relative_to(dataset_dir).as_posix()
    source_observed = bool(source_values) and source_values[-1] is not no_value
    return_identity = bool(source_return_matches) and all(source_return_matches)
    callback_dispatch_exact = bool(callback_stacks)
    sink_identity = any(item.get("source_identity_at_argument") is True for item in sink_invocations)
    exact_sink = any(item.get("callsite_exact") is True for item in sink_invocations)
    accepted = bool(source_observed and return_identity and callback_dispatch_exact
                    and sink_identity and exact_sink and sink_callsite_hits)
    return {
        "schema_version": "lapis.runtime_identity_probe.v1",
        "status": "accepted" if accepted else "incomplete",
        "accepted": accepted,
        "probe_kind": "runtime_trait_default_callback_identity_to_subprocess_argument",
        "entrypoint": f"{expected_owner}.{trigger_attribute}",
        "source": {
            "file": source_file_rel,
            "line": source_line,
            "symbol": source_symbol,
            "call": source_call_name,
            "assignment_observed": source_observed,
            "call_return_identity_matches_assignment": return_identity,
            "callback_dispatch_to_sink_scope_observed": callback_dispatch_exact,
            "callback_stacks": callback_stacks,
        },
        "sink": {
            "file": sink_file_rel,
            "line": sink_line,
            "callee": expected_callee,
            "argument": str(sink["argument"]),
            "invocation_count": len(sink_invocations),
            "scope": sink_scope,
            "callsite_invocation_count": len(sink_callsite_hits),
            "callsite_exact": exact_sink,
            "source_identity_at_argument": sink_identity,
            "observations": sink_invocations,
        },
        "fixture": {
            "kind": "temporary_benign_executable",
            "name": executable_name,
            "behavior": "prints a fixed Inkscape version string; no arbitrary command is executed",
        },
        "result_type": type(result_value).__name__,
        "result_text": result_value if isinstance(result_value, str) else None,
        "limitation": "runtime witness covers this exact no-argument callback and temporary executable path; it does not establish behavior for other callback inputs",
    }


def run_python_runtime_probe(
    *,
    dataset_dir: Path,
    source: dict[str, Any],
    sink: dict[str, Any],
    entrypoint: str,
    out_path: Path,
    timeout_seconds: int = 30,
    invocation: dict[str, Any] | None = None,
    python_executable: str | Path | None = None,
) -> dict[str, Any]:
    """Execute an explicit Python entrypoint in a child process and write its identity proof."""
    dataset_dir = dataset_dir.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    config_path = out_path.with_name(f"{out_path.stem}.config.json")
    config_path.write_text(json.dumps({
        "dataset_dir": str(dataset_dir),
        "source": source,
        "sink": sink,
        "entrypoint": entrypoint,
        "invocation": invocation,
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    environment = os.environ.copy()
    core_src = str(Path(__file__).resolve().parents[1])
    existing_pythonpath = environment.get("PYTHONPATH")
    # The worker runs with ``cwd=dataset_dir``, but Python does not reliably
    # search the working directory for ``sitecustomize`` during ``-m`` startup.
    # Put the configured runtime dataset on PYTHONPATH so its sitecustomize and
    # local package tree are loaded before the Core worker module.
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(dataset_dir), core_src, existing_pythonpath])
    )
    try:
        # Keep a virtual-environment interpreter symlink intact. Resolving it
        # can bypass the environment's site-packages and silently select the
        # system Python instead.
        worker_python = Path(python_executable) if python_executable else Path(sys.executable)
        if python_executable and not worker_python.is_file():
            located_python = shutil.which(str(python_executable))
            if located_python:
                worker_python = Path(located_python)
        if not worker_python.is_file():
            raise FileNotFoundError("configured runtime probe Python executable is unavailable")
        completed = subprocess.run(
            [str(worker_python), "-m", "lapis.runtime_probe", "--worker", str(config_path)],
            cwd=dataset_dir,
            env=environment,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        report = {"schema_version": "lapis.runtime_identity_probe.v1", "status": "timeout", "accepted": False}
    else:
        if completed.returncode != 0:
            report = {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "error",
                "accepted": False,
                "worker_returncode": completed.returncode,
                "worker_error_type": "RuntimeProbeWorkerError",
                "worker_stderr_tail": completed.stderr[-2000:],
            }
        else:
            try:
                report = json.loads(completed.stdout)
                if report.get("status") == "error":
                    report["worker_python"] = str(worker_python)
            except (json.JSONDecodeError, TypeError):
                report = {
                    "schema_version": "lapis.runtime_identity_probe.v1",
                    "status": "error",
                    "accepted": False,
                    "worker_returncode": completed.returncode,
                    "worker_error_type": "InvalidWorkerOutput",
                }
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "--worker":
        return 2
    try:
        config_path = Path(sys.argv[2])
        config = json.loads(config_path.read_text(encoding="utf-8"))
        invocation = config.get("invocation") or {}
        callback_invocation = bool(invocation.get("owner_class") and invocation.get("trigger_attribute"))
        report = _callback_worker(config_path) if callback_invocation else _worker(config_path)
    except Exception as exc:
        report = {
            "schema_version": "lapis.runtime_identity_probe.v1",
            "status": "error",
            "accepted": False,
            "error_type": type(exc).__name__,
            "reason": str(exc),
            "worker_python": sys.executable,
        }
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
