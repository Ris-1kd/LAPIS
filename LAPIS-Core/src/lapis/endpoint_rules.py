"""Oracle-blind endpoint discovery and YASA rule generation."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .llm import LLMConfig, chat_text, config_from_env, extract_json_object, write_llm_artifacts
from .rule_knowledge import bundle


_SOURCE_LINE_CACHE: dict[int, tuple[str, list[str]]] = {}


SINK_SPECS = (
    ("command_injection", ("os.system", "subprocess.run", "subprocess.call", "subprocess.Popen"), 0),
    ("ssrf", ("requests.get", "requests.post", "httpx.get", "httpx.post", "client.get", "client.post"), 0),
    ("path_traversal", ("open", "os.open", "shutil.copy", "shutil.copyfile"), 0),
    ("unsafe_deserialization", ("pickle.loads", "pickle.load", "yaml.load"), 0),
    ("code_injection", ("eval", "exec"), 0),
    ("sql_injection", ("execute", "executemany", "_query"), 0),
)

SOURCE_CALLS = {
    "input", "sys.stdin.read", "sys.stdin.readline", "os.getenv", "os.environ.get",
    "request.args.get", "request.form.get", "request.json.get",
}

EXTERNAL_INPUT_MARKERS = (
    "request.args", "request.form", "request.json", "request.data", "request.files",
    "request.query_params", "request.path_params", "request.headers",
    "os.environ", "os.getenv", "sys.argv", "environ[",
)

ENTRY_DECORATORS = {
    "route", "get", "post", "put", "delete", "patch", "websocket",
    "command", "group", "callback", "task", "shared_task", "listener",
}
ENTRY_REGISTRATIONS = {
    "add_url_rule", "add_api_route", "add_route", "add_get", "add_post",
    "add_put", "add_delete", "path", "re_path", "register", "register_handler",
    "add_handler", "subscribe", "connect", "on", "set_defaults",
}
ENTRY_KEYWORDS = {"view_func", "view", "handler", "callback", "func", "endpoint"}
EXCLUDED_CONTEXT_DIRS = {"poc", "test", "tests", "__pycache__"}

GENERATOR_PROMPT = """You are LLM-A. Select endpoint rules only from the supplied pair IDs.
Use the generic vulnerability and framework background. Do not infer target CVE facts.
Each rule must contain rule_id, pair_id, reason, and evidence_refs. Return exactly {"rules": [...]}.
Prefer pairs whose trust boundary, data kind, entrypoint context, and dangerous sink position agree.
Do not emit a rule when evidence is insufficient."""

REVIEWER_PROMPT = """You are LLM-B, an independent endpoint-rule reviewer. Review each proposed
entrypoint/source/sink triple against the supplied candidate facts and generic knowledge. Do not use
target CVE knowledge. Return exactly {"reviews": [...]}. Each review must contain rule_id,
verdict supported|contradicted|unknown, issue_type, evidence_refs, reason, and revision_constraints.
Check framework registration, trust boundary, callee identity, dangerous argument position, scope,
and whether the three candidates can belong to one analysis context."""

CVE_REVIEWER_SUFFIX = """A target CVE context is supplied for this assisted configuration experiment.
Use it only to decide whether the proposed endpoint triple represents the described vulnerability path.
Reject project paths that are semantically plausible but do not fit the supplied CVE context. Return the
same review JSON schema and cite candidate IDs or source locations in evidence_refs."""

CVE_SELECTOR_PROMPT = """You are LLM-B selecting one endpoint pair for a target CVE configuration.
Choose exactly one supplied pair_id that best matches the CVE context and the candidate source evidence.
Return {"pair_id": "...", "reason": "...", "evidence_refs": ["..."]}. Return pair_id null only
when no supplied pair can represent the CVE. Do not create new endpoints or use pair IDs outside the list."""


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _call_name(node.func)
    return ""


def _import_aliases(module: ast.Module) -> dict[str, str]:
    """Map module-local import aliases to canonical qualified names."""

    aliases: dict[str, str] = {}
    for node in module.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".", 1)[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases


def _canonical_callee(callee: str, aliases: dict[str, str]) -> str:
    """Resolve the first component of a call through local import aliases."""

    first, separator, remainder = callee.partition(".")
    target = aliases.get(first)
    if target is None:
        return callee
    return f"{target}.{remainder}" if separator else target


def _segment(text: str, node: ast.AST) -> str:
    """Extract a node source segment without rescanning a large module per node."""

    if not hasattr(node, "lineno") or not hasattr(node, "end_lineno"):
        return ""
    cache_key = id(text)
    cached = _SOURCE_LINE_CACHE.get(cache_key)
    if cached is None or cached[0] is not text:
        cached = (text, text.splitlines())
        _SOURCE_LINE_CACHE[cache_key] = cached
    lines = cached[1]
    start = int(getattr(node, "lineno", 0) or 0) - 1
    end = int(getattr(node, "end_lineno", 0) or 0) - 1
    if start < 0 or end < start or end >= len(lines):
        return ""
    start_col = int(getattr(node, "col_offset", 0) or 0)
    end_col = int(getattr(node, "end_col_offset", len(lines[end])) or len(lines[end]))
    if start == end:
        return lines[start][start_col:end_col]
    return "\n".join([lines[start][start_col:], *lines[start + 1:end], lines[end][:end_col]])


def _candidate_id(role: str, file_name: str, line: int, position: str) -> str:
    digest = hashlib.sha256(f"{role}|{file_name}|{line}|{position}".encode()).hexdigest()[:12]
    return f"{role}-{digest}"


def _assignment_targets(node: ast.Assign | ast.AnnAssign) -> list[ast.Name]:
    if isinstance(node, ast.AnnAssign):
        return [node.target] if isinstance(node.target, ast.Name) else []
    return [target for target in node.targets if isinstance(target, ast.Name)]


def _external_input_kind(expression: str) -> str | None:
    normalized = expression.replace(" ", "")
    # Dataset constructors often receive externally supplied records through
    # a DataFrame-like object and immediately materialize them with to_dict.
    # Treat the resulting local records as a lifecycle source candidate; the
    # frozen manifest still decides whether it may form a benchmark pair.
    if ".to_dict(" in normalized or ".to_dict(".replace(" ", "") in normalized:
        return "dataset_record_input"
    if any(marker.replace(" ", "") in normalized for marker in EXTERNAL_INPUT_MARKERS):
        if "sys.argv" in normalized:
            return "cli_argument"
        if "os.environ" in normalized or "os.getenv" in normalized or "environ[" in normalized:
            return "environment"
        if "files" in normalized:
            return "uploaded_file"
        return "framework_request"
    return None


def _enclosing_class_name(module: ast.Module, line: int) -> str | None:
    classes = [
        node for node in ast.walk(module)
        if isinstance(node, ast.ClassDef) and node.lineno <= line <= getattr(node, "end_lineno", line)
    ]
    return min(classes, key=lambda node: getattr(node, "end_lineno", line) - node.lineno).name if classes else None


def _annotation_name(annotation: ast.AST | None) -> str | None:
    if isinstance(annotation, ast.Name):
        return annotation.id
    if isinstance(annotation, ast.Attribute):
        return annotation.attr
    if isinstance(annotation, ast.Subscript):
        slice_node = annotation.slice
        if isinstance(slice_node, ast.Tuple) and slice_node.elts:
            return _annotation_name(slice_node.elts[0])
        return _annotation_name(slice_node)
    return None


def _inferred_return_type(
    function: ast.FunctionDef | ast.AsyncFunctionDef, aliases: dict[str, str]
) -> str | None:
    """Use an explicit return annotation or a direct constructor return as a type hint."""

    annotation = _annotation_name(function.returns)
    if annotation:
        return annotation
    for node in ast.walk(function):
        if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Call):
            continue
        callee = _canonical_callee(_call_name(node.value.func), aliases)
        if callee:
            return callee.rsplit(".", 1)[-1]
    return None


def _expression_type_reference(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Call):
        callee = _canonical_callee(_call_name(node.func), aliases)
        return callee or None
    if isinstance(node, (ast.Name, ast.Attribute)):
        value = _canonical_callee(_call_name(node), aliases)
        return value or None
    return None


def _dependency_factory_name(default: ast.AST | None, aliases: dict[str, str] | None = None) -> str | None:
    if not isinstance(default, ast.Call):
        return None
    marker = _call_name(default.func).rsplit(".", 1)[-1]
    if marker not in {"Depends", "Provide", "Inject"} or not default.args:
        return None
    name = _call_name(default.args[0])
    if aliases:
        name = _canonical_callee(name, aliases)
    return name or None


def _dependency_parameter_types(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    factory_returns: dict[str, str],
    aliases: dict[str, str] | None = None,
) -> dict[str, str]:
    positional = [*function.args.posonlyargs, *function.args.args]
    defaults = [None] * (len(positional) - len(function.args.defaults)) + list(function.args.defaults)
    result = {}
    for argument, default in zip(positional, defaults):
        if argument.arg in {"self", "cls"}:
            continue
        dependency = _dependency_factory_name(default, aliases)
        resolved = _annotation_name(argument.annotation) or (factory_returns.get(dependency) if dependency else None)
        if resolved:
            result[argument.arg] = resolved
    return result


def _wrapper_summaries(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    text: str,
    file_name: str,
    owner_class: str | None,
    aliases: dict[str, str],
) -> list[dict[str, Any]]:
    """Identify direct project wrappers that forward one parameter to a known Sink."""

    parameters = [
        argument.arg
        for argument in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
        if argument.arg not in {"self", "cls"}
    ]
    result = []
    for call in [node for node in ast.walk(function) if isinstance(node, ast.Call)]:
        callee = _canonical_callee(_call_name(call.func), aliases)
        spec = _sink_spec(callee)
        if spec is None:
            continue
        threat, sink_argument = spec
        if sink_argument >= len(call.args) or not isinstance(call.args[sink_argument], ast.Name):
            continue
        parameter = call.args[sink_argument].id
        if parameter not in parameters:
            continue
        result.append({
            "name": function.name, "file": file_name, "line": function.lineno,
            "owner_class": owner_class,
            "parameter": parameter, "parameter_index": parameters.index(parameter),
            "threat_kind": threat, "inner_callee": callee,
            "inner_line": call.lineno, "inner_evidence": _segment(text, call),
        })
    return result


def _enclosing_function(module: ast.Module, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    functions = [
        node for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= getattr(node, "end_lineno", line)
    ]
    return min(functions, key=lambda node: getattr(node, "end_lineno", line) - node.lineno) if functions else None


def _enclosing_from_functions(
    functions: list[ast.FunctionDef | ast.AsyncFunctionDef], line: int
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    matches = [
        node for node in functions
        if node.lineno <= line <= getattr(node, "end_lineno", line)
    ]
    return min(matches, key=lambda node: getattr(node, "end_lineno", line) - node.lineno) if matches else None


def _sink_spec(callee: str) -> tuple[str, int] | None:
    for threat, names, argument in SINK_SPECS:
        if any(callee == name or callee.endswith("." + name) or callee.rsplit(".", 1)[-1] == name for name in names):
            return threat, argument
    return None


def _registered_function_names(module: ast.Module) -> set[str]:
    """Collect callback names from common framework registration calls."""

    names = set()
    for call in [node for node in ast.walk(module) if isinstance(node, ast.Call)]:
        callee = _call_name(call.func).rsplit(".", 1)[-1]
        if callee not in ENTRY_REGISTRATIONS:
            continue
        for keyword in call.keywords:
            if keyword.arg in ENTRY_KEYWORDS and isinstance(keyword.value, (ast.Name, ast.Attribute)):
                names.add(_call_name(keyword.value).rsplit(".", 1)[-1])
        for argument in call.args:
            if isinstance(argument, (ast.Name, ast.Attribute)):
                names.add(_call_name(argument).rsplit(".", 1)[-1])
    return names


def _function_key(file_name: str, function: str) -> str:
    return f"{file_name}::{function}"


def _module_name(file_name: str) -> str:
    path = file_name[:-3] if file_name.endswith(".py") else file_name
    if path.endswith("/__init__"):
        path = path[:-9]
    return path.replace("/", ".")


def _reachable(graph: dict[str, set[str]], source: str, target: str, limit: int = 8) -> bool:
    if source == target:
        return True
    visited = {source}
    frontier = {source}
    for _ in range(limit):
        next_frontier = {child for node in frontier for child in graph.get(node, set()) if child not in visited}
        if target in next_frontier:
            return True
        if not next_frontier:
            break
        visited.update(next_frontier)
        frontier = next_frontier
    return False


def _build_endpoint_pairs(candidates: dict[str, Any], graph: dict[str, set[str]]) -> list[dict[str, Any]]:
    """Score endpoint triples using bounded local call-context evidence."""

    pairs = []
    reachability: dict[tuple[str, str], bool] = {}

    def reaches(source: str, target: str) -> bool:
        key = (source, target)
        if key not in reachability:
            reachability[key] = _reachable(graph, source, target)
        return reachability[key]

    for entry in candidates["entrypoints"]:
        entry_key = _function_key(entry["file"], entry["function"])
        source_rows = []
        for source in candidates["sources"]:
            source_key = _function_key(source["file"], source["function"])
            source_bound = source.get("entrypoint_id") == entry["id"] or reaches(entry_key, source_key)
            if not source_bound:
                continue
            source_rows.append((source, source_key))
        sink_rows = []
        for sink in candidates["sinks"]:
            if sink.get("argument_is_constant"):
                continue
            sink_key = _function_key(sink["file"], sink["function"])
            if reaches(entry_key, sink_key):
                sink_rows.append((sink, sink_key))
        for source, source_key in source_rows[:120]:
            for sink, sink_key in sink_rows[:120]:
                if sink.get("argument_is_constant"):
                    continue
                sink_reachable = True
                same_function = source_key == sink_key
                same_file = source["file"] == sink["file"]
                score = 4
                reasons = ["source is bound to the selected entrypoint"]
                if sink_reachable:
                    score += 4
                    reasons.append("sink function is reachable in the bounded local call graph")
                if same_function:
                    score += 4
                    reasons.append("source and sink are in the same function")
                if same_file:
                    score += 1
                    reasons.append("source and sink are in the same module")
                if not sink_reachable and not same_function:
                    continue
                pair_id = "pair-" + hashlib.sha256(
                    f"{entry['id']}|{source['id']}|{sink['id']}".encode()
                ).hexdigest()[:12]
                pairs.append({
                    "id": pair_id, "entrypoint_id": entry["id"], "source_id": source["id"],
                    "sink_id": sink["id"], "threat_kind": sink["threat_kind"],
                    "score": score, "reasons": reasons,
                })
    return sorted(pairs, key=lambda item: (-item["score"], item["id"]))[:300]


def _callgraph_context(dataset_dir: Path, callgraph_path: Path | None) -> dict[str, Any]:
    """Extract bounded dynamic-dispatch evidence from a YASA call graph."""

    if callgraph_path is None or not callgraph_path.is_file():
        return {"available": False, "symbolic_calls": []}
    try:
        graph = json.loads(callgraph_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False, "symbolic_calls": []}
    nodes = graph.get("nodes") or {}
    edges = graph.get("edges") or {}
    rows = []
    for edge in edges.values():
        if not isinstance(edge, dict):
            continue
        target = nodes.get(edge.get("targetNodeId")) or {}
        if target.get("funcDef"):
            continue
        callsite = edge.get("callSite") or {}
        location = callsite.get("loc") or {}
        start = location.get("start") or {}
        sourcefile = str(location.get("sourcefile") or "").replace("\\", "/")
        try:
            relative = Path(sourcefile).resolve().relative_to(dataset_dir.resolve()).as_posix()
        except (ValueError, OSError):
            relative = sourcefile.lstrip("/")
        rows.append({
            "file": relative, "line": int(start.get("line") or 0),
            "source_node": str(edge.get("sourceNodeId") or ""),
            "symbolic_target": str(edge.get("targetNodeId") or ""),
            "callsite": callsite.get("text") or callsite.get("name") or "",
        })
    rows.sort(key=lambda item: (item["file"], item["line"], item["symbolic_target"]))
    return {"available": True, "symbolic_calls": rows[:100]}


def index_endpoint_candidates(
    dataset_dir: Path, max_files: int = 2000, callgraph_path: Path | None = None
) -> dict[str, Any]:
    """Build deterministic entrypoint, source, and sink candidates from Python ASTs."""

    dataset = dataset_dir.resolve()
    candidates: dict[str, list[dict[str, Any]]] = {"entrypoints": [], "sources": [], "sinks": []}
    function_records: dict[str, set[str]] = {}
    simple_targets: dict[str, set[str]] = {}
    function_parameters: dict[str, list[str]] = {}
    function_locations: dict[str, int] = {}
    function_parameter_types: dict[str, dict[str, str]] = {}
    function_owners: dict[str, str | None] = {}
    dependency_requests: list[tuple[str, str, str]] = []
    local_type_requests: list[tuple[str, str, str]] = []
    factory_returns: dict[str, str] = {}
    factory_return_names: dict[str, set[str]] = {}
    module_instance_types: dict[str, str] = {}
    class_bases: dict[str, set[str]] = {}
    class_field_types: dict[str, dict[str, str]] = {}
    wrapper_definitions: list[dict[str, Any]] = []
    wrapper_calls: list[dict[str, Any]] = []
    files = [
        path for path in sorted(dataset.rglob("*.py"))
        if not any(part.casefold() in EXCLUDED_CONTEXT_DIRS for part in path.relative_to(dataset).parts)
    ][:max_files]
    for path in files:
        relative = path.relative_to(dataset).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            module = ast.parse(text)
        except (OSError, SyntaxError, ValueError):
            continue
        registered_names = _registered_function_names(module)
        aliases = _import_aliases(module)
        functions = [node for node in ast.walk(module) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        local_factory_returns = {
            function.name: returned
            for function in functions
            if (returned := _inferred_return_type(function, aliases)) is not None
        }
        module_name = _module_name(relative)
        for class_node in [node for node in ast.walk(module) if isinstance(node, ast.ClassDef)]:
            class_bases.setdefault(class_node.name, set()).update(
                _canonical_callee(_call_name(base), aliases).rsplit(".", 1)[-1]
                for base in class_node.bases if _call_name(base)
            )
            class_field_types.setdefault(class_node.name, {})
        for assignment in [node for node in module.body if isinstance(node, (ast.Assign, ast.AnnAssign))]:
            reference = _expression_type_reference(assignment.value, aliases)
            if reference is None:
                continue
            for target in _assignment_targets(assignment):
                qualified = f"{module_name}.{target.id}" if module_name else target.id
                module_instance_types[qualified] = reference.rsplit(".", 1)[-1]
        for function_name, annotation in local_factory_returns.items():
            qualified = f"{module_name}.{function_name}" if module_name else function_name
            factory_returns[qualified] = annotation
            factory_return_names.setdefault(function_name, set()).add(annotation)
        for function in functions:
            key = _function_key(relative, function.name)
            function_parameters[key] = [
                argument.arg
                for argument in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
                if argument.arg not in {"self", "cls"}
            ]
            function_locations[key] = function.lineno
            owner = _enclosing_class_name(module, function.lineno)
            function_owners[key] = owner
            function_parameter_types[key] = {
                argument.arg: annotation
                for argument in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
                if argument.arg not in {"self", "cls"}
                if (annotation := _annotation_name(argument.annotation)) is not None
            }
            function_parameter_types[key].update(_dependency_parameter_types(function, local_factory_returns, aliases))
            positional = [*function.args.posonlyargs, *function.args.args]
            defaults = [None] * (len(positional) - len(function.args.defaults)) + list(function.args.defaults)
            for argument, default in zip(positional, defaults):
                factory = _dependency_factory_name(default, aliases)
                if factory and argument.arg not in {"self", "cls"}:
                    dependency_requests.append((key, argument.arg, factory))
            for assignment in [node for node in ast.walk(function) if isinstance(node, (ast.Assign, ast.AnnAssign))]:
                reference = _expression_type_reference(assignment.value, aliases)
                if reference is None:
                    continue
                targets = _assignment_targets(assignment)
                if isinstance(assignment, ast.Assign):
                    targets += [target for target in assignment.targets if isinstance(target, ast.Attribute)]
                if isinstance(assignment, ast.AnnAssign) and isinstance(assignment.target, ast.Attribute):
                    targets += [assignment.target]
                for target in targets:
                    target_name = _call_name(target)
                    if not target_name:
                        continue
                    local_type_requests.append((key, target_name, reference))
            simple_targets.setdefault(function.name, set()).add(key)
            function_records[key] = {
                _canonical_callee(_call_name(call.func), aliases).rsplit(".", 1)[-1]
                for call in ast.walk(function) if isinstance(call, ast.Call) and _call_name(call.func)
            }
            wrapper_definitions.extend(_wrapper_summaries(function, text, relative, owner, aliases))
        sink_bearing_functions = set()
        for call in [node for node in ast.walk(module) if isinstance(node, ast.Call)]:
            if _sink_spec(_canonical_callee(_call_name(call.func), aliases)) is None:
                continue
            owner = _enclosing_from_functions(functions, call.lineno)
            if owner is not None:
                sink_bearing_functions.add(owner.name)
        entry_functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        for function in functions:
            decorators = [_call_name(item).rsplit(".", 1)[-1] for item in function.decorator_list]
            registered = any(name in ENTRY_DECORATORS for name in decorators)
            conventional = function.name in {"main", "cli", "handle", "handler", "run"}
            registered_by_call = function.name in registered_names
            security_api = not function.name.startswith("_") and function.name in sink_bearing_functions
            constructor_lifecycle = function.name == "__init__" and any(
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Call)
                and _call_name(node.value.func).endswith(("to_dict", "to_json", "read_csv", "read_json"))
                for node in ast.walk(function)
            )
            if not (registered or registered_by_call or conventional or security_api or constructor_lifecycle):
                continue
            evidence = _segment(text, function.decorator_list[0]) if function.decorator_list else f"def {function.name}"
            entry_id = _candidate_id("entry", relative, function.lineno, function.name)
            candidates["entrypoints"].append({
                "id": entry_id, "file": relative, "line": function.lineno,
                "end_line": getattr(function, "end_lineno", function.lineno),
                "function": function.name, "async": isinstance(function, ast.AsyncFunctionDef),
                "registration_evidence": (
                    "public function containing a security-sensitive call" if security_api
                    else "constructor lifecycle transforms external dataset data" if constructor_lifecycle
                    else evidence if not registered_by_call else "framework registration call"
                ),
                "decorators": decorators, "registered_by_call": registered_by_call,
                "security_api": security_api,
            })
            entry_functions.append(function)
            for argument in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]:
                if argument.arg in {"self", "cls"}:
                    continue
                candidates["sources"].append({
                    "id": _candidate_id("source", relative, argument.lineno, f"parameter.{argument.arg}"),
                    "file": relative, "line": argument.lineno, "function": function.name,
                    "kind": "parameter", "symbol": argument.arg,
                    "position": f"parameter.{argument.arg}", "entrypoint_id": entry_id,
                    "evidence": f"registered entrypoint parameter {argument.arg}",
                })
        entry_ids_by_function: dict[str, list[str]] = {}
        for entry in candidates["entrypoints"]:
            if entry["file"] == relative:
                entry_ids_by_function.setdefault(entry["function"], []).append(entry["id"])
        for function in functions:
            entry_ids = entry_ids_by_function.get(function.name, [])
            if not entry_ids:
                continue
            for assignment in [node for node in ast.walk(function) if isinstance(node, (ast.Assign, ast.AnnAssign))]:
                value = assignment.value
                expression = _segment(text, value)
                kind = _external_input_kind(expression)
                if kind is None:
                    continue
                for target in _assignment_targets(assignment):
                    candidates["sources"].append({
                        "id": _candidate_id("source", relative, assignment.lineno, f"local.{target.id}"),
                        "file": relative, "line": assignment.lineno, "function": function.name,
                        "kind": kind, "symbol": target.id, "position": f"local.{target.id}",
                        "entrypoint_id": entry_ids[0], "evidence": _segment(text, assignment),
                    })
        for call in [node for node in ast.walk(module) if isinstance(node, ast.Call)]:
            callee = _canonical_callee(_call_name(call.func), aliases)
            function = _enclosing_from_functions(functions, call.lineno)
            function_name = function.name if function else "<module>"
            wrapper_calls.append({
                "callee": callee.rsplit(".", 1)[-1], "file": relative,
                "line": call.lineno, "function": function_name,
                "caller_key": _function_key(relative, function_name),
                "receiver_name": (
                    call.func.value.id
                    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
                    else None
                ),
                "args": call.args, "arg_texts": [_segment(text, argument) for argument in call.args],
                "evidence": _segment(text, call),
            })
            if callee in SOURCE_CALLS:
                entry_ids = entry_ids_by_function.get(function_name, [])
                candidates["sources"].append({
                    "id": _candidate_id("source", relative, call.lineno, "return_value"),
                    "file": relative, "line": call.lineno, "function": function_name,
                    "kind": "call_return", "callee": callee, "position": "return_value",
                    "entrypoint_id": entry_ids[0] if entry_ids else None,
                    "evidence": _segment(text, call),
                })
            spec = _sink_spec(callee)
            if spec is None:
                continue
            threat, argument_index = spec
            position = f"argument.arg{argument_index}"
            match_callee = callee
            include_receiver = False
            if argument_index < len(call.args):
                argument = call.args[argument_index]
            elif (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Call)
                and call.func.value.args
                and call.func.attr in {"open", "read_text", "read_bytes", "write_text", "write_bytes"}
            ):
                argument = call.func.value.args[0]
                position = "receiver.constructor.arg0"
                include_receiver = True
            elif (
                isinstance(call.func, ast.Attribute)
                and call.func.attr in {"open", "read_text", "read_bytes", "write_text", "write_bytes"}
                and isinstance(call.func.value, (ast.Name, ast.Attribute))
            ):
                argument = call.func.value
                position = "receiver"
                include_receiver = True
            else:
                continue
            candidates["sinks"].append({
                "id": _candidate_id("sink", relative, call.lineno, position),
                "file": relative, "line": call.lineno, "function": function_name,
                "callee": callee, "threat_kind": threat,
                "position": position, "argument_index": argument_index,
                "include_receiver": include_receiver, "match_callee": match_callee,
                "argument": _segment(text, argument), "evidence": _segment(text, call),
                "argument_is_constant": isinstance(argument, ast.Constant),
            })
        _SOURCE_LINE_CACHE.pop(id(text), None)
    for function_key, parameter, factory in dependency_requests:
        resolved = factory_returns.get(factory)
        if resolved is None:
            short_name = factory.rsplit(".", 1)[-1]
            candidates_for_name = factory_return_names.get(short_name, set())
            if len(candidates_for_name) == 1:
                resolved = next(iter(candidates_for_name))
        if resolved:
            function_parameter_types.setdefault(function_key, {}).setdefault(parameter, resolved)

    def resolve_type_reference(function_key: str, reference: str) -> str | None:
        if reference in module_instance_types:
            return module_instance_types[reference]
        owner = function_owners.get(function_key)
        if owner and reference.startswith("self."):
            field = reference.split(".", 1)[1]
            return class_field_types.get(owner, {}).get(field)
        short = reference.rsplit(".", 1)[-1]
        return short if short else None

    for function_key, target, reference in local_type_requests:
        owner = function_owners.get(function_key)
        resolved = resolve_type_reference(function_key, reference)
        if resolved is None:
            continue
        if owner and target.startswith("self."):
            class_field_types.setdefault(owner, {})[target.split(".", 1)[1]] = resolved
        else:
            function_parameter_types.setdefault(function_key, {})[target] = resolved

    def receiver_matches(owner_class: str | None, receiver_type: str | None) -> bool:
        if owner_class is None or receiver_type is None:
            return False
        pending = [receiver_type]
        seen = set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            if current == owner_class:
                return True
            pending.extend(class_bases.get(current, set()))
        return False

    known_wrappers = list(wrapper_definitions)
    known_keys = {
        (item["file"], item["name"], item["parameter"], item["threat_kind"])
        for item in known_wrappers
    }
    for depth in range(1, 4):
        wrappers_by_name: dict[str, list[dict[str, Any]]] = {}
        for wrapper in known_wrappers:
            wrappers_by_name.setdefault(wrapper["name"], []).append(wrapper)
        additions = []
        for call in wrapper_calls:
            definitions = wrappers_by_name.get(call["callee"], [])
            if len(definitions) != 1:
                continue
            definition = definitions[0]
            argument_index = definition["parameter_index"]
            parameters = function_parameters.get(call["caller_key"], [])
            if argument_index >= len(call["args"]) or not parameters:
                continue
            argument = call["args"][argument_index]
            if not isinstance(argument, ast.Name) or argument.id not in parameters:
                continue
            key = (call["file"], call["function"], argument.id, definition["threat_kind"])
            if key in known_keys:
                continue
            known_keys.add(key)
            additions.append({
                "name": call["function"], "file": call["file"],
                "line": function_locations.get(call["caller_key"], call["line"]),
                "parameter": argument.id, "parameter_index": parameters.index(argument.id),
                "threat_kind": definition["threat_kind"],
                "owner_class": None,
                "inner_callee": definition["inner_callee"],
                "inner_line": definition["inner_line"], "inner_evidence": definition["inner_evidence"],
                "wrapper_depth": depth,
                "wrapper_chain": [call["evidence"], *definition.get("wrapper_chain", [])],
            })
        if not additions:
            break
        known_wrappers.extend(additions)
    wrappers_by_name: dict[str, list[dict[str, Any]]] = {}
    for wrapper in known_wrappers:
        wrappers_by_name.setdefault(wrapper["name"], []).append(wrapper)
    for call in wrapper_calls:
        definitions = wrappers_by_name.get(call["callee"], [])
        receiver_type = function_parameter_types.get(call["caller_key"], {}).get(call.get("receiver_name"))
        if len(definitions) != 1 and receiver_type:
            definitions = [item for item in definitions if receiver_matches(item.get("owner_class"), receiver_type)]
        if len(definitions) != 1:
            continue
        wrapper = definitions[0]
        index = wrapper["parameter_index"]
        if index >= len(call["args"]):
            continue
        argument = call["args"][index]
        candidates["sinks"].append({
            "id": _candidate_id("sink", call["file"], call["line"], f"wrapper.arg{index}"),
            "file": call["file"], "line": call["line"], "function": call["function"],
            "callee": wrapper["name"], "threat_kind": wrapper["threat_kind"],
            "position": f"argument.arg{index}", "argument_index": index,
            "include_receiver": False, "match_callee": wrapper["name"],
            "receiver_type": receiver_type,
            "argument": call["arg_texts"][index] or getattr(argument, "id", ""),
            "evidence": call["evidence"], "argument_is_constant": isinstance(argument, ast.Constant),
            "wrapper_sink": {
                "file": wrapper["file"], "line": wrapper["line"], "parameter": wrapper["parameter"],
                "inner_callee": wrapper["inner_callee"], "inner_line": wrapper["inner_line"],
                "inner_evidence": wrapper["inner_evidence"],
                "wrapper_depth": wrapper.get("wrapper_depth", 0),
                "wrapper_chain": wrapper.get("wrapper_chain", []),
                "receiver_type": receiver_type,
            },
        })
    for values in candidates.values():
        values.sort(key=lambda item: (item["file"], item["line"], item["id"]))
    graph: dict[str, set[str]] = {}
    for function, calls in function_records.items():
        local_file = function.split("::", 1)[0]
        for call in calls:
            targets = simple_targets.get(call, set())
            local_targets = {target for target in targets if target.split("::", 1)[0] == local_file}
            graph.setdefault(function, set()).update(local_targets or (targets if len(targets) == 1 else set()))
    pairs = _build_endpoint_pairs(candidates, graph)
    return {
        "schema_version": "lapis.endpoint_candidates.v1",
        "dataset_dir": str(dataset), "files_indexed": len(files), **candidates,
        "pairs": pairs, "callgraph_context": _callgraph_context(dataset, callgraph_path),
    }


def _candidate_maps(index: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for key in ("entrypoints", "sources", "sinks") for item in index.get(key, [])}


def _prompt_candidates(
    index: dict[str, Any], max_pairs: int = 80, excluded_pair_ids: set[str] | None = None
) -> dict[str, Any]:
    """Send LLM-A only the highest-scoring deterministic pairs and their endpoints."""

    excluded = excluded_pair_ids or set()
    pairs = [pair for pair in index.get("pairs") or [] if pair["id"] not in excluded][:max_pairs]
    used = {
        identifier
        for pair in pairs
        for identifier in (pair["entrypoint_id"], pair["source_id"], pair["sink_id"])
    }
    return {
        "pairs": pairs,
        "entrypoints": [item for item in index.get("entrypoints", []) if item["id"] in used],
        "sources": [item for item in index.get("sources", []) if item["id"] in used],
        "sinks": [item for item in index.get("sinks", []) if item["id"] in used],
        "callgraph_context": index.get("callgraph_context", {"available": False, "symbolic_calls": []}),
    }


def _validate_rules(
    response: dict[str, Any], index: dict[str, Any], excluded_pair_ids: set[str] | None = None,
    allowed_pair_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    rules = response.get("rules")
    if not isinstance(rules, list):
        raise ValueError("LLM-A response must contain rules")
    candidates = _candidate_maps(index)
    pairs = {item["id"]: item for item in index.get("pairs", [])}
    excluded = excluded_pair_ids or set()
    result = []
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or not all(key in rule for key in (
            "rule_id", "pair_id", "reason", "evidence_refs"
        )):
            raise ValueError("incomplete LLM-A endpoint rule")
        rule_id = str(rule["rule_id"])
        if not rule_id or rule_id in seen:
            raise ValueError("duplicate or empty endpoint rule ID")
        seen.add(rule_id)
        pair = pairs.get(rule["pair_id"])
        if pair is None:
            raise ValueError("endpoint rule references a pair outside the deterministic index")
        if pair["id"] in excluded:
            raise ValueError("endpoint rule repeats a pair rejected by independent review")
        if allowed_pair_ids is not None and pair["id"] not in allowed_pair_ids:
            raise ValueError("endpoint rule does not match the LLM-B selected CVE pair")
        entry = candidates.get(pair["entrypoint_id"])
        source = candidates.get(pair["source_id"])
        sink = candidates.get(pair["sink_id"])
        if not entry or not source or not sink:
            raise ValueError("endpoint rule references a candidate outside the index")
        if not entry["id"].startswith("entry-") or not source["id"].startswith("source-") or not sink["id"].startswith("sink-"):
            raise ValueError("endpoint candidate role mismatch")
        if sink.get("argument_is_constant"):
            raise ValueError("constant-valued sink candidate cannot form an endpoint rule")
        result.append({
            **rule, "threat_kind": pair["threat_kind"],
            "entrypoint_id": pair["entrypoint_id"], "source_id": pair["source_id"],
            "sink_id": pair["sink_id"], "pair_score": pair["score"],
            "pair_reasons": pair["reasons"], "entrypoint": entry, "source": source, "sink": sink,
        })
    return result


def _review_rules(
    rules: list[dict[str, Any]], knowledge: dict[str, Any], config: LLMConfig,
    cve_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    prompt = REVIEWER_PROMPT
    if cve_context is not None:
        prompt += "\n\n" + CVE_REVIEWER_SUFFIX
    raw = chat_text(prompt + "\n\n" + json.dumps({
        "knowledge": knowledge, "rules": rules, "cve_context": cve_context,
    }, ensure_ascii=False), config)
    response = extract_json_object(raw)
    reviews = response.get("reviews")
    if not isinstance(reviews, list):
        raise ValueError("LLM-B response must contain reviews")
    expected = {rule["rule_id"] for rule in rules}
    by_id = {}
    invalid_reviews = []
    for review in reviews:
        if not isinstance(review, dict) or review.get("rule_id") not in expected or review.get("rule_id") in by_id:
            invalid_reviews.append(review)
            continue
        if review.get("verdict") not in {"supported", "contradicted", "unknown"}:
            invalid_reviews.append(review)
            continue
        if not isinstance(review.get("evidence_refs"), list) or not isinstance(review.get("revision_constraints"), list):
            invalid_reviews.append(review)
            continue
        by_id[review["rule_id"]] = review
    missing = sorted(expected - by_id.keys())
    status = "accepted" if not missing and not invalid_reviews and all(item.get("verdict") == "supported" for item in by_id.values()) else "needs_revision"
    return {"status": status, "reviews": [by_id[key] for key in sorted(by_id)], "missing_rule_ids": missing, "invalid_reviews": invalid_reviews, "raw": raw}


def _select_cve_pair(
    candidates: dict[str, Any], cve_context: dict[str, Any], config: LLMConfig
) -> tuple[str | None, dict[str, Any], str]:
    raw = chat_text(CVE_SELECTOR_PROMPT + "\n\n" + json.dumps({
        "cve_context": cve_context, "candidates": candidates,
    }, ensure_ascii=False), config)
    response = extract_json_object(raw)
    pair_id = response.get("pair_id")
    valid = {pair["id"] for pair in candidates.get("pairs") or []}
    if pair_id is not None and pair_id not in valid:
        raise ValueError("LLM-B selected a CVE pair outside the supplied candidates")
    if not isinstance(response.get("reason"), str) or not isinstance(response.get("evidence_refs"), list):
        raise ValueError("invalid LLM-B CVE pair selection")
    return pair_id, response, raw


def _compile_yasa_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output = []
    for rule in rules:
        entry, source, sink = rule["entrypoint"], rule["source"], rule["sink"]
        sources: dict[str, list[dict[str, Any]]]
        if source["kind"] == "parameter":
            sources = {"TaintSource": [{
                "path": source["symbol"], "kind": "PYTHON_INPUT",
                "scopeFile": "/" + source["file"], "scopeFunc": source["function"],
                "locStart": source["line"], "locEnd": source["line"],
                "attribute": f"oracle-blind {rule['threat_kind']} source",
            }]}
        else:
            sources = {"FuncCallReturnValueTaintSource": [{
                "fsig": source["callee"], "values": ["0"],
                "scopeFile": "/" + source["file"], "scopeFunc": source["function"],
            }]}
        output.append({
            "checkerIds": ["taint_flow_python_input"],
            "entrypoints": [{
                "filePath": "/" + entry["file"], "functionName": entry["function"],
                "attribute": f"oracle-blind {rule['threat_kind']} entrypoint",
            }],
            "sources": sources,
            "sinks": {"FuncCallTaintSink": [{
                "fsig": sink["callee"], "args": [str(sink["argument_index"])],
                **({"includeReceiver": True, "args": []} if sink.get("include_receiver") else {}),
                "scopeFile": "/" + sink["file"], "scopeFunc": sink["function"],
                "locStart": sink["line"], "locEnd": sink["line"],
                "attribute": f"oracle-blind {rule['threat_kind']} sink",
            }]},
            "sanitizers": [], "outputAtTaint": {"traceStrategy": "full"},
        })
    return output


def generate_endpoint_rules(
    dataset_dir: Path,
    out_dir: Path,
    generator_config: LLMConfig,
    reviewer_config: LLMConfig,
    max_attempts: int = 3,
    max_files: int = 2000,
    initial_feedback: dict[str, Any] | None = None,
    previous_rules: list[dict[str, Any]] | None = None,
    single_rule: bool = False,
    callgraph_path: Path | None = None,
    cve_context_path: Path | None = None,
    frozen_endpoints: dict[str, Any] | None = None,
) -> Path:
    """Generate, independently review, freeze, and compile endpoint rules."""

    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    index = index_endpoint_candidates(dataset_dir, max_files=max_files, callgraph_path=callgraph_path)
    if frozen_endpoints:
        source = frozen_endpoints.get("source") or {}
        sink = frozen_endpoints.get("sink") or {}
        sources = {item["id"]: item for item in index.get("sources") or []}
        sinks = {item["id"]: item for item in index.get("sinks") or []}
        index["pairs"] = [
            pair for pair in index.get("pairs") or []
            if (candidate_source := sources.get(pair.get("source_id")))
            and (candidate_sink := sinks.get(pair.get("sink_id")))
            and candidate_source.get("file") == source.get("file")
            and candidate_sink.get("file") == sink.get("file")
            and candidate_sink.get("callee") == sink.get("callee")
        ]
    knowledge = bundle()
    cve_context = None
    if cve_context_path is not None:
        cve_context = json.loads(cve_context_path.read_text(encoding="utf-8"))
        if not isinstance(cve_context, dict):
            raise ValueError("CVE context must be a JSON object")
    (out / "candidates.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    feedback: dict[str, Any] | None = initial_feedback
    previous_fingerprint = None
    accepted_rules: list[dict[str, Any]] | None = None
    excluded_pair_ids: set[str] = set()
    for attempt in range(1, max_attempts + 1):
        prompt_candidates = _prompt_candidates(index, excluded_pair_ids=excluded_pair_ids)
        if not prompt_candidates["pairs"]:
            feedback = {"status": "all_candidate_pairs_excluded", "reviews": []}
            break
        allowed_pair_ids = None
        if cve_context is not None:
            pair_id, selection, selection_raw = _select_cve_pair(prompt_candidates, cve_context, reviewer_config)
            write_llm_artifacts(out / f"cve_selection.attempt-{attempt}.json", selection, selection_raw)
            if pair_id is None:
                feedback = {"status": "no_cve_matching_pair", "reviews": [selection]}
                break
            allowed_pair_ids = {pair_id}
            prompt_candidates = _prompt_candidates(
                {**index, "pairs": [pair for pair in prompt_candidates["pairs"] if pair["id"] == pair_id]},
                max_pairs=1,
            )
        prompt = GENERATOR_PROMPT + "\n\n" + json.dumps({
            "knowledge": knowledge, "candidates": prompt_candidates,
            "previous_review": feedback,
            "previous_rules": previous_rules or [],
            "excluded_pair_ids": sorted(excluded_pair_ids),
            "frozen_endpoints": frozen_endpoints,
            "selection_constraint": "return exactly one best-supported rule" if single_rule else "return all supported rules",
        }, ensure_ascii=False)
        raw = chat_text(prompt, generator_config)
        response = extract_json_object(raw)
        rules = _validate_rules(response, index, excluded_pair_ids, allowed_pair_ids)
        if single_rule and len(rules) != 1:
            raise ValueError("benchmark endpoint generation requires exactly one rule")
        fingerprint = hashlib.sha256(json.dumps(rules, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        write_llm_artifacts(out / f"rules.attempt-{attempt}.json", {"rules": rules, "fingerprint": fingerprint}, raw)
        if fingerprint == previous_fingerprint:
            feedback = {"status": "duplicate_rule_set", "reviews": []}
            break
        previous_fingerprint = fingerprint
        review = _review_rules(rules, knowledge, reviewer_config, cve_context)
        write_llm_artifacts(
            out / f"review.attempt-{attempt}.json",
            {key: value for key, value in review.items() if key != "raw"},
            review["raw"],
        )
        if review["status"] == "accepted":
            accepted_rules = rules
            feedback = review
            break
        by_rule_id = {rule["rule_id"]: rule["pair_id"] for rule in rules}
        excluded_pair_ids.update(
            by_rule_id[review_item["rule_id"]]
            for review_item in review["reviews"]
            if review_item["verdict"] in {"contradicted", "unknown"}
        )
        feedback = review
    freeze = {
        "schema_version": "lapis.endpoint_rule_freeze.v1",
        "status": "accepted" if accepted_rules is not None else "unresolved",
        "knowledge_version": knowledge["version"],
        "knowledge_sha256": knowledge["sha256"],
        "rule_generation_mode": "cve_assisted" if cve_context is not None else "oracle_blind",
        "cve_context_sha256": (
            hashlib.sha256(cve_context_path.read_bytes()).hexdigest() if cve_context_path is not None else None
        ),
        "rules": accepted_rules or [],
        "final_review": feedback,
        "runtime_feedback": initial_feedback,
    }
    freeze_path = out / "frozen_rules.json"
    freeze_path.write_text(json.dumps(freeze, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    freeze_path.with_suffix(".sha256").write_text(hashlib.sha256(freeze_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    if accepted_rules is not None:
        (out / "yasa-rules.json").write_text(
            json.dumps(_compile_yasa_rules(accepted_rules), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return freeze_path


def baseline_match_feedback(
    summary: dict[str, Any], endpoint_probe: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """Create bounded endpoint revision feedback from YASA baseline counters."""

    counts = {
        "entrypoints": int(summary.get("entryPointCount", 0) or 0),
        "sources": int(summary.get("markedSourceCount", 0) or 0),
        "sinks": int(summary.get("matchedSinkCount", 0) or 0),
    }
    missing = [name for name, count in counts.items() if count == 0]
    if not missing:
        return None
    role_states = (endpoint_probe or {}).get("role_states") or {}
    invalid_roles = [role for role in missing if role_states.get(role) == "rule_anchor_invalid"]
    return {
        "status": "rule_anchor_invalid" if invalid_roles else "runtime_endpoint_unreached_or_unmatched",
        "counts": counts,
        "missing_roles": missing,
        "rule_anchor_invalid_roles": invalid_roles,
        "static_role_states": role_states,
        "revision_constraints": [
            "Preserve endpoint items whose role has a nonzero match count.",
            "For zero-count roles, select a candidate with exact staged path, function, and supported position.",
            "If the static anchor is valid but runtime matching is zero, prefer a YASA-expressible equivalent position or report unknown instead of changing unrelated endpoints.",
            "Do not use target CVE information or candidates outside the supplied index.",
        ],
    }


def baseline_repair_action(feedback: dict[str, Any] | None) -> str:
    """Choose rule regeneration only when static endpoint anchors are invalid."""

    if feedback is None:
        return "continue"
    if feedback.get("status") == "rule_anchor_invalid":
        return "regenerate_endpoint_rules"
    if feedback.get("status") == "runtime_endpoint_unreached_or_unmatched":
        return "diagnose_yasa_runtime"
    return "continue"


def apply_frozen_rule_to_case(case: dict[str, Any], freeze: dict[str, Any], rule_path: Path, case_dir: Path) -> dict[str, Any]:
    """Bind a rule while preserving frozen manifest endpoints for evaluation."""

    rules = freeze.get("rules") or []
    if freeze.get("status") != "accepted" or len(rules) != 1:
        raise ValueError("accepted single frozen endpoint rule required")
    selected = rules[0]
    source, sink, entry = selected["source"], selected["sink"], selected["entrypoint"]
    updated = dict(case)
    updated["rule_file"] = Path(os.path.relpath(rule_path.resolve(), case_dir.resolve())).as_posix()
    # Generated endpoints are analysis configuration, not replacement ground
    # truth. Overwriting case.source/sink made a wrong rule self-validating:
    # trace validation compared a finding to LLM-generated endpoints instead
    # of the benchmark's frozen manifest endpoints.
    updated["generated_endpoints"] = {
        "source": {
        "file": source["file"], "line": source["line"],
        "symbol": source.get("symbol") or source.get("callee") or source["position"],
        "function": source["function"], "expr": source.get("evidence") or "",
        },
        "sink": {
        "file": sink["file"], "line": sink["line"], "callee": sink["callee"],
        "argument": sink["argument"], "function": sink["function"], "expr": sink["evidence"],
        "position": sink["position"],
        },
    }
    # Ad-hoc endpoint-generation cases have no frozen manifest anchors; keep
    # their legacy behavior while benchmark-promoted cases retain their source
    # and sink for trace evaluation.
    if not updated.get("source"):
        updated["source"] = dict(updated["generated_endpoints"]["source"])
    if not updated.get("sink"):
        updated["sink"] = dict(updated["generated_endpoints"]["sink"])
    updated["analysis_scope"] = {
        "source_files": [source["file"]], "sink_files": [sink["file"]],
        "functions_of_interest": [entry["function"], source["function"], sink["function"]],
        "manifest_entrypoint": entry["function"], "scope_source": "oracle_blind_endpoint_generation",
    }
    updated["endpoint_rule_generation"] = {
        "status": "accepted", "rule_id": selected["rule_id"],
        "threat_kind": selected["threat_kind"], "oracle_accessed": False,
    }
    return updated


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "generate-endpoint-rules",
        help="Generate and independently review oracle-blind Python endpoint rules",
    )
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--generator-model")
    parser.add_argument("--reviewer-model")
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--max-files", type=int, default=2000)
    parser.add_argument("--cve-context", type=Path, help="JSON CVE context for explicitly assisted rule configuration")


def run_command(args: Any) -> None:
    path = generate_endpoint_rules(
        args.dataset,
        args.out_dir,
        config_from_env(model=args.generator_model),
        config_from_env(model=args.reviewer_model),
        max_attempts=max(1, min(args.max_attempts, 5)),
        max_files=max(1, args.max_files),
        cve_context_path=args.cve_context,
    )
    print(path)
