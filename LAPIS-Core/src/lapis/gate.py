"""Evidence gate for deciding whether a no-finding case should be repaired."""

from __future__ import annotations

import ast
import json
import re
from collections import deque
from pathlib import Path
from typing import Any

from .trace_validation import validate_finding_trace
from .call_boundary import inspect_call_boundaries
from .path_compat import is_relative_to


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


_SENSITIVE_RUNTIME_KEY = re.compile(r"(?:api[_-]?key|token|secret|password|credential|authorization)", re.I)


def _safe_runtime_value(value: Any, *, depth: int = 0) -> Any:
    """Bound configured probe inputs before they are included in model evidence."""
    if depth > 8:
        return "[depth-limited]"
    if isinstance(value, dict):
        return {
            str(key): "[redacted]" if _SENSITIVE_RUNTIME_KEY.search(str(key)) else _safe_runtime_value(item, depth=depth + 1)
            for key, item in list(value.items())[:64]
        }
    if isinstance(value, list):
        return [_safe_runtime_value(item, depth=depth + 1) for item in value[:64]]
    if isinstance(value, str):
        return value[:2000]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:500]


def _safe_runtime_invocation(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    return _safe_runtime_value(value)


def _resolve_case_file(case_dir: Path, value: str | None) -> Path | None:
    if not value:
        return None
    path = Path(value)
    return path if path.is_absolute() else case_dir / path


def _baseline_status(baseline: dict[str, Any]) -> dict[str, Any]:
    source_count = int(baseline.get("markedSourceCount", 0) or 0)
    sink_count = int(baseline.get("matchedSinkCount", 0) or 0)
    finding_count = int(baseline.get("findingCount", 0) or 0)
    entrypoint_count = int(baseline.get("entryPointCount", 0) or 0)
    return {
        "source_hit": source_count > 0,
        "sink_hit": sink_count > 0,
        "complete_taint_path_found": finding_count > 0,
        "call_context_related": source_count > 0 and sink_count > 0 and entrypoint_count > 0,
        "sources_marked": source_count,
        "sinks_matched": sink_count,
        "findings": finding_count,
        "entrypoints": entrypoint_count,
    }


def _is_symbolic_node(node: dict[str, Any]) -> bool:
    func_def = node.get("funcDef")
    if not func_def:
        return True
    if isinstance(func_def, str) and not func_def.strip():
        return True
    return False


def summarize_callgraph(callgraph_path: Path | None, max_samples: int = 25) -> dict[str, Any]:
    if not callgraph_path or not callgraph_path.exists():
        return {
            "available": False,
            "node_count": 0,
            "edge_count": 0,
            "symbolic_node_count": 0,
            "dangling_edge_count": 0,
            "symbolic_samples": [],
            "dangling_edge_samples": [],
        }

    callgraph = load_json(callgraph_path)
    nodes = callgraph.get("nodes", {}) or {}
    edges = callgraph.get("edges", {}) or {}
    symbolic_ids = {node_id for node_id, node in nodes.items() if isinstance(node, dict) and _is_symbolic_node(node)}
    dangling_edges = [
        edge
        for edge in edges.values()
        if isinstance(edge, dict) and edge.get("targetNodeId") in symbolic_ids
    ]
    symbolic_samples = []
    for node_id in sorted(symbolic_ids)[:max_samples]:
        node = nodes.get(node_id, {})
        symbolic_samples.append(
            {
                "id": node_id,
                "fullName": node.get("fullName") if isinstance(node, dict) else None,
            }
        )
    dangling_samples = []
    for edge in dangling_edges[:max_samples]:
        dangling_samples.append(
            {
                "id": edge.get("id"),
                "sourceNodeId": edge.get("sourceNodeId"),
                "targetNodeId": edge.get("targetNodeId"),
                "callSite": edge.get("callSite"),
            }
        )
    return {
        "available": True,
        "path": str(callgraph_path),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "symbolic_node_count": len(symbolic_ids),
        "dangling_edge_count": len(dangling_edges),
        "symbolic_samples": symbolic_samples,
        "dangling_edge_samples": dangling_samples,
    }


def _source_frontier(evidence: dict[str, Any] | None, callgraph_summary: dict[str, Any]) -> dict[str, Any]:
    if evidence:
        forward = evidence.get("source_forward_slice") or {}
        if forward:
            return {
                "available": True,
                "frontier": forward.get("frontier"),
                "reached": forward.get("reached", []),
                "observations": forward.get("observations", []),
            }
    if callgraph_summary.get("dangling_edge_count", 0) > 0:
        return {
            "available": True,
            "frontier": "symbolic/dangling callgraph edge",
            "reached": [],
            "observations": callgraph_summary.get("dangling_edge_samples", []),
        }
    return {"available": False, "frontier": None, "reached": [], "observations": []}


def _sink_backward(evidence: dict[str, Any] | None) -> dict[str, Any]:
    if not evidence:
        return {"available": False, "dependency_chain": [], "observations": []}
    backward = evidence.get("sink_backward_slice") or {}
    return {
        "available": bool(backward),
        "dependency_chain": backward.get("dependency_chain", []),
        "observations": backward.get("observations", []),
    }


def _local_structure(evidence: dict[str, Any] | None) -> dict[str, Any]:
    if not evidence:
        return {"available": False, "kinds": [], "items": {}}
    structure = evidence.get("local_structure_evidence") or {}
    kinds = sorted(key for key, value in structure.items() if value)
    return {"available": bool(kinds), "kinds": kinds, "items": structure}


def _relative_dataset_file(dataset_dir: Path, source_file: str | None) -> str | None:
    """Convert a callgraph source path into a dataset-relative path."""

    if not source_file:
        return None
    try:
        return str(Path(source_file).resolve().relative_to(dataset_dir.resolve()))
    except ValueError:
        source = str(source_file).replace("\\", "/")
        root = str(dataset_dir.resolve()).replace("\\", "/").rstrip("/")
        if source.startswith(root + "/"):
            return source[len(root) + 1 :]
    return None


def _callsite_source(dataset_dir: Path, relative_file: str, line: int) -> str:
    path = dataset_dir / relative_file
    if not path.exists():
        return ""
    try:
        text = path.read_text(encoding="utf-8")
        module = ast.parse(text)
    except (OSError, UnicodeDecodeError, SyntaxError):
        return ""
    calls = [node for node in ast.walk(module) if isinstance(node, ast.Call) and node.lineno == line]
    if not calls:
        return ""
    # A dynamic receiver often contains nested calls, e.g.
    # ``mistralclient(request).workbooks.validate(definition)``.  The repair
    # boundary is the outer call, not the inner factory call.
    call = max(
        calls,
        key=lambda node: (
            int(getattr(node, "end_col_offset", 0)) - int(getattr(node, "col_offset", 0)),
            int(getattr(node, "end_col_offset", 0)),
        ),
    )
    return ast.get_source_segment(text, call) or ""


def _target_module_file(
    dataset_dir: Path, target_id: str, python_files: list[Path] | None = None
) -> Path | None:
    normalized = target_id.replace("\\", "/").replace(".", "/")
    matches: list[Path] = []
    for path in python_files if python_files is not None else sorted(dataset_dir.rglob("*.py")):
        relative = str(path.relative_to(dataset_dir)).replace("\\", "/")
        module = relative[:-3]
        if module in target_id or module in normalized:
            matches.append(path)
    return max(matches, key=lambda path: len(str(path))) if matches else None


def _target_definition(
    dataset_dir: Path,
    target_id: str,
    python_files: list[Path] | None = None,
    parsed_cache: dict[Path, ast.Module | None] | None = None,
) -> dict[str, Any] | None:
    """Resolve a symbolic target to a unique local class/function definition."""

    method_match = re.search(r"\.([A-Za-z_]\w*)\([^)]*\)\.([A-Za-z_]\w*)$", target_id)
    method_name = method_match.group(2) if method_match else target_id.rsplit(".", 1)[-1]
    owner_name = method_match.group(1) if method_match else None
    # The UAST symbolic id often names the expression result rather than the
    # imported module (for example ``...motioneye.add_camera`` or
    # ``...DatastoreBackend._active_backend.search_sql``).  In that form the
    # normal module-id lookup cannot locate the real definition.  Fall back to
    # a repository-wide search, preferring module-level functions so that a
    # class method with the same name does not shadow a dynamically selected
    # backend implementation.
    paths = [_target_module_file(dataset_dir, target_id, python_files)]
    if paths[0] is None:
        paths = list(python_files) if python_files is not None else sorted(dataset_dir.rglob("*.py"))
    parsed: list[tuple[Path, ast.Module]] = []
    for candidate_path in paths:
        if candidate_path is None:
            continue
        module = parsed_cache.get(candidate_path) if parsed_cache is not None else None
        if parsed_cache is None or candidate_path not in parsed_cache:
            try:
                text = candidate_path.read_text(encoding="utf-8")
                module = ast.parse(text)
            except (OSError, UnicodeDecodeError, SyntaxError):
                module = None
            if parsed_cache is not None:
                parsed_cache[candidate_path] = module
        if module is not None:
            parsed.append((candidate_path, module))

    matches: list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for path, module in parsed:
        candidates: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        if owner_name:
            for cls in ast.walk(module):
                if isinstance(cls, ast.ClassDef) and cls.name == owner_name:
                    candidates.extend(
                        node
                        for node in ast.walk(cls)
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == method_name
                    )
        if not candidates:
            # Only direct module children are considered by the fallback.  A
            # symbolic receiver such as ``backend.search_sql`` is resolved to
            # the concrete module function, not an unrelated class override.
            candidates = [
                node
                for node in module.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == method_name
            ]
        matches.extend((path, function) for function in candidates)
    if len(matches) != 1:
        return None
    path, function = matches[0]
    relative = str(path.relative_to(dataset_dir)).replace("\\", "/")
    module_name = relative[:-3].replace("/", ".")
    return {
        "file": relative,
        "line": int(function.lineno),
        "function": method_name,
        "args": [arg.arg for arg in function.args.args],
        "qualified": f"{module_name}.{method_name}#line_{function.lineno}",
    }


class _TargetDefinitionResolver:
    """Resolve all symbolic targets against one indexed view of the dataset."""

    def __init__(self, dataset_dir: Path, python_files: list[Path]) -> None:
        self.dataset_dir = dataset_dir
        self.python_files = python_files
        self.modules = [
            (path, str(path.relative_to(dataset_dir)).replace("\\", "/")[:-3])
            for path in python_files
        ]
        self.parsed: dict[Path, ast.Module | None] = {}
        self.results: dict[str, dict[str, Any] | None] = {}
        self.module_functions: dict[str, list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]] | None = None
        self.class_methods: dict[
            tuple[str, str], list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]
        ] | None = None

    def _parse(self, path: Path) -> ast.Module | None:
        if path not in self.parsed:
            try:
                self.parsed[path] = ast.parse(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, SyntaxError):
                self.parsed[path] = None
        return self.parsed[path]

    def _module_path(self, target_id: str) -> Path | None:
        normalized = target_id.replace("\\", "/").replace(".", "/")
        matches = [
            path for path, module in self.modules
            if module and (module in target_id or module in normalized)
        ]
        return max(matches, key=lambda path: len(str(path))) if matches else None

    @staticmethod
    def _functions_for_module(
        module: ast.Module, method_name: str, owner_name: str | None
    ) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
        candidates: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        if owner_name:
            for cls in ast.walk(module):
                if isinstance(cls, ast.ClassDef) and cls.name == owner_name:
                    candidates.extend(
                        node
                        for node in ast.walk(cls)
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == method_name
                    )
        if not candidates:
            candidates = [
                node for node in module.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == method_name
            ]
        return candidates

    def _build_repository_index(self) -> None:
        if self.module_functions is not None and self.class_methods is not None:
            return
        module_functions: dict[str, list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
        class_methods: dict[tuple[str, str], list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
        for path in self.python_files:
            module = self._parse(path)
            if module is None:
                continue
            for node in module.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    module_functions.setdefault(node.name, []).append((path, node))
            for cls in ast.walk(module):
                if not isinstance(cls, ast.ClassDef):
                    continue
                for node in ast.walk(cls):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        class_methods.setdefault((cls.name, node.name), []).append((path, node))
        self.module_functions = module_functions
        self.class_methods = class_methods

    def _repository_matches(
        self, method_name: str, owner_name: str | None
    ) -> list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef]]:
        self._build_repository_index()
        assert self.module_functions is not None and self.class_methods is not None
        if not owner_name:
            return list(self.module_functions.get(method_name, []))
        class_matches = list(self.class_methods.get((owner_name, method_name), []))
        class_paths = {path for path, _ in class_matches}
        module_matches = [
            (path, function)
            for path, function in self.module_functions.get(method_name, [])
            if path not in class_paths
        ]
        return [*class_matches, *module_matches]

    def resolve(self, target_id: str) -> dict[str, Any] | None:
        if target_id in self.results:
            return self.results[target_id]
        method_match = re.search(r"\.([A-Za-z_]\w*)\([^)]*\)\.([A-Za-z_]\w*)$", target_id)
        method_name = method_match.group(2) if method_match else target_id.rsplit(".", 1)[-1]
        owner_name = method_match.group(1) if method_match else None
        module_path = self._module_path(target_id)
        if module_path is None:
            matches = self._repository_matches(method_name, owner_name)
        else:
            module = self._parse(module_path)
            matches = [
                (module_path, function)
                for function in self._functions_for_module(module, method_name, owner_name)
            ] if module is not None else []
        if len(matches) != 1:
            self.results[target_id] = None
            return None
        path, function = matches[0]
        relative = str(path.relative_to(self.dataset_dir)).replace("\\", "/")
        module_name = relative[:-3].replace("/", ".")
        result = {
            "file": relative,
            "line": int(function.lineno),
            "function": method_name,
            "args": [arg.arg for arg in function.args.args],
            "qualified": f"{module_name}.{method_name}#line_{function.lineno}",
        }
        self.results[target_id] = result
        return result


def _anchor_definition(dataset_dir: Path, anchor: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve an endpoint anchor to one exact local function definition."""
    relative = str(anchor.get("file") or "").replace("\\", "/")
    line = int(anchor.get("line") or 0)
    if not relative or not line:
        return None
    path = dataset_dir / relative
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
    except (OSError, UnicodeDecodeError, SyntaxError):
        return None
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    functions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and int(node.lineno) == line
    ]
    if len(functions) != 1:
        functions = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and int(node.lineno) <= line <= int(getattr(node, "end_lineno", node.lineno) or node.lineno)
        ]
    if len(functions) != 1:
        return None
    function = functions[0]
    owners: list[str] = []
    parent = parents.get(function)
    while parent is not None:
        if isinstance(parent, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            owners.append(parent.name)
        parent = parents.get(parent)
    owners.reverse()
    module = relative[:-3].replace("/", ".") if relative.endswith(".py") else relative.replace("/", ".")
    identity = ".".join([module, *owners, function.name])
    positional = [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
    if function.args.vararg:
        positional.append(function.args.vararg)
    if function.args.kwarg:
        positional.append(function.args.kwarg)
    return {
        "file": relative,
        "line": int(function.lineno),
        # YASA locates the target fclos by its AST function name and source
        # line.  Keep the owner class in ``qualified``/``owner``; putting it
        # into this field makes an otherwise exact target unlocatable.
        "function": function.name,
        "args": [arg.arg for arg in positional],
        "qualified": f"{identity}#line_{function.lineno}",
        "owner": owners[-1] if owners else None,
    }


def _callback_arguments(callsite: str, target: dict[str, Any]) -> list[dict[str, Any]]:
    """Find direct callback arguments that name the exact endpoint function."""
    try:
        expression = ast.parse(callsite, mode="eval").body
    except (SyntaxError, ValueError, TypeError):
        return []
    if not isinstance(expression, ast.Call):
        return []
    function_name = str(target.get("function") or "").rsplit(".", 1)[-1]
    matches: list[dict[str, Any]] = []
    for index, argument in enumerate(expression.args):
        name = argument.attr if isinstance(argument, ast.Attribute) else argument.id if isinstance(argument, ast.Name) else None
        if name == function_name:
            matches.append({
                "argument_index": index,
                "expression": ast.get_source_segment(callsite, argument) or name,
            })
    for keyword in expression.keywords:
        argument = keyword.value
        name = argument.attr if isinstance(argument, ast.Attribute) else argument.id if isinstance(argument, ast.Name) else None
        if name == function_name:
            matches.append({
                "keyword": keyword.arg,
                "expression": ast.get_source_segment(callsite, argument) or name,
            })
    return matches


def _node_location(node: dict[str, Any]) -> tuple[str | None, int, int]:
    func_def = node.get("funcDef") if isinstance(node, dict) else None
    if not isinstance(func_def, dict):
        return None, 0, 0
    loc = func_def.get("loc") or {}
    start = loc.get("start") or {}
    end = loc.get("end") or {}
    return loc.get("sourcefile"), int(start.get("line") or 0), int(end.get("line") or start.get("line") or 0)


def _reachable_nodes(adjacency: dict[str, list[str]], starts: set[str]) -> set[str]:
    queue: deque[str] = deque(starts)
    seen = set(starts)
    while queue:
        current = queue.popleft()
        for target in adjacency.get(current, []):
            if target not in seen:
                seen.add(target)
                queue.append(target)
    return seen


def _reachable(adjacency: dict[str, list[str]], starts: set[str], targets: set[str]) -> bool:
    return bool(starts and targets and _reachable_nodes(adjacency, starts).intersection(targets))


def _callgraph_connectivity_candidates(
    case: dict[str, Any], dataset_dir: Path | None, callgraph_path: Path | None
) -> list[dict[str, Any]]:
    """Derive conservative candidates from a symbolic edge on the observed path.

    This is an Evidence Gate fallback, not a YASA callgraph mutation. It only
    emits an edge when the baseline graph connects the source region to a
    symbolic target and the corresponding concrete definition already exists
    locally and reaches the sink-side function region.
    """

    if dataset_dir is None or not dataset_dir.is_dir() or not callgraph_path or not callgraph_path.exists():
        return []
    try:
        callgraph = load_json(callgraph_path)
    except (OSError, json.JSONDecodeError):
        return []
    nodes = callgraph.get("nodes", {}) or {}
    edges = [edge for edge in (callgraph.get("edges", {}) or {}).values() if isinstance(edge, dict)]
    python_files = sorted(dataset_dir.rglob("*.py"))
    target_resolver = _TargetDefinitionResolver(dataset_dir, python_files)
    adjacency: dict[str, list[str]] = {}
    reverse_adjacency: dict[str, list[str]] = {}
    symbolic_ids: set[str] = set()
    node_locations: dict[tuple[str, int], list[str]] = {}
    for node_id, node in nodes.items():
        if isinstance(node, dict) and _is_symbolic_node(node):
            symbolic_ids.add(str(node_id))
        file_name, start, _ = _node_location(node if isinstance(node, dict) else {})
        relative = _relative_dataset_file(dataset_dir, file_name)
        if relative and start:
            node_locations.setdefault((relative, start), []).append(str(node_id))
    for edge in edges:
        source = edge.get("sourceNodeId")
        target = edge.get("targetNodeId")
        if source and target:
            source_id, target_id = str(source), str(target)
            adjacency.setdefault(source_id, []).append(target_id)
            reverse_adjacency.setdefault(target_id, []).append(source_id)

    source_anchor = case.get("source") or {}
    sink_anchor = case.get("sink") or {}
    source_file = str(source_anchor.get("file") or "")
    sink_file = str(sink_anchor.get("file") or "")
    source_line = int(source_anchor.get("line") or 0)
    sink_line = int(sink_anchor.get("line") or 0)
    source_definition = _anchor_definition(dataset_dir, source_anchor)
    sink_definition = _anchor_definition(dataset_dir, sink_anchor)
    source_nodes: set[str] = set()
    sink_nodes: set[str] = set()
    for node_id, node in nodes.items():
        file_name, start, end = _node_location(node if isinstance(node, dict) else {})
        relative = _relative_dataset_file(dataset_dir, file_name)
        if relative == source_file and start <= source_line <= max(end, start):
            source_nodes.add(str(node_id))
        if relative == sink_file and start <= sink_line <= max(end, start):
            sink_nodes.add(str(node_id))
    source_reachable = _reachable_nodes(adjacency, source_nodes)
    sink_reaching = _reachable_nodes(reverse_adjacency, sink_nodes)

    candidates: list[dict[str, Any]] = []
    for edge in edges:
        target_id = str(edge.get("targetNodeId") or "")
        source_id = str(edge.get("sourceNodeId") or "")
        if target_id not in symbolic_ids or not source_id:
            continue
        source_rooted = source_id in source_reachable
        target = target_resolver.resolve(target_id)
        callback_probe = False
        callback_definition: dict[str, Any] | None = None
        callback_endpoint = ""
        if source_definition or sink_definition:
            probe_site = edge.get("callSite") or {}
            if not isinstance(probe_site, dict):
                probe_site = {}
            probe_location = probe_site.get("loc") or {}
            if not isinstance(probe_location, dict):
                probe_location = {}
            probe_start = probe_location.get("start") or {}
            if not isinstance(probe_start, dict):
                probe_start = {}
            probe_file = _relative_dataset_file(dataset_dir, probe_location.get("sourcefile"))
            probe_line = int(probe_start.get("line") or 0)
            if probe_file and probe_line:
                probe_expression = _callsite_source(dataset_dir, probe_file, probe_line)
                for endpoint_name, endpoint_definition in (
                    ("source", source_definition), ("sink", sink_definition)
                ):
                    if endpoint_definition and _callback_arguments(probe_expression, endpoint_definition):
                        callback_probe = True
                        callback_definition = endpoint_definition
                        callback_endpoint = endpoint_name
                        break
        if not target:
            if not callback_probe:
                continue
            target = {key: value for key, value in callback_definition.items() if key not in {"owner"}}
        concrete_matches = node_locations.get((str(target["file"]), int(target["line"])), [])
        concrete_node = concrete_matches[0] if concrete_matches else None
        if concrete_node and not callback_probe:
            if concrete_node not in sink_reaching:
                continue
        else:
            # A dynamically selected module/function may not have a node in
            # the baseline graph at all.  That missing node is precisely the
            # connectivity gap this evidence fallback is meant to expose.
            # Keep the candidate only when the concrete definition is a
            # unique module-level function; generic result methods (get/pop,
            # etc.) are not useful call targets and remain rejected.
            if target["function"] in {"get", "pop", "items", "keys", "values"}:
                continue
        call_site = edge.get("callSite") or {}
        location = call_site.get("loc") or {}
        start_loc = location.get("start") or {}
        boundary_file = _relative_dataset_file(dataset_dir, location.get("sourcefile"))
        boundary_line = int(start_loc.get("line") or 0)
        if not boundary_file or not boundary_line:
            continue
        expression = _callsite_source(dataset_dir, boundary_file, boundary_line)
        if not expression:
            continue
        source_node = nodes.get(source_id) if isinstance(nodes.get(source_id), dict) else {}
        source_full_name = str(source_node.get("fullName") or source_id).lstrip("/")

        # A callback dispatcher can be the only symbolic edge in the graph,
        # while its real target is present as an explicit argument in the
        # source callsite.  For example, run_in_executor(None, self.handler,
        # value) has a real handler argument even when YASA records only the
        # run_in_executor node.  If that argument is the exact source-side
        # definition, expose the observed callback edge as CCEC evidence.
        # This is source evidence only; it does not mutate YASA's graph.
        if callback_definition:
            callback_arguments = _callback_arguments(expression, callback_definition)
            if callback_arguments:
                caller_function = str((source_node.get("funcDef") or {}).get("name") or source_full_name)
                for callback in callback_arguments:
                    callback_text = callback.get("expression") or callback_definition["function"]
                    callback_guard = (
                        f"{callback_text} is passed as the callback argument at index "
                        f"{callback.get('argument_index')}"
                        if callback.get("argument_index") is not None
                        else f"{callback_text} is passed as the {callback.get('keyword')} callback argument"
                    )
                    target = {
                        key: value for key, value in callback_definition.items()
                        if key not in {"owner"}
                    }
                    candidate = {
                        "kind": f"callgraph_explicit_callback_to_{callback_endpoint}_definition",
                        "boundary_callsite": {
                            "file": boundary_file,
                            "line": boundary_line,
                            "function": caller_function,
                            "expr": expression,
                            "callee_symbol": target_id,
                            "callback_symbol": callback_text,
                        },
                        "candidate_definitions": [target],
                        "suggested_materialized_edges": [{
                            "from": source_full_name,
                            "to": target["qualified"],
                            "at": expression,
                            "callee_kind": "callback",
                            "semantic_role": "callback",
                            "argument_index": callback.get("argument_index"),
                            "keyword": callback.get("keyword"),
                            "target": target,
                            "reason": f"The callback target is an exact local {callback_endpoint}-side function definition.",
                        }],
                        "reason": (
                            "The baseline graph ends at a symbolic dispatcher, but the observed callsite "
                            "passes the exact source-side function as a callback argument."
                        ),
                        "guard_evidence": [
                            {
                                "condition": callback_guard,
                                "derived_from": "local_static_callback_registration",
                                "evidence": {
                                    "file": boundary_file,
                                    "line": boundary_line,
                                    "code": expression,
                                },
                            },
                            {
                                "condition": f"callback target matches the {callback_endpoint} endpoint definition",
                                "derived_from": "local_static_function_definition",
                                "evidence": {
                                    "file": callback_definition["file"],
                                    "line": callback_definition["line"],
                                    "code": (source_anchor if callback_endpoint == "source" else sink_anchor).get("expr"),
                                },
                            },
                        ],
                    }
                    candidates.append(candidate)
                continue
        if not source_rooted:
            continue
        candidate = {
            "kind": "callgraph_symbolic_to_concrete_definition",
            "boundary_callsite": {
                "file": boundary_file,
                "line": boundary_line,
                "function": source_full_name.rsplit(".", 1)[-1],
                "expr": expression,
                "callee_symbol": target_id,
            },
            "candidate_definitions": [target],
            "suggested_materialized_edges": [{
                "from": source_full_name,
                "to": target["qualified"],
                "at": expression,
                "callee_kind": "real_function",
                "target": {
                    "file": target["file"],
                    "line": target["line"],
                    "function": target["function"],
                    "args": target["args"],
                },
                "reason": "Baseline source-rooted callgraph edge targets a symbolic node whose unique local definition reaches the sink-side function region.",
            }],
            "reason": "Derived from a source-rooted symbolic callgraph edge and a unique concrete target definition with sink-side reachability.",
        }
        candidates.append(candidate)
    return candidates


def _endpoint_outer_starts(
    dataset_dir: Path, side: str, anchor: dict[str, Any], frozen: dict[str, Any],
) -> set[int] | None:
    """Return outer function lines for a verified local endpoint, or None if unverified."""
    if not anchor.get("matches_anchor") or not anchor.get("file"):
        return None
    if any(anchor.get(key) != frozen.get(key) for key in ("file", "line")):
        return None
    try:
        path = (dataset_dir / anchor["file"]).resolve()
        if not is_relative_to(path, dataset_dir.resolve()) or path.suffix != ".py":
            return None
        line = int(anchor.get("line") or 0)
        module = ast.parse(path.read_bytes())
    except (OSError, SyntaxError, ValueError, TypeError, RuntimeError, RecursionError):
        return None

    owners = [
        node for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= (node.end_lineno or node.lineno)
    ]
    if not owners:
        return None
    owner = max(owners, key=lambda node: node.lineno)
    expected = str(anchor.get("function") or "").rsplit(".", 1)[-1]
    if expected and owner.name != expected:
        return None
    if side == "source":
        symbol = anchor.get("symbol")
        if not symbol or not any(
            getattr(node, "lineno", None) == line
            and (getattr(node, "id", None) or getattr(node, "arg", None)) == symbol
            for node in ast.walk(owner)
        ):
            return None
    else:
        name = str(anchor.get("callee") or "").rsplit(".", 1)[-1]
        if not name or not any(
            isinstance(node, ast.Call) and node.lineno <= line <= (node.end_lineno or node.lineno)
            and (getattr(node.func, "attr", None) or getattr(node.func, "id", None)) == name
            for node in ast.walk(owner)
        ):
            return None
    return {node.lineno for node in owners if node is not owner}


def _unmapped_local_endpoint(
    corridor: dict[str, Any], evidence: dict[str, Any] | None, dataset_dir: Path | None,
    case: dict[str, Any], matched_starts: dict[str, set[int]],
) -> str | None:
    """Check local function coverage without modifying the shared callgraph evidence."""
    if not dataset_dir or not evidence or not corridor.get("available"):
        return None
    if not any(matched_starts.values()):
        return None
    for side, starts in matched_starts.items():
        if starts and not corridor.get("path_exists"):
            continue
        outer = _endpoint_outer_starts(
            dataset_dir, side, evidence.get(side) or {}, case.get(side) or {},
        )
        # No node, or only enclosing definitions. Executing a factory
        # does not establish that its nested callback was invoked.
        if outer is not None and starts.issubset(outer):
            return side
    return None


def _staged_endpoint_copy(dataset_dir: Path, filename: str) -> str | None:
    """Recognize a duplicated dataset prefix only for byte-identical local copies."""
    path = Path(filename)
    if len(path.parts) < 2 or path.parts[0] != dataset_dir.name or ".." in path.parts:
        return None
    shorter = Path(*path.parts[1:])
    try:
        root = dataset_dir.resolve()
        original = (root / path).resolve()
        copy = (root / shorter).resolve()
        if is_relative_to(original, root) and is_relative_to(copy, root):
            if original.is_file() and copy.is_file() and original.read_bytes() == copy.read_bytes():
                return str(shorter)
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _callgraph_corridor(
    case: dict[str, Any], dataset_dir: Path | None, callgraph_path: Path | None,
    *, matched_starts: dict[str, set[int]] | None = None,
) -> dict[str, Any]:
    """Measure the observed callgraph corridor between frozen endpoint anchors.

    A matched Source and a separately matched Sink do not prove that YASA has
    a call path between their enclosing functions.  This report is deliberately
    conservative: it only marks a call-edge gap when both anchors resolve to
    concrete callgraph nodes and a dangling edge is reachable from the Source
    side of the graph.
    """
    empty = {
        "available": False, "anchors_resolved": False, "path_exists": None,
        "source_node_count": 0, "sink_node_count": 0,
        "source_frontier_dangling_count": 0, "source_frontier_dangling": [],
    }
    if dataset_dir is None or not dataset_dir.is_dir() or not callgraph_path or not callgraph_path.exists():
        return empty
    try:
        callgraph = load_json(callgraph_path)
    except (OSError, json.JSONDecodeError):
        return empty
    nodes = callgraph.get("nodes", {}) or {}
    edges = [edge for edge in (callgraph.get("edges", {}) or {}).values() if isinstance(edge, dict)]
    source = case.get("source") or {}
    sink = case.get("sink") or {}
    source_file, source_line = str(source.get("file") or ""), int(source.get("line") or 0)
    sink_file, sink_line = str(sink.get("file") or ""), int(sink.get("line") or 0)
    source_nodes, sink_nodes = set(), set()
    # Aliases are weak coverage evidence only. Never seed graph traversal with them.
    source_copy = _staged_endpoint_copy(dataset_dir, source_file)
    sink_copy = _staged_endpoint_copy(dataset_dir, sink_file)
    symbolic = set()
    for node_id, node in nodes.items():
        if not isinstance(node, dict):
            continue
        if _is_symbolic_node(node):
            symbolic.add(str(node_id))
        filename, start, end = _node_location(node)
        relative = _relative_dataset_file(dataset_dir, filename)
        if relative == source_file and start <= source_line <= max(start, end):
            source_nodes.add(str(node_id))
        if relative == sink_file and start <= sink_line <= max(start, end):
            sink_nodes.add(str(node_id))
        if matched_starts is not None and relative:
            if relative in (source_file, source_copy) and start <= source_line <= max(start, end):
                matched_starts["source"].add(start)
            if relative in (sink_file, sink_copy) and start <= sink_line <= max(start, end):
                matched_starts["sink"].add(start)
    if not source_nodes or not sink_nodes:
        return {**empty, "available": True, "source_node_count": len(source_nodes), "sink_node_count": len(sink_nodes)}
    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        left, right = str(edge.get("sourceNodeId") or ""), str(edge.get("targetNodeId") or "")
        if left and right:
            adjacency.setdefault(left, []).append(right)
    reached, queue = set(source_nodes), deque(source_nodes)
    while queue:
        node = queue.popleft()
        for child in adjacency.get(node, []):
            if child not in reached:
                reached.add(child)
                queue.append(child)
    frontier = [
        edge for edge in edges
        if str(edge.get("sourceNodeId") or "") in reached
        and str(edge.get("targetNodeId") or "") in symbolic
    ]
    return {
        "available": True,
        "anchors_resolved": True,
        "path_exists": bool(reached.intersection(sink_nodes)),
        "source_node_count": len(source_nodes),
        "sink_node_count": len(sink_nodes),
        "source_frontier_dangling_count": len(frontier),
        "source_frontier_dangling": [
            {"sourceNodeId": edge.get("sourceNodeId"), "targetNodeId": edge.get("targetNodeId"), "callSite": edge.get("callSite")}
            for edge in frontier[:25]
        ],
    }


def _negative_evidence(evidence: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not evidence:
        return []
    negatives: list[dict[str, Any]] = []
    for item in evidence.get("safe_evidence", []) or []:
        if isinstance(item, dict):
            negatives.append(item)
    for item in evidence.get("negative_evidence", []) or []:
        if isinstance(item, dict):
            negatives.append(item)
    return negatives


def _explosion_risk(callgraph_summary: dict[str, Any]) -> dict[str, Any]:
    dangling = int(callgraph_summary.get("dangling_edge_count", 0) or 0)
    symbolic = int(callgraph_summary.get("symbolic_node_count", 0) or 0)
    if dangling > 1000 or symbolic > 2000:
        level = "high"
    elif dangling > 100 or symbolic > 300:
        level = "medium"
    else:
        level = "low"
    return {"level": level, "dangling_edge_count": dangling, "symbolic_node_count": symbolic}


def _decide_gate(
    baseline: dict[str, Any],
    frontier: dict[str, Any],
    backward: dict[str, Any],
    symbolic_present: bool,
    local_structure: dict[str, Any],
    negative_evidence: list[dict[str, Any]],
    explosion_risk: dict[str, Any],
    evidence: dict[str, Any] | None = None,
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    if baseline.get("endpoint_rule_mismatch"):
        return "endpoint_rule_mismatch", ["baseline finding does not contain the frozen source and sink endpoints"]
    if baseline["complete_taint_path_found"]:
        return "already_reported", ["baseline already produced a finding"]
    if not baseline["source_hit"]:
        source_anchor = (evidence or {}).get("source") or {}
        if source_anchor.get("file") and int(source_anchor.get("line", 0) or 0) > 0:
            return "insufficient_baseline_evidence", [
                "configured source anchor exists but baseline did not mark it",
                "source or entrypoint matching must be repaired before gap classification",
            ]
        return "true_negative", ["source was not marked by baseline"]
    if not baseline["sink_hit"]:
        sink_anchor = (evidence or {}).get("sink") or {}
        source_anchor = (evidence or {}).get("source") or {}
        if (
            # A marked source plus a concrete configured sink location is the
            # connectivity-gap shape we need to repair.  Sink anchors are
            # often reported on a wrapper/super call or a function header,
            # so requiring the textual ``matches_anchor`` bit here would
            # incorrectly stop CCEC before it can restore the missing edge.
            bool(source_anchor.get("file"))
            and int(source_anchor.get("line", 0) or 0) > 0
            and bool(sink_anchor.get("file"))
            and int(sink_anchor.get("line", 0) or 0) > 0
            or (
                bool(source_anchor.get("matches_anchor"))
                and bool(sink_anchor.get("matches_anchor"))
            )
        ):
            return "candidate_fn", [
                "final sink anchor exists in source but was not matched by baseline",
                "marked source and concrete sink location support evidence-driven false-negative investigation",
            ]
        return "true_negative", ["sink was not matched by baseline"]
    if not baseline["call_context_related"]:
        return "infeasible", ["source and sink do not share an observed entrypoint/call context"]
    if negative_evidence and not symbolic_present and not local_structure.get("available"):
        return "safe_killed", ["negative safety evidence exists and no repairable structure was observed"]
    if explosion_risk["level"] == "high" and not local_structure.get("available"):
        return "deferred", ["symbolic callgraph space is too large without local structure evidence"]
    if symbolic_present or local_structure.get("available") or frontier.get("available") or backward.get("available"):
        if symbolic_present:
            reasons.append("symbolic/dangling callee evidence exists")
        if local_structure.get("available"):
            reasons.append("local structure evidence exists")
        if frontier.get("available"):
            reasons.append("source forward frontier evidence exists")
        if backward.get("available"):
            reasons.append("sink backward dependency evidence exists")
        return "candidate_fn", reasons
    return "deferred", ["source and sink are observed but repair evidence is insufficient"]


def build_evidence_gate_report(
    case_path: Path,
    out_path: Path,
    evidence_path: Path | None = None,
    callgraph_path: Path | None = None,
    baseline_summary_path: Path | None = None,
) -> dict[str, Any]:
    case_path = case_path.resolve()
    case_dir = case_path.parent
    case = load_json(case_path)
    baseline_path = baseline_summary_path or _resolve_case_file(case_dir, case["baseline_summary"])
    if baseline_path is None:
        raise ValueError("case.json must contain baseline_summary")
    baseline_path = baseline_path.resolve()
    baseline = _baseline_status(load_json(baseline_path))
    baseline["partial_findings"] = False
    dataset_file = _resolve_case_file(case_dir, case.get("dataset_dir"))
    baseline_trace = None
    if baseline["complete_taint_path_found"]:
        sarif_path = baseline_path.parent / "report.sarif"
        if sarif_path.is_file() and dataset_file and dataset_file.is_dir():
            baseline_trace = validate_finding_trace(
                sarif_path, dataset_file,
                expected_source=case.get("source"), expected_sink=case.get("sink"),
            )
        baseline["complete_taint_path_found"] = bool(baseline_trace and baseline_trace.get("accepted"))
        baseline["partial_findings"] = not baseline["complete_taint_path_found"]
        baseline["trace_validation_failed"] = not baseline["complete_taint_path_found"]
    evidence_file = evidence_path or _resolve_case_file(case_dir, "evidence/evidence_pack.json")
    evidence = load_json(evidence_file) if evidence_file and evidence_file.exists() else None
    static_graph = (evidence or {}).get("static_dataflow_graph") or {}
    cg_file = callgraph_path or _resolve_case_file(case_dir, case.get("callgraph"))
    callgraph_summary = summarize_callgraph(cg_file)
    boundary_diagnostics = inspect_call_boundaries(dataset_file, cg_file, case.get("source") or {}, case.get("sink") or {})
    from .dependency_evidence import inspect_dependency_sources
    dependency_evidence = inspect_dependency_sources(
        dataset_file, boundary_diagnostics, [Path(p) for p in case.get("dependency_source_dirs") or []],
    ) if dataset_file else {"available": False, "packages": []}
    matched_starts: dict[str, set[int]] = {"source": set(), "sink": set()}
    corridor = _callgraph_corridor(case, dataset_file, cg_file, matched_starts=matched_starts)
    frontier = _source_frontier(evidence, callgraph_summary)
    backward = _sink_backward(evidence)
    local = _local_structure(evidence)
    if not (local.get("items") or {}).get("connectivity_candidates"):
        derived_candidates = _callgraph_connectivity_candidates(case, dataset_file, cg_file)
        if derived_candidates:
            local["items"]["connectivity_candidates"] = derived_candidates
            if "connectivity_candidates" not in local["kinds"]:
                local["kinds"].append("connectivity_candidates")
                local["kinds"].sort()
            local["available"] = True
            # Keep the derived, oracle-blind evidence available to the normal
            # CCEC planner.  The planner consumes evidence_pack.json rather
            # than this gate report, so dropping it here would route the next
            # stage back to an empty static candidate set.
            if evidence_file and evidence_file.exists() and evidence is not None:
                evidence["local_structure_evidence"] = local["items"]
                evidence_file.write_text(
                    json.dumps(evidence, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
    # Let contract review distinguish a Source-anchored corridor break from
    # unrelated project-wide candidates.  This is analyzer-derived evidence,
    # not a hidden benchmark label.
    if evidence_file and evidence_file.exists() and evidence is not None:
        evidence.setdefault("baseline_status", {}).update({
            "complete_taint_path_found": baseline["complete_taint_path_found"],
            "partial_findings": baseline["partial_findings"],
            "trace_validation_failed": baseline.get("trace_validation_failed", False),
        })
        evidence["callgraph_corridor"] = corridor
        evidence["call_boundary_diagnostics"] = boundary_diagnostics
        evidence["dependency_source_evidence"] = dependency_evidence
        evidence_file.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    negatives = _negative_evidence(evidence)
    symbolic_present = callgraph_summary.get("dangling_edge_count", 0) > 0
    risk = _explosion_risk(callgraph_summary)
    status, reasons = _decide_gate(
        baseline,
        frontier,
        backward,
        symbolic_present,
        local,
        negatives,
        risk,
        evidence,
    )
    report = {
        "schema_version": "lapis.evidence_gate.v1",
        "case_id": case.get("case_id"),
        "case": str(case_path),
        "baseline_summary": str(baseline_path),
        "gate_status": status,
        "baseline_status": baseline,
        "baseline_trace_validation": baseline_trace,
        "source_forward_frontier": frontier,
        "sink_backward_dependency": backward,
        "symbolic_callee": {
            "present": symbolic_present,
            "callgraph": callgraph_summary,
        },
        "callgraph_corridor": corridor,
        "call_boundary_diagnostics": boundary_diagnostics,
        "dependency_source_evidence": dependency_evidence,
        # This is a configured test input, not an observation that the probe ran.
        "configured_runtime_probe": _safe_runtime_invocation(case.get("runtime_probe_invocation")),
        "unmapped_local_endpoint": _unmapped_local_endpoint(
            corridor, evidence, dataset_file, case, matched_starts,
        ),
        "local_structure_evidence": local,
        "static_dataflow_graph": {
            "path_found": bool(static_graph.get("path_found")),
            "path_edge_count": len(static_graph.get("path_edges") or []),
            "source_node": static_graph.get("source_node"),
            "sink_node": static_graph.get("sink_node"),
            # Diagnosis needs the exact source-located path edges to join an
            # accepted/runtime-applied CCEC dispatch to the same taint path.
            # The full candidate graph is intentionally not copied here.
            "path_edges": static_graph.get("path_edges") or [],
            "reviewed_ccec_dispatches": static_graph.get("reviewed_ccec_dispatches") or [],
        },
        "negative_evidence": negatives,
        "explosion_risk": risk,
        "decision_reason": reasons,
        "oracle_note": (
            "This gate identifies evidence-supported candidate FNs. Benchmark oracle fields "
            "are hidden by default and must only be used after repair for evaluation."
        ),
        "oracle_fallback_used": False,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
