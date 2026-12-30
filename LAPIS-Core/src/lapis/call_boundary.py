"""Source-backed call-boundary diagnostics; never synthesizes graph/taint edges."""
from __future__ import annotations

import ast
import json
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from .python_binding import definition_identity
from .path_compat import ast_unparse
from .python_ast_compat import parse_python_text
from .task_queue_dispatch import discover_registered_task_dispatches


def inspect_call_boundaries(dataset: Path | None, graph_path: Path | None,
                            source: dict[str, Any], sink: dict[str, Any]) -> dict[str, Any]:
    result = {
        "schema_version": "lapis.call_boundary_diagnostics.v1",
        "available": False, "evidence_kind": "source_ast_and_observed_callgraph",
        "proves_taint_propagation": False, "boundaries": [], "graph_anomalies": [],
        "decorated_definitions": [], "returned_classes": [], "registry_lookups": [],
        "factory_result_bindings": [], "closure_captures": [],
        "framework_dispatch_sites": [],
        "registered_task_dispatches": [],
        "framework_return_chains": [],
        "diagnostic_actions": [], "read_errors": [], "local_ccec_review_requests": [],
        "unlocated_graph_edges": [],
    }
    if dataset is None or graph_path is None or not dataset.is_dir() or not graph_path.is_file():
        return result
    dataset = dataset.resolve()
    try:
        graph = json.loads(graph_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        result["read_errors"].append({"file": str(graph_path), "error": type(error).__name__})
        return result
    if not isinstance(graph, dict):
        result["read_errors"].append({"file": str(graph_path), "error": "invalid_graph_schema"})
        return result
    nodes = graph.get("nodes") or {}
    edges = graph.get("edges") or {}
    if not isinstance(nodes, dict) or not isinstance(edges, dict):
        result["read_errors"].append({"file": str(graph_path), "error": "invalid_graph_schema"})
        return result
    edges = {key: edge for key, edge in edges.items() if isinstance(edge, dict)}

    def relative(filename):
        if not filename:
            return None
        path = Path(filename)
        path = path if path.is_absolute() else dataset / path
        try:
            return path.resolve().relative_to(dataset).as_posix()
        except (OSError, ValueError):
            return None

    def location(node):
        if not isinstance(node, dict):
            return None, 0, 0
        definition = node.get("funcDef")
        loc = definition.get("loc", {}) if isinstance(definition, dict) else {}
        return (relative(loc.get("sourcefile")), int((loc.get("start") or {}).get("line") or 0),
                int((loc.get("end") or {}).get("line") or 0))

    by_definition = defaultdict(list)
    files = {relative(anchor.get("file")) for anchor in (source, sink)}
    # Framework dispatch may live in a file that the baseline callgraph never
    # reached.  Read project-local Python files for evidence discovery, while
    # keeping the existing reachability filter for ordinary call boundaries.
    try:
        files.update(
            path.relative_to(dataset).as_posix()
            for path in dataset.rglob("*.py")
            if path.is_file()
        )
    except OSError:
        pass
    roots = set()
    adjacency = defaultdict(list)
    for key, node in nodes.items():
        file, start, end = location(node)
        if file and start:
            files.add(file)
            by_definition[(file, start)].append(key)
            if file == relative(source.get("file")) and start <= int(source.get("line") or 0) <= end:
                roots.add(key)
    for edge in edges.values():
        adjacency[edge.get("sourceNodeId")].append(edge.get("targetNodeId"))
    reachable = set(roots)
    pending = deque(roots)
    while pending:
        for target in adjacency[pending.popleft()]:
            if target not in reachable:
                reachable.add(target)
                pending.append(target)

    def call_location(edge):
        site = edge.get("callSite")
        loc = site.get("loc") if isinstance(site, dict) else None
        return loc if isinstance(loc, dict) else {}

    edge_locations = defaultdict(list)
    for edge in edges.values():
        loc = call_location(edge)
        if not loc:
            result["unlocated_graph_edges"].append({
                "source_node": edge.get("sourceNodeId"), "target_node": edge.get("targetNodeId"),
                "callsite": edge.get("callSite"), "edge_id": edge.get("edgeId"),
                "reason": "graph_edge_has_no_concrete_callsite_location",
                "proves_callsite_execution": False,
            })
        start = loc.get("start") or {}
        file = relative(loc.get("sourcefile"))
        edge_locations[(file, int(start.get("line") or 0))].append(edge)

    trees = {}
    all_calls = defaultdict(list)
    for file in sorted(files - {None}):
        try:
            text = (dataset / file).read_text(encoding="utf-8")
            tree = parse_python_text(text)
        except (OSError, UnicodeError, SyntaxError) as error:
            result["read_errors"].append({"file": file, "error": type(error).__name__})
            continue
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        trees[file] = (tree, text, parents)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                all_calls[(file, node.lineno)].append(node)

    def owner(node, parents):
        child = node
        current = parents.get(child)
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)) and child in current.body:
                return current
            child, current = current, parents.get(current)
        return None

    source_lines_cache: dict[int, list[bytes]] = {}

    def source_lines(text: str) -> list[bytes]:
        """Split a source file once using the same newline rules as ast.py."""
        cache_key = id(text)
        cached = source_lines_cache.get(cache_key)
        if cached is not None:
            return cached
        lines: list[bytes] = []
        start = 0
        index = 0
        while index < len(text):
            char = text[index]
            if char == "\r":
                index += 1
                if index < len(text) and text[index] == "\n":
                    index += 1
                lines.append(text[start:index].encode("utf-8"))
                start = index
                continue
            if char == "\n":
                index += 1
                lines.append(text[start:index].encode("utf-8"))
                start = index
                continue
            index += 1
        if start < len(text):
            lines.append(text[start:].encode("utf-8"))
        source_lines_cache[cache_key] = lines
        return lines

    def expression(text, node):
        """Extract source text without rescanning the entire file per AST node."""
        try:
            start_line = int(node.lineno) - 1
            end_line = int(node.end_lineno) - 1
            start_column = int(node.col_offset)
            end_column = int(node.end_col_offset)
        except (AttributeError, TypeError, ValueError):
            return ast_unparse(node)
        lines = source_lines(text)
        if start_line < 0 or end_line < start_line or end_line >= len(lines):
            return ast_unparse(node)
        try:
            if end_line == start_line:
                return lines[start_line][start_column:end_column].decode("utf-8") or ast_unparse(node)
            first = lines[start_line][start_column:].decode("utf-8")
            middle = [line.decode("utf-8") for line in lines[start_line + 1:end_line]]
            last = lines[end_line][:end_column].decode("utf-8")
            return "".join([first, *middle, last]) or ast_unparse(node)
        except (IndexError, UnicodeDecodeError):
            return ast_unparse(node)

    def assigned_targets(node, parents, text):
        assignment = parents.get(node)
        if isinstance(assignment, ast.Assign) and assignment.value is node:
            return [expression(text, target) for target in assignment.targets]
        if isinstance(assignment, ast.AnnAssign) and assignment.value is node:
            return [expression(text, assignment.target)]
        return []

    def owning_class(node, parents):
        current = parents.get(node)
        while current is not None:
            if isinstance(current, ast.ClassDef):
                return current
            current = parents.get(current)
        return None

    # Record framework-style method dispatch even when the caller is absent
    # from the observed call graph.  This is evidence for diagnosis only: it
    # does not prove that the configured source object reaches the receiver
    # and it must not be converted directly into a CCEC edge.
    sink_function_name = ""
    sink_owner_name = ""
    # The diagnostic below uses the first name. Keep the traversal order
    # of the sorted source files instead of relying on hash iteration.
    sink_dispatch_methods: dict[str, None] = {}
    sink_tree_info = trees.get(relative(sink.get("file")))
    if sink_tree_info:
        sink_tree, _, sink_parents = sink_tree_info
        sink_line_value = int(sink.get("line") or 0)
        for function in ast.walk(sink_tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not (function.lineno <= sink_line_value <= int(getattr(function, "end_lineno", function.lineno) or function.lineno)):
                continue
            owner_class = owning_class(function, sink_parents)
            sink_function_name = function.name
            sink_owner_name = owner_class.name if owner_class is not None else ""
            break
    # Find methods on the sink owner that explicitly dispatch to the sink
    # function, including callback-style calls such as
    # ``run_in_executor(..., self._get_file_path_stat_encoding, ...)``.
    if sink_function_name:
        for file, (tree, text, parents) in trees.items():
            for function in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
                owner_class = owning_class(function, parents)
                if sink_owner_name and (owner_class is None or owner_class.name != sink_owner_name):
                    continue
                for call in (n for n in ast.walk(function) if isinstance(n, ast.Call)):
                    callback_names = {
                        node.attr for node in ast.walk(call)
                        if isinstance(node, ast.Attribute) and node.attr == sink_function_name
                    }
                    if callback_names:
                        sink_dispatch_methods[function.name] = None
                        break
    for file, (tree, text, parents) in trees.items():
        for function in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            aliases: dict[str, tuple[int, str]] = {}
            for statement in ast.walk(function):
                if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Attribute):
                    if statement.value.attr not in sink_dispatch_methods:
                        continue
                    for target in statement.targets:
                        if isinstance(target, ast.Name):
                            aliases[target.id] = (statement.lineno, expression(text, statement.value))
                elif isinstance(statement, ast.AnnAssign) and isinstance(statement.value, ast.Attribute):
                    if statement.value.attr in sink_dispatch_methods and isinstance(statement.target, ast.Name):
                        aliases[statement.target.id] = (statement.lineno, expression(text, statement.value))
            for call in (n for n in ast.walk(function) if isinstance(n, ast.Call)):
                receiver = None
                registration_line = None
                registration_expr = None
                if isinstance(call.func, ast.Name) and call.func.id in aliases:
                    registration_line, registration_expr = aliases[call.func.id]
                    receiver = registration_expr
                elif isinstance(call.func, ast.Attribute) and call.func.attr in sink_dispatch_methods:
                    if isinstance(call.func.value, ast.Call) and isinstance(call.func.value.func, ast.Name) and call.func.value.func.id == "super":
                        continue
                    receiver = expression(text, call.func.value)
                if receiver is None:
                    continue
                result["framework_dispatch_sites"].append({
                    "file": file,
                    "line": call.lineno,
                    "function": definition_identity(tree, function, file),
                    "expr": expression(text, call),
                    "registration_line": registration_line,
                    "registration_expr": registration_expr,
                    "receiver": receiver,
                    "target_method": next(iter(sink_dispatch_methods), None),
                    "target_owner": sink_owner_name or None,
                    "caller_in_observed_graph": any(
                        key in reachable for key in by_definition.get((file, function.lineno), [])
                    ),
                    "runtime_receiver_verified": False,
                    "proves_source_object_binding": False,
                    "reason": "framework dispatch site found outside or beyond the observed callgraph; source-object binding remains unverified",
                })

    matched_edges = set()
    for file, (tree, text, parents) in trees.items():
        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
            function = owner(call, parents)
            if function is None:
                continue
            owner_nodes = by_definition.get((file, function.lineno), [])
            is_reachable = any(n in reachable for n in owner_nodes)
            # A missing graph node is not proof that this function cannot execute.
            if not is_reachable and file not in {relative(source.get("file")), relative(sink.get("file"))}:
                continue
            observed = []
            ambiguous = False
            for edge in edge_locations.get((file, call.lineno), []):
                if edge.get("sourceNodeId") not in owner_nodes:
                    continue
                column = (call_location(edge).get("start") or {}).get("column")
                same_line = [n for n in all_calls[(file, call.lineno)] if owner(n, parents) is function]
                if column:
                    possible = [n for n in same_line if n.col_offset + 1 == column]
                else:
                    possible = same_line
                if len(possible) == 1 and possible[0] is call:
                    observed.append(edge)
                    matched_edges.add(id(edge))
                elif len(possible) != 1:
                    ambiguous = True
            concrete = [e for e in observed if location(nodes.get(e.get("targetNodeId"), {}))[0]]
            status = ("graph_target_observed" if concrete else "symbolic_target" if observed else
                      "ambiguous_graph_location" if ambiguous else
                      "missing_graph_edge" if owner_nodes else "enclosing_definition_absent")
            result["boundaries"].append({
                "file": file, "line": call.lineno, "column": call.col_offset + 1,
                "function": definition_identity(tree, function, file), "function_line": function.lineno,
                "expr": expression(text, call), "positional_args": [expression(text, a) for a in call.args],
                "keyword_args": [{"name": k.arg, "expr": expression(text, k.value)} for k in call.keywords],
                "status": status, "caller_graph_reachable_from_source": is_reachable,
                "target_nodes": [e.get("targetNodeId") for e in observed],
            })

        class_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
        returned_factories = []
        for function in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            definition = {"file": file, "line": function.lineno,
                          "function": definition_identity(tree, function, file)}
            if function.decorator_list:
                result["decorated_definitions"].append({
                    **definition, "decorators": [expression(text, d) for d in function.decorator_list],
                    "graph_node_present": bool(by_definition.get((file, function.lineno))),
                    "callback_registration_verified": False,
                    "reason": "decorator_syntax_does_not_prove_framework_callback_invocation",
                })
            nested = {n.name: n for n in class_nodes if parents.get(n) is function}
            for ret in (n for n in ast.walk(function) if isinstance(n, ast.Return) and owner(n, parents) is function):
                if isinstance(ret.value, ast.Name) and ret.value.id in nested:
                    cls = nested[ret.value.id]
                    returned_factories.append(function)
                    result["returned_classes"].append({
                        **definition, "return_line": ret.lineno,
                        "class_identity": definition_identity(tree, cls, file), "class_line": cls.lineno,
                        "binding_status": "lexical_return_candidate",
                        "runtime_receiver_verified": False,
                        "reason": "return_statement_observed; class_rebinding_and_caller_binding_require_validation",
                    })

        for factory in dict.fromkeys(returned_factories):
            formals = [a.arg for a in [*factory.args.posonlyargs, *factory.args.args, *factory.args.kwonlyargs]]
            positional_formals = [a.arg for a in [*factory.args.posonlyargs, *factory.args.args]]
            factory_class = owning_class(factory, parents)
            for nested in (n for n in ast.walk(factory) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not factory):
                # Only report captures of this factory's parameters. Any
                # intervening binding makes the lexical relation uncertain.
                captures = set()
                for name in set(formals):
                    current = nested
                    shadowed = False
                    while current is not factory:
                        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            local_args = [*current.args.posonlyargs, *current.args.args, *current.args.kwonlyargs]
                            local_args += [a for a in (current.args.vararg, current.args.kwarg) if a]
                            shadowed |= any(a.arg == name for a in local_args)
                            shadowed |= any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store)
                                            for n in ast.walk(current))
                            shadowed |= any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names
                                            for n in ast.walk(current))
                            shadowed |= any(isinstance(n, (ast.Import, ast.ImportFrom))
                                            and any((a.asname or a.name.split('.')[0]) == name for a in n.names)
                                            for n in ast.walk(current))
                        current = parents.get(current)
                        if current is None:
                            shadowed = True
                            break
                    if not shadowed and any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
                                            for n in ast.walk(nested)):
                        captures.add(name)
                if captures:
                    result["closure_captures"].append({
                        "file": file, "line": nested.lineno,
                        "function": definition_identity(tree, nested, file),
                        "factory": definition_identity(tree, factory, file),
                        "captured_parameters": sorted(captures), "runtime_binding_verified": False,
                    })
            for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
                caller = owner(call, parents)
                if caller is None or not factory_class or owning_class(caller, parents) is not factory_class:
                    continue
                if not (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
                        and call.func.value.id == "self" and call.func.attr == factory.name
                        and formals and formals[0] == "self"):
                    continue
                actuals = []
                for formal, actual in zip(positional_formals[1:], call.args):
                    if isinstance(actual, ast.Starred):
                        break
                    actuals.append({"formal": formal, "actual": expression(text, actual)})
                actuals.extend({"formal": k.arg if k.arg in formals else None, "actual": expression(text, k.value)}
                               for k in call.keywords)
                result["factory_result_bindings"].append({
                    "file": file, "line": call.lineno, "expr": expression(text, call),
                    "factory": definition_identity(tree, factory, file),
                    "assigned_targets": assigned_targets(call, parents, text),
                    "parameter_candidates": actuals, "receiver_dispatch_verified": False,
                    "reason": "lexical_self_method_candidate; overrides_and_argument_binding_require_validation",
                })

        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Subscript)):
            lookup = call.func
            if not (isinstance(lookup.value, ast.Attribute) and lookup.value.attr == "__dict__"
                    and isinstance(lookup.value.value, ast.Name)):
                continue
            registry_name = lookup.value.value.id
            scope = owner(call, parents)
            shadowed = False
            while scope is not None:
                arguments = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
                arguments += [a for a in (scope.args.vararg, scope.args.kwarg) if a]
                shadowed |= any(a.arg == registry_name for a in arguments)
                shadowed |= any(isinstance(n, ast.Name) and n.id == registry_name and isinstance(n.ctx, ast.Store)
                                for n in ast.walk(scope))
                shadowed |= any(isinstance(n, (ast.Import, ast.ImportFrom))
                                and any((a.asname or a.name.split('.')[0]) == registry_name for a in n.names)
                                for n in ast.walk(scope))
                scope = owner(scope, parents)
            if shadowed:
                continue
            candidates = [n for n in class_nodes if n.name == lookup.value.value.id and parents.get(n) is tree]
            if len(candidates) != 1:
                continue
            registry = candidates[0]
            entries = []
            for statement in registry.body:
                targets = statement.targets if isinstance(statement, ast.Assign) else (
                    [statement.target] if isinstance(statement, ast.AnnAssign) else [])
                value = getattr(statement, "value", None)
                definitions = [n for n in class_nodes if isinstance(value, ast.Name) and n.name == value.id
                               and parents.get(n) is tree]
                if len(definitions) != 1:
                    continue
                for target in targets:
                    if isinstance(target, ast.Name):
                        cls = definitions[0]
                        entries.append({"key": target.id, "definition": definition_identity(tree, cls, file),
                                        "definition_line": cls.lineno, "declaration_line": statement.lineno,
                                        "condition": f"{expression(text, lookup.slice)} == {target.id!r}"})
            result["registry_lookups"].append({
                "file": file, "line": call.lineno, "expr": expression(text, call),
                "registry": definition_identity(tree, registry, file),
                "key_expr": expression(text, lookup.slice), "declared_candidates": entries,
                "assigned_targets": assigned_targets(call, parents, text),
                "bases": [expression(text, base) for base in registry.bases],
                "selected_target": None, "runtime_lookup_verified": False,
                "reason": "class_body_defaults_are_not_runtime_class_dictionary_proof",
            })

    for edge in edges.values():
        if id(edge) in matched_edges or edge.get("sourceNodeId") not in reachable:
            continue
        loc = call_location(edge)
        file = relative(loc.get("sourcefile"))
        line = int((loc.get("start") or {}).get("line") or 0)
        if not file or file not in trees:
            continue
        src_file, start, end = location(nodes.get(edge.get("sourceNodeId"), {}))
        reasons = []
        if src_file and (file != src_file or not start <= line <= end):
            reasons.append("callsite_outside_caller")
        if not all_calls.get((file, line)):
            reasons.append("location_has_no_call_expression")
        if reasons:
            result["graph_anomalies"].append({
                "file": file, "line": line, "source_node": edge.get("sourceNodeId"),
                "target_node": edge.get("targetNodeId"), "reasons": reasons,
                "graph_only_evidence": True,
                "note": "may_be_implicit_or_definition_location; do_not_use_as_concrete_callsite",
            })

    # A returned response can cross the framework boundary without appearing
    # as a normal call edge in the source-rooted graph.  For example, a source
    # function may return ``FileResponse(...)`` and a protocol layer may later
    # execute ``resp.prepare(request)``.  The dispatch site is real source
    # evidence, but it is not yet proof that this particular response reaches
    # the receiver.  Expose it as a bounded CCEC review request so the repair
    # loop keeps looking for the missing call edge instead of silently
    # downgrading to ``defer``.  No edge is synthesized here.
    source_file = relative(source.get("file"))
    source_line = int(source.get("line") or 0)
    source_function = None
    source_tree_info = trees.get(source_file)
    if source_tree_info and source_line:
        source_tree, source_text, source_parents = source_tree_info
        for function in ast.walk(source_tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                function.lineno <= source_line <= int(getattr(function, "end_lineno", function.lineno) or function.lineno)
            ):
                source_function = function
                break
    if source_function is not None and result["framework_dispatch_sites"]:
        returned_type_names: set[str] = set()

        def type_names(node: ast.AST | None) -> set[str]:
            names: set[str] = set()
            if node is None:
                return names
            for item in ast.walk(node):
                if isinstance(item, ast.Name):
                    names.add(item.id)
                elif isinstance(item, ast.Attribute):
                    names.add(item.attr)
            return names

        returned_type_names.update(type_names(source_function.returns))
        return_sites = []
        for returned in ast.walk(source_function):
            if not isinstance(returned, ast.Return) or owner(returned, source_parents) is not source_function:
                continue
            value = returned.value
            value_names = type_names(value)
            returned_type_names.update(value_names)
            return_sites.append({
                "file": source_file,
                "line": returned.lineno,
                "code": expression(source_text, returned),
                "returned_names": sorted(value_names),
            })

        for dispatch in result["framework_dispatch_sites"]:
            target_owner = str(dispatch.get("target_owner") or "")
            if not target_owner or target_owner not in returned_type_names:
                continue
            target_file = None
            target_line = 0
            target_function = str(dispatch.get("target_method") or "")
            target_args = []
            if target_function:
                for candidate_file, (candidate_tree, _candidate_text, candidate_parents) in trees.items():
                    for function in ast.walk(candidate_tree):
                        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or function.name != target_function:
                            continue
                        cls = owning_class(function, candidate_parents)
                        if cls is None or cls.name != target_owner:
                            continue
                        target_file = relative(candidate_file)
                        target_line = function.lineno
                        target_args = [
                            arg.arg for arg in [
                                *function.args.posonlyargs,
                                *function.args.args,
                                *function.args.kwonlyargs,
                            ]
                        ]
                        break
                    if target_file:
                        break
            if not target_file or not target_line:
                continue
            boundary = {
                "file": dispatch.get("file"),
                "line": dispatch.get("line"),
                "function": dispatch.get("function"),
                "expr": dispatch.get("expr"),
                "registration_line": dispatch.get("registration_line"),
                "registration_expr": dispatch.get("registration_expr"),
            }
            result["local_ccec_review_requests"].append({
                "kind": "returned_object_framework_dispatch",
                "boundary": boundary,
                "candidate_definitions": [{
                    "file": target_file,
                    "line": target_line,
                    "function": target_function,
                    "owner_class": target_owner,
                    "args": target_args,
                }],
                "binding_context": [{
                    "source_function": definition_identity(source_tree, source_function, source_file),
                    "source_return_sites": return_sites,
                    "returned_type_names": sorted(returned_type_names),
                    "framework_dispatch": dispatch,
                }],
                "source_relation": (
                    "source function returns the framework-dispatched response type; "
                    "caller/receiver binding is still unverified"
                ),
                "requires_review": [
                    "prove the returned object reaches the framework response parameter",
                    "prove the framework dispatch call is on the source execution path",
                    "verify the receiver resolves to the concrete target class",
                ],
                "automatic_edge_allowed": False,
                "proves_taint_propagation": False,
            })
            result["framework_return_chains"].append({
                "source": {
                    "file": source_file,
                    "function": definition_identity(source_tree, source_function, source_file),
                    "return_sites": return_sites,
                    "returned_type_names": sorted(returned_type_names),
                },
                "framework": {
                    "file": dispatch.get("file"),
                    "line": dispatch.get("line"),
                    "function": dispatch.get("function"),
                    "receiver": dispatch.get("receiver"),
                    "registration_line": dispatch.get("registration_line"),
                    "registration_expr": dispatch.get("registration_expr"),
                    "target_owner": target_owner,
                    "target_method": target_function,
                    "target": {
                        "file": target_file,
                        "line": target_line,
                        "function": target_function,
                    },
                },
                "status": "type_match_only",
                "source_object_binding_proven": False,
                "callgraph_edge_proven": False,
                "taint_propagation_proven": False,
                "reason": (
                    "the source returns the same concrete response type selected by the framework dispatch, "
                    "but the source-rooted callgraph does not contain the caller/return continuation"
                ),
            })
            dispatch["returned_object_type_match"] = True
            dispatch["source_return_sites"] = return_sites
            dispatch["proves_source_object_binding"] = False
            dispatch["reason"] = (
                "framework dispatch target matches a concrete type returned by the source function; "
                "runtime caller/receiver binding still requires review"
            )

    actions = result["diagnostic_actions"]
    if result["graph_anomalies"]:
        actions.append({"kind": "verify_callsite_provenance", "automatic_edge_allowed": False,
                        "count": len(result["graph_anomalies"])})
    missing_decorated = [d for d in result["decorated_definitions"] if not d["graph_node_present"]]
    if missing_decorated:
        actions.append({"kind": "verify_decorator_or_callback_semantics", "automatic_edge_allowed": False,
                        "definitions": missing_decorated})
    if result["registry_lookups"]:
        actions.append({"kind": "verify_registry_key_and_runtime_mapping", "automatic_edge_allowed": False,
                        "count": len(result["registry_lookups"])})
    if result["local_ccec_review_requests"]:
        actions.append({
            "kind": "review_return_object_framework_dispatch",
            "automatic_edge_allowed": False,
            "count": len(result["local_ccec_review_requests"]),
        })
    result["available"] = True
    result["counts"] = dict(Counter(item["status"] for item in result["boundaries"]))
    result["source_graph_nodes"] = sorted(roots)
    # These are review obligations, not inferred edges. Local graph defects
    # can be investigated before a complete source-to-sink path exists.
    for boundary in result["boundaries"]:
        if not boundary["caller_graph_reachable_from_source"] or boundary["status"] not in {
            "missing_graph_edge", "symbolic_target", "ambiguous_graph_location",
        }:
            continue
        file = boundary["file"]
        tree, text, parents = trees[file]
        calls = [c for c in all_calls[(file, boundary["line"])]
                 if c.col_offset + 1 == boundary["column"]]
        if len(calls) != 1:
            continue
        call = calls[0]
        caller = owner(call, parents)
        cls = owning_class(caller, parents)
        context = []
        target_definitions = []
        kind = None
        if isinstance(call.func, ast.Attribute):
            receiver = expression(text, call.func.value)
            for binding in result["factory_result_bindings"]:
                if binding["file"] != file or receiver not in binding["assigned_targets"]:
                    continue
                factories = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                             and definition_identity(tree, n, file) == binding["factory"]
                             and owning_class(n, parents) is cls]
                if len(factories) != 1:
                    continue
                factory = factories[0]
                returns = [r for r in result["returned_classes"] if r["function"] == binding["factory"]]
                returned_lines = {r["class_line"] for r in returns}
                targets = [n for n in ast.walk(factory) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                           and n.name == call.func.attr and isinstance(parents.get(n), ast.ClassDef)
                           and parents[n].lineno in returned_lines]
                if not targets:
                    continue
                kind = "factory_receiver_dispatch"
                target_definitions.extend(targets)
                context.append({"binding": binding, "returns": returns})
        elif isinstance(call.func, ast.Name) and cls is not None:
            # A classmethod can instantiate its class. Decorator syntax alone
            # still cannot establish the framework's callback invocation.
            args = [*caller.args.posonlyargs, *caller.args.args]
            is_class_receiver = args and call.func.id == args[0].arg and any(
                isinstance(d, ast.Name) and d.id == "classmethod" for d in caller.decorator_list)
            returns = [r for r in result["returned_classes"] if r["file"] == file and r["class_line"] == cls.lineno]
            callbacks = [n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                         and n.decorator_list and not by_definition.get((file, n.lineno))]
            if is_class_receiver and returns and callbacks:
                kind = "returned_class_callback_semantics"
                target_definitions.extend(callbacks)
                context.append({"returns": returns, "class_receiver": call.func.id,
                                "framework_invocation_verified": False})
        if not kind:
            continue
        definitions = []
        pair_edges = []
        owner_nodes = by_definition.get((file, caller.lineno), [])
        for target in dict.fromkeys(target_definitions):
            definitions.append({"file": file, "line": target.lineno,
                                "function": definition_identity(tree, target, file),
                                "args": [a.arg for a in [*target.args.posonlyargs, *target.args.args, *target.args.kwonlyargs]],
                                "decorators": [expression(text, d) for d in target.decorator_list]})
            for edge in edges.values():
                if edge.get("sourceNodeId") in owner_nodes and edge.get("targetNodeId") in by_definition.get((file, target.lineno), []):
                    loc = call_location(edge)
                    pair_edges.append({"target_definition_line": target.lineno,
                                       "observed_callsite_file": relative(loc.get("sourcefile")),
                                       "observed_callsite_line": (loc.get("start") or {}).get("line"),
                                       "note": "caller_target_pair_already_observed; verify_location_and_binding_before_adding_an_edge"})
        # Preserve complete factory bodies in numbered source windows. Imports
        # and registry declarations expose alternatives without selecting one.
        windows = []
        focus_nodes = [caller]
        factory_names = {r["function"] for c in context for r in c.get("returns", [])}
        focus_nodes.extend(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                           and definition_identity(tree, n, file) in factory_names)
        lines = text.splitlines()
        for node in dict.fromkeys(focus_nodes):
            start, end = node.lineno, min(node.end_lineno, node.lineno + 119)
            windows.append({"file": file, "start_line": start, "end_line": end,
                            "truncated": end < node.end_lineno,
                            "lines": [{"line": i, "code": lines[i - 1]} for i in range(start, end + 1)]})
        result["local_ccec_review_requests"].append({
            "kind": kind, "boundary": boundary, "candidate_definitions": definitions,
            "binding_context": context, "existing_caller_target_edges": pair_edges,
            "closure_captures": [c for c in result["closure_captures"] if c["factory"] in factory_names],
            "registry_lookups": [r for r in result["registry_lookups"] if r["file"] == file],
            "imports": [{"line": n.lineno, "code": expression(text, n)} for n in tree.body
                        if isinstance(n, (ast.Import, ast.ImportFrom))],
            "source_context": windows,
            "source_relation": "caller_reachable_in_observed_graph; argument_taint_not_proven",
            "requires_review": ["receiver_identity_and_possible_rebinding", "actual_to_formal_binding",
                                "branch_and_dispatch_guards", "framework_semantics_if_callback"],
            "automatic_edge_allowed": False, "proves_taint_propagation": False,
        })
    result["registered_task_dispatches"] = discover_registered_task_dispatches(
        dataset, source, call_line=None, sink_anchor=sink
    )
    if result["registered_task_dispatches"]:
        result["diagnostic_actions"].append({
            "kind": "review_registered_task_queue_dispatch",
            "automatic_edge_allowed": False,
            "source_dispatch_verified": True,
            "count": len(result["registered_task_dispatches"]),
        })
    return result
