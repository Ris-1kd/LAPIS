"""Validate SARIF endpoints without turning contract descriptions into proof."""

from __future__ import annotations

import ast
from collections import Counter
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .path_compat import is_relative_to


def has_validated_finding(run: dict[str, Any] | None) -> bool:
    if not run or run.get("result") != "finding" or run.get("returncode") != 0:
        return False
    quality = run.get("trace_quality") or {}
    return (quality.get("endpointValidation") or {}).get("accepted") is True


def _artifact_path(dataset_dir: Path, uri: str) -> Path | None:
    root = dataset_dir.resolve()
    parsed = urlparse(uri)
    if parsed.scheme and parsed.scheme != "file":
        return None
    raw = unquote(parsed.path if parsed.scheme else uri).replace("\\", "/")
    if parsed.netloc:
        raw = parsed.netloc + raw
    path = Path(raw)
    if path.is_absolute() and path.is_file():
        resolved = path.resolve()
        return resolved if is_relative_to(resolved, root) else None
    # YASA also emits file:///module.py for paths relative to its dataset.
    relative = raw.lstrip("/")
    candidates = {(base / relative).resolve() for base in (root, root / "source", root / "poc")}
    matches = [p for p in candidates if is_relative_to(p, root) and p.is_file()]
    return matches[0] if len(matches) == 1 else None


def _parameter_first_use(path: Path, endpoint: dict[str, Any], line: int) -> bool:
    """A definition-line parameter may be reported at any unmodified actual read."""
    symbol = endpoint.get("symbol")
    if not isinstance(symbol, str) or not symbol.isidentifier():
        return False
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        return False
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.lineno == endpoint.get("line")
                 and symbol in {a.arg for a in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs)}]
    if len(functions) != 1:
        return False
    names: list[ast.Name] = []

    class Reads(ast.NodeVisitor):
        def visit_Name(self, node: ast.Name) -> None:
            if node.id == symbol:
                names.append(node)

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            pass

        visit_AsyncFunctionDef = visit_FunctionDef
        visit_ClassDef = visit_FunctionDef
        visit_Lambda = visit_FunctionDef

    visitor = Reads()
    for statement in functions[0].body:
        visitor.visit(statement)
    reads = [n for n in names if isinstance(n.ctx, ast.Load)]
    if not reads:
        return False
    selected_reads = [node for node in reads if node.lineno == line]
    if not selected_reads:
        return False
    selected = min(selected_reads, key=lambda n: n.col_offset)
    stores = [n for n in names if isinstance(n.ctx, (ast.Store, ast.Del))]
    overwritten = any(n.lineno < line for n in stores)
    for store in (n for n in stores if n.lineno == line):
        # An assignment evaluates its RHS before rebinding its targets. A
        # separate earlier statement on the same line does not preserve the
        # input parameter, even though a later read spells the same name.
        read_before_binding = any(
            isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None
            and selected in ast.walk(node.value)
            and any(store in ast.walk(target) for target in
                    (node.targets if isinstance(node, ast.Assign) else [node.target]))
            for node in ast.walk(functions[0])
        )
        overwritten = overwritten or not read_before_binding
    return not overwritten


def _assigned_variable_first_use(path: Path, endpoint: dict[str, Any], line: int) -> bool:
    """Match a source assignment when SARIF starts at its first source-labeled read."""
    symbol = endpoint.get("symbol")
    source_line = endpoint.get("line")
    if not isinstance(symbol, str) or not symbol.isidentifier() or not isinstance(source_line, int):
        return False
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        return False

    functions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= source_line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if not functions:
        return False
    function = min(functions, key=lambda node: int(getattr(node, "end_lineno", node.lineno)) - node.lineno)
    scoped_names: list[ast.Name] = []
    scoped_assignments: list[ast.Assign | ast.AnnAssign] = []

    class FunctionScope(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            if node is function:
                for statement in node.body:
                    self.visit(statement)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            return

        def visit_Lambda(self, node: ast.Lambda) -> None:
            return

        def visit_Name(self, node: ast.Name) -> None:
            if node.id == symbol:
                scoped_names.append(node)

        def visit_Assign(self, node: ast.Assign) -> None:
            scoped_assignments.append(node)
            self.generic_visit(node)

        def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
            scoped_assignments.append(node)
            self.generic_visit(node)

    FunctionScope().visit(function)

    def assigns_symbol(target: ast.AST) -> bool:
        return any(
            isinstance(node, ast.Name) and node.id == symbol and isinstance(node.ctx, ast.Store)
            for node in ast.walk(target)
        )

    source_assignments = [
        node for node in scoped_assignments
        if node.lineno == source_line
        and any(assigns_symbol(target) for target in (node.targets if isinstance(node, ast.Assign) else [node.target]))
    ]
    if len(source_assignments) != 1:
        return False
    source_stores = [
        node for node in scoped_names
        if node.lineno == source_line and isinstance(node.ctx, ast.Store)
        and any(
            node in ast.walk(target)
            for target in (source_assignments[0].targets if isinstance(source_assignments[0], ast.Assign) else [source_assignments[0].target])
        )
    ]
    if len(source_stores) != 1:
        return False
    source_store = source_stores[0]
    source_position = (source_store.lineno, source_store.col_offset)
    later_names = [node for node in scoped_names if (node.lineno, node.col_offset) > source_position]
    reads = [node for node in later_names if isinstance(node.ctx, ast.Load)]
    if not reads:
        return False
    first = min(reads, key=lambda node: (node.lineno, node.col_offset))
    overwritten = any(
        isinstance(node.ctx, (ast.Store, ast.Del))
        and (node.lineno, node.col_offset) < (first.lineno, first.col_offset)
        for node in later_names
    )
    return not overwritten and line == first.lineno


def _endpoint_matches(
    location: dict[str, Any], endpoint: dict[str, Any] | None, dataset_dir: Path,
    *, allow_parameter_use: bool = False, allow_assignment_use: bool = False,
) -> bool | None:
    if not endpoint:
        return None
    actual = _artifact_path(dataset_dir, str(location.get("uri") or ""))
    expected = _artifact_path(dataset_dir, str(endpoint.get("file") or ""))
    if actual is None or expected is None or actual != expected:
        return False
    if not isinstance(endpoint.get("line"), int) or not location.get("line_valid"):
        return False
    if location.get("line") == endpoint["line"]:
        return True
    if allow_parameter_use and _parameter_first_use(actual, endpoint, location["line"]):
        return True
    return bool(
        allow_assignment_use
        and location.get("source_label") is True
        and location.get("affected_node_name") == endpoint.get("symbol")
        and _assigned_variable_first_use(actual, endpoint, location["line"])
    )


def _trace_location(item: dict[str, Any], dataset_dir: Path) -> dict[str, Any]:
    location = item.get("location") or {}
    physical = location.get("physicalLocation") or {}
    region = physical.get("region") or {}
    uri = (physical.get("artifactLocation") or {}).get("uri")
    line = region.get("startLine")
    path = _artifact_path(dataset_dir, str(uri or ""))
    snippet = region.get("snippet") or {}
    text = str((location.get("message") or {}).get("text") or "") + "\n" + str(snippet.get("text") or "")
    affected = str(snippet.get("affectedNodeName") or "")
    source_lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if path else []
    kinds = item.get("kinds") or []
    return {
        "uri": uri, "line": line, "exists": path is not None,
        "line_valid": isinstance(line, int) and not isinstance(line, bool) and 1 <= line <= len(source_lines),
        "affected_node_name": snippet.get("affectedNodeName"),
        "source_label": "source" in kinds or bool(re.search(r"\bSOURCE\b", text)),
        "sink_label": "sink" in kinds or bool(re.search(r"\bSINK\b", text)),
        "contract_evidence": bool(re.search(r"LAPIS (?:CTPC|CCEC)|CTPC FACT|CTPC Boundary", affected + "\n" + text)),
        "trace_gap": "FACT TRACE GAP" in text or "without an actual propagated source-to-boundary" in text,
    }


def _runtime_route_evidence_status(
    evidence: dict[str, Any] | None,
    locations: list[dict[str, Any]],
    dataset_dir: Path,
    expected_source: dict[str, Any] | None,
    expected_sink: dict[str, Any] | None,
) -> dict[str, Any]:
    """Check an observed identity flow joined to reviewed CCEC/CTPC evidence."""
    evidence = evidence or {}
    probe = evidence.get("runtime_probe") or {}
    probe_source = probe.get("source") or {}
    probe_sink = probe.get("sink") or {}
    path_edges = evidence.get("static_path_edges") or []
    dispatches = evidence.get("ccec_dispatches") or []
    transfer_kinds = {
        "call_argument_to_parameter", "keyword_argument_to_parameter",
        "mapping_key_argument_to_parameter", "mapping_key_keyword_to_parameter",
        "receiver_argument_to_parameter", "callback_argument_to_parameter",
        "iterable_argument_to_parameter", "call_result_to_assignment",
        "call_return_to_assignment", "nested_call_return",
        "constructor_result_to_return", "kwargs_mapping_entry_forward",
        "kwargs_mapping_value_to_parameter", "sequence_subclass_constructor",
        "object_field_receiver_alias",
    }
    observed_sites = Counter()
    for location in locations:
        path = _artifact_path(dataset_dir, str(location.get("uri") or ""))
        line = location.get("line")
        if path is not None and isinstance(line, int):
            observed_sites[(path.resolve(), line)] += 1
    required_sites = Counter()
    path_edges_complete = bool(path_edges)
    native_static_kinds = {
        "source_anchor", "assignment", "sink_argument", "return_value",
        "tuple_return_mapping_to_assignment",
        "mapping_value_lookup_argument_to_parameter",
        "sequence_append_element",
        "tuple_return_collection_to_assignment",
    }
    native_static_sites: set[tuple[Path, int]] = set()
    for edge in path_edges:
        site = edge.get("evidence") or {}
        path = _artifact_path(dataset_dir, str(site.get("file") or ""))
        line = site.get("line")
        if path is None or not isinstance(line, int):
            path_edges_complete = False
            continue
        site_key = (path.resolve(), line)
        required_sites[site_key] += 1
        if edge.get("kind") in native_static_kinds or (
            edge.get("kind") == "object_field_persistence"
            and edge.get("resolution") == "same_constructor_object"
        ):
            # The static graph resolves this field handoff by proving that
            # construction and the later sink method use the same instance.
            # It is a native object-identity transfer, like the equivalent
            # exception in _ctpc_static_graph_coverage; requiring a separate
            # SARIF location for the field read would reject otherwise fully
            # covered CCEC+CTPC paths whose target method contains the sink.
            native_static_sites.add(site_key)

    def _dispatch_target_sink_site(
        dispatch: dict[str, Any], active_edge_ids: frozenset[str] = frozenset(),
    ) -> tuple[Path, int] | None:
        """Return the sink site reached by an exact consumed CCEC dispatch chain."""
        edge_id = str(dispatch.get("edge_id") or "")
        if not edge_id or edge_id in active_edge_ids:
            return None
        target_file = _artifact_path(dataset_dir, str(dispatch.get("target_file") or ""))
        target_function = str(dispatch.get("target_function") or "").rsplit(".", 1)[-1]
        try:
            target_line = int(dispatch.get("target_line") or 0)
            dispatch_line = int(dispatch.get("callsite_line") or 0)
        except (TypeError, ValueError):
            return None
        dispatch_file = _artifact_path(dataset_dir, str(dispatch.get("callsite_file") or ""))
        if target_file is None or target_line <= 0 or not target_function or dispatch_file is None or dispatch_line <= 0:
            return None
        try:
            tree = ast.parse(target_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, SyntaxError):
            return None
        definitions = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and int(getattr(node, "lineno", 0) or 0) == target_line
            and node.name == target_function
        ]
        if len(definitions) != 1:
            return None
        definition = definitions[0]
        definition_start = int(getattr(definition, "lineno", target_line) or target_line)
        definition_end = int(getattr(definition, "end_lineno", definition_start) or definition_start)
        parents = {
            child: node for node in ast.walk(tree)
            for child in ast.iter_child_nodes(node)
        }
        owner_name = ""
        owner = parents.get(definition)
        while owner is not None:
            if isinstance(owner, ast.ClassDef):
                owner_name = owner.name
                break
            owner = parents.get(owner)
        target_symbol = f"{owner_name}.{target_function}" if owner_name else target_function

        # A CCEC dispatch can be the control-flow bridge into the method that
        # owns the statically proven sink, even when its caller-side callsite
        # is absent from the value-flow graph. Accept that bridge only when
        # the exact configured sink site is on the same static path and lies
        # inside the uniquely resolved consumed target definition.
        expected_sink_file = _artifact_path(
            dataset_dir, str((expected_sink or {}).get("file") or "")
        )
        try:
            expected_sink_line = int((expected_sink or {}).get("line") or 0)
        except (TypeError, ValueError):
            expected_sink_line = 0
        if (expected_sink_file is not None
                and expected_sink_file.resolve() == target_file.resolve()
                and definition_start <= expected_sink_line <= definition_end):
            for edge in path_edges:
                sink_node = str(edge.get("to") or "")
                if (edge.get("kind") not in {"sink_argument", "sink_receiver_argument"}
                        and "::sink:" not in sink_node):
                    continue
                site = edge.get("evidence") or {}
                site_file = _artifact_path(dataset_dir, str(site.get("file") or ""))
                try:
                    site_line = int(site.get("line") or 0)
                except (TypeError, ValueError):
                    continue
                if (site_file is not None
                        and site_file.resolve() == expected_sink_file.resolve()
                        and site_line == expected_sink_line):
                    return site_file.resolve(), site_line

        # A reviewed entrypoint edge may dispatch into a method that contains
        # another exactly consumed CCEC call. Follow that call only when its
        # callsite is inside the uniquely resolved target body. This proves a
        # chain such as BaseStore.search -> SqliteStore.batch -> _batch_search_ops
        # without claiming that the first target itself owns the configured sink.
        next_active = active_edge_ids | {edge_id}
        for downstream in dispatches:
            downstream_edge_id = str(downstream.get("edge_id") or "")
            if downstream_edge_id in next_active:
                continue
            downstream_file = _artifact_path(
                dataset_dir, str(downstream.get("callsite_file") or "")
            )
            try:
                downstream_line = int(downstream.get("callsite_line") or 0)
                downstream_matches = int(downstream.get("runtime_match_count") or 0)
            except (TypeError, ValueError):
                continue
            if (downstream_file is None
                    or downstream_file.resolve() != target_file.resolve()
                    or not definition_start <= downstream_line <= definition_end
                    or downstream_matches <= 0):
                continue
            sink_site = _dispatch_target_sink_site(downstream, next_active)
            if sink_site is not None:
                return sink_site

        dispatch_indexes = [
            index for index, edge in enumerate(path_edges)
            if edge.get("kind") in transfer_kinds
            and (edge.get("evidence") or {}).get("line") == dispatch_line
            and _artifact_path(dataset_dir, str(((edge.get("evidence") or {}).get("file")) or "")) == dispatch_file
        ]
        if len(dispatch_indexes) != 1:
            return None
        target_prefix = "{}::{}::".format(
            str(dispatch.get("target_file") or "").replace("\\", "/").lstrip("/"),
            target_symbol,
        )
        target_on_path = any(
            target_prefix in str(edge.get("from") or "")
            or target_prefix in str(edge.get("to") or "")
            for edge in path_edges[dispatch_indexes[0]:]
        )
        if not target_on_path:
            return None
        for edge in reversed(path_edges[dispatch_indexes[0]:]):
            sink_node = str(edge.get("to") or "")
            if edge.get("kind") not in {"sink_argument", "sink_receiver_argument"} and "::sink:" not in sink_node:
                continue
            site = edge.get("evidence") or {}
            site_file = _artifact_path(dataset_dir, str(site.get("file") or ""))
            try:
                site_line = int(site.get("line") or 0)
            except (TypeError, ValueError):
                continue
            if site_file is not None and site_line > 0:
                return site_file.resolve(), site_line
        return None

    source_match_indexes = [
        index for index, location in enumerate(locations)
        if expected_source and _endpoint_matches(
            location, expected_source, dataset_dir,
            allow_parameter_use=True,
            allow_assignment_use=True,
        ) is True
    ]
    sink_match_indexes = [
        index for index, location in enumerate(locations)
        if expected_sink and _endpoint_matches(location, expected_sink, dataset_dir) is True
    ]
    configured_source_precedes_sink = any(
        source_index <= sink_index
        for source_index in source_match_indexes
        for sink_index in sink_match_indexes
    )
    expected_source_file = _artifact_path(
        dataset_dir, str((expected_source or {}).get("file") or "")
    )
    try:
        expected_source_line = int((expected_source or {}).get("line") or 0)
    except (TypeError, ValueError):
        expected_source_line = 0
    expected_source_site = (
        (expected_source_file.resolve(), expected_source_line)
        if expected_source_file is not None and expected_source_line > 0
        else None
    )
    path_sites_present_in_sarif = path_edges_complete and all(
        observed_sites[site] > 0
        or (site == expected_source_site and configured_source_precedes_sink)
        for site in required_sites
    )

    runtime_observations = list(probe.get("identity_path_observations") or [])
    if not runtime_observations:
        runtime_observations = [
            item for stack in (probe_source.get("callback_stacks") or [])
            for item in stack if isinstance(item, dict)
        ]
    # The stop-at-sink probe records the complete execution stack at the
    # configured sink invocation. Include those frames so a consumed CCEC
    # dispatch can join a real runtime target body even when the bounded
    # identity path omitted the callsite line itself.
    for invocation in probe_sink.get("observations") or []:
        if isinstance(invocation, dict):
            runtime_observations.extend(
                item for item in (invocation.get("execution_stack") or [])
                if isinstance(item, dict)
            )
    runtime_sites: set[tuple[str, int]] = set()
    runtime_site_records: list[tuple[str, int, str]] = []
    for item in runtime_observations:
        if not isinstance(item, dict):
            continue
        try:
            line = int(item.get("line") or 0)
        except (TypeError, ValueError):
            continue
        file_name = str(item.get("file") or "").replace("\\", "/")
        if file_name and line > 0:
            runtime_sites.add((file_name, line))
            runtime_site_records.append((file_name, line, str(item.get("function") or "")))

    dispatches_exact = bool(dispatches)
    dispatches_on_path = bool(dispatches)
    dispatch_target_sink_sites: list[tuple[Path, int] | None] = []
    for dispatch in dispatches:
        try:
            line = int(dispatch.get("callsite_line") or 0)
            match_count = int(dispatch.get("runtime_match_count") or 0)
        except (TypeError, ValueError):
            dispatches_exact = dispatches_on_path = False
            continue
        path = _artifact_path(dataset_dir, str(dispatch.get("callsite_file") or ""))
        if not dispatch.get("edge_id") or path is None or line <= 0 or match_count <= 0:
            dispatches_exact = dispatches_on_path = False
            continue
        on_path = any(
            edge.get("kind") in transfer_kinds
            and (edge.get("evidence") or {}).get("line") == line
            and _artifact_path(dataset_dir, str(((edge.get("evidence") or {}).get("file")) or "")) == path
            for edge in path_edges
        )
        target_sink_site = _dispatch_target_sink_site(dispatch)
        dispatch_target_sink_sites.append(target_sink_site)
        if not on_path and target_sink_site is not None:
            on_path = True
        dispatches_on_path = dispatches_on_path and on_path
    ccec_dispatch_target_reaches_static_sink_path = bool(dispatches) and all(
        site is not None for site in dispatch_target_sink_sites
    )
    ccec_dispatch_target_sink_path_present_in_sarif = (
        ccec_dispatch_target_reaches_static_sink_path
        and all(
            site is not None and observed_sites[site] > 0
            for site in dispatch_target_sink_sites
        )
    )

    probe_source_path = _artifact_path(dataset_dir, str(probe_source.get("file") or ""))
    probe_sink_path = _artifact_path(dataset_dir, str(probe_sink.get("file") or ""))
    expected_source_path = _artifact_path(dataset_dir, str((expected_source or {}).get("file") or ""))
    expected_sink_path = _artifact_path(dataset_dir, str((expected_sink or {}).get("file") or ""))
    probe_endpoints_match = bool(
        expected_source_path is not None and expected_sink_path is not None
        and probe_source_path == expected_source_path and probe_sink_path == expected_sink_path
        and probe_source.get("line") == (expected_source or {}).get("line")
        and probe_sink.get("line") == (expected_sink or {}).get("line")
    )
    try:
        verified_ccec_count = int(evidence.get("ccec_verified_materialized_edge_count", 0) or 0)
        source_count = int(evidence.get("yasa_source_count", 0) or 0)
        sink_count = int(evidence.get("yasa_sink_count", 0) or 0)
        forced_findings = int(evidence.get("ctpc_forced_findings", 0) or 0)
        sink_invocations = int(probe_sink.get("invocation_count", 0) or 0)
    except (TypeError, ValueError):
        verified_ccec_count = source_count = sink_count = forced_findings = sink_invocations = 0

    if probe_source.get("kind") == "entrypoint_parameter":
        source_binding_proven = (
            probe_source.get("parameter_binding_observed") is True
            and probe_source.get("parameter_binding_matches_entrypoint_argument") is True
        )
    else:
        source_binding_proven = (
            probe_source.get("assignment_observed") is True
            and probe_source.get("call_return_identity_matches_assignment") is True
        )

    runtime_probe_identity_path_proven = bool(
        probe.get("accepted") is True
        and probe.get("status") == "accepted"
        and probe_endpoints_match
        and source_binding_proven
        and (not probe_source.get("identity_selector") or probe_source.get("selected_identity_observed") is True)
        and (
            probe_sink.get("source_identity_at_argument") is True
            or probe_sink.get("source_value_contained_at_argument") is True
        )
        and sink_invocations > 0
        and bool(runtime_sites)
    )
    def _runtime_file_matches(path: Path, runtime_file: str) -> bool:
        normalized = str(path).replace("\\", "/")
        runtime = runtime_file.replace("\\", "/")
        return normalized.endswith("/" + runtime) or runtime.endswith("/" + normalized) or normalized == runtime

    def _dispatch_target_seen(dispatch: dict[str, Any]) -> bool:
        target_file = _artifact_path(dataset_dir, str(dispatch.get("target_file") or ""))
        target_function = str(dispatch.get("target_function") or "").rsplit(".", 1)[-1]
        try:
            target_line = int(dispatch.get("target_line") or 0)
        except (TypeError, ValueError):
            return False
        if target_file is None or target_line <= 0 or not target_function:
            return False
        try:
            tree = ast.parse(target_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, SyntaxError):
            return False
        definitions = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and int(getattr(node, "lineno", 0) or 0) == target_line
            and node.name == target_function
        ]
        if len(definitions) != 1:
            return False
        end_line = int(getattr(definitions[0], "end_lineno", target_line) or target_line)
        return any(
            _runtime_file_matches(target_file, runtime_file)
            and target_line <= runtime_line <= end_line
            and runtime_function == target_function
            for runtime_file, runtime_line, runtime_function in runtime_site_records
        )

    runtime_observed_dispatches = [
        dispatch for dispatch in dispatches
        if _dispatch_target_seen(dispatch) or any(
            line == runtime_line and _runtime_file_matches(path, runtime_file)
            for runtime_file, runtime_line in runtime_sites
            for path in [_artifact_path(dataset_dir, str(dispatch.get("callsite_file") or ""))]
            for line in [int(dispatch.get("callsite_line") or 0)]
            if path is not None
        )
    ]
    ccec_dispatches_join_runtime_path = bool(runtime_observed_dispatches) and dispatches_exact and all(
        any(
            line == runtime_line and _runtime_file_matches(path, runtime_file)
            for runtime_file, runtime_line in runtime_sites
        ) or _dispatch_target_seen(dispatch)
        for dispatch in runtime_observed_dispatches
        for path in [_artifact_path(dataset_dir, str(dispatch.get("callsite_file") or ""))]
        for line in [int(dispatch.get("callsite_line") or 0)]
        if path is not None
    )
    ccec_dispatch_sites_present_in_sarif = dispatches_exact and all(
        observed_sites[(path.resolve(), line)] > 0
        for dispatch in dispatches
        for path in [_artifact_path(dataset_dir, str(dispatch.get("callsite_file") or ""))]
        for line in [int(dispatch.get("callsite_line") or 0)]
        if path is not None
    ) and bool(dispatches)
    ccec_dispatch_sites_present_in_sarif = ccec_dispatch_sites_present_in_sarif or (
        dispatches_exact and ccec_dispatches_join_runtime_path
    )

    # An interprocedural edge can be present in the source-derived static
    # path while YASA's SARIF lists only the CTPC-local transfer sites. Account
    # for omitted call/parameter sites only after an exact consumed CCEC edge
    # joins that same static path and its target reaches the configured sink.
    static_ccec_bridge_sites: set[tuple[Path, int]] = set()
    if (evidence.get("static_dataflow_path_proven") is True
            and evidence.get("ctpc_static_path_covered") is True
            and dispatches_exact and dispatches_on_path):
        for dispatch in dispatches:
            if _dispatch_target_sink_site(dispatch) is None:
                continue
            try:
                dispatch_line = int(dispatch.get("callsite_line") or 0)
            except (TypeError, ValueError):
                continue
            dispatch_file = _artifact_path(dataset_dir, str(dispatch.get("callsite_file") or ""))
            if dispatch_file is None or dispatch_line <= 0:
                continue
            dispatch_indexes = [
                index for index, edge in enumerate(path_edges)
                if edge.get("kind") in transfer_kinds
                and (edge.get("evidence") or {}).get("line") == dispatch_line
                and _artifact_path(dataset_dir, str(((edge.get("evidence") or {}).get("file")) or "")) == dispatch_file
            ]
            if len(dispatch_indexes) != 1:
                continue
            for edge in path_edges[dispatch_indexes[0]:]:
                if edge.get("kind") not in transfer_kinds:
                    continue
                site = edge.get("evidence") or {}
                path = _artifact_path(dataset_dir, str(site.get("file") or ""))
                try:
                    line = int(site.get("line") or 0)
                except (TypeError, ValueError):
                    continue
                if path is not None and line > 0:
                    static_ccec_bridge_sites.add((path.resolve(), line))
    path_sites_accounted_for = path_edges_complete and all(
        observed_sites[site] > 0
        or (site == expected_source_site and configured_source_precedes_sink)
        or site in static_ccec_bridge_sites
        or (
            site in native_static_sites
            and evidence.get("static_dataflow_path_proven") is True
            and evidence.get("ctpc_static_path_covered") is True
        )
        for site in required_sites
    )

    checks = {
        "runtime_probe_accepted": probe.get("accepted") is True and probe.get("status") == "accepted",
        "runtime_probe_source_assignment_observed": probe_source.get("assignment_observed") is True,
        "runtime_probe_source_return_identity_matches": probe_source.get("call_return_identity_matches_assignment") is True,
        "runtime_probe_source_parameter_binding_observed": (
            probe_source.get("parameter_binding_observed") is True
            and probe_source.get("parameter_binding_matches_entrypoint_argument") is True
        ),
        "runtime_probe_source_binding_proven": source_binding_proven,
        "runtime_probe_endpoints_match_configuration": probe_endpoints_match,
        "runtime_probe_observed_source_identity_at_sink": (
            probe_sink.get("source_identity_at_argument") is True
            or probe_sink.get("source_value_contained_at_argument") is True
        ) and sink_invocations > 0,
        "runtime_identity_path_proven": runtime_probe_identity_path_proven,
        "static_dataflow_path_proven": evidence.get("static_dataflow_path_proven") is True,
        "ctpc_static_path_covered": evidence.get("ctpc_static_path_covered") is True,
        "path_evidence_sites_present_in_sarif": path_sites_present_in_sarif,
        "static_ccec_bridge_sites_verified": bool(static_ccec_bridge_sites),
        "path_evidence_sites_accounted_for": path_sites_accounted_for,
        "configured_source_present_before_sink": bool(source_match_indexes) and configured_source_precedes_sink,
        "configured_sink_present_in_trace": bool(sink_match_indexes),
        "ccec_review_accepted": evidence.get("ccec_review_accepted") is True,
        "ccec_application_reliable": evidence.get("ccec_application_reliable") is True and verified_ccec_count > 0,
        "ccec_dispatches_exactly_observed": dispatches_exact and len(dispatches) == verified_ccec_count,
        "ccec_dispatches_join_static_path": evidence.get("reviewed_ccec_path_joined") is True and dispatches_on_path,
        "ccec_dispatch_target_reaches_static_sink_path": ccec_dispatch_target_reaches_static_sink_path,
        "ccec_dispatches_join_runtime_path": ccec_dispatches_join_runtime_path,
        "ccec_dispatch_sites_present_in_sarif": ccec_dispatch_sites_present_in_sarif,
        "ccec_dispatch_target_sink_path_present_in_sarif": ccec_dispatch_target_sink_path_present_in_sarif,
        "yasa_source_observed_after_ccec": source_count > 0,
        "yasa_sink_observed_after_ccec": sink_count > 0,
        "yasa_configured_sink_reached_after_ccec": evidence.get("yasa_post_ccec_sink_reached") is True,
        "ctpc_review_accepted": evidence.get("ctpc_review_accepted") is True,
        "ctpc_reviewed_virtual_sink_path_proven": (
            evidence.get("ctpc_reviewed_virtual_sink_path_proven") is True
        ),
        "ctpc_finding_observed": evidence.get("ctpc_final_run_finding") is True and forced_findings > 0,
    }
    reviewed_consumption = all(checks[key] for key in (
        "ccec_review_accepted",
        "ccec_application_reliable", "ccec_dispatches_exactly_observed",
        "yasa_source_observed_after_ccec", "yasa_sink_observed_after_ccec",
        "yasa_configured_sink_reached_after_ccec", "ctpc_review_accepted", "ctpc_finding_observed",
    ))
    # A complete static source-to-sink graph is an independent proof route;
    # it must not also require a runtime identity probe. CTPC sites remain
    # visible in SARIF, while omitted interprocedural transfer sites must be
    # accounted for by the exact consumed CCEC bridge in the same graph.
    static_route = reviewed_consumption and all(checks[key] for key in (
        "static_dataflow_path_proven", "ctpc_static_path_covered",
        "path_evidence_sites_accounted_for", "ccec_dispatches_join_static_path",
    )) and (
        checks["ccec_dispatch_sites_present_in_sarif"]
        or checks["ccec_dispatch_target_sink_path_present_in_sarif"]
    )
    runtime_route = reviewed_consumption and all(checks[key] for key in (
        "runtime_probe_accepted", "runtime_probe_source_binding_proven",
        "runtime_probe_endpoints_match_configuration",
        "runtime_probe_observed_source_identity_at_sink",
        "runtime_identity_path_proven",
        "ccec_dispatches_join_runtime_path",
        "ccec_dispatch_sites_present_in_sarif",
    ))
    reviewed_ctpc_route = all(checks[key] for key in (
        "ctpc_reviewed_virtual_sink_path_proven",
        "configured_source_present_before_sink",
        "configured_sink_present_in_trace",
        "ccec_review_accepted",
        "ccec_application_reliable",
        "ctpc_review_accepted",
        "ctpc_finding_observed",
    ))
    checks["static_route_proven"] = static_route
    checks["runtime_route_proven"] = runtime_route
    checks["reviewed_ctpc_route_proven"] = reviewed_ctpc_route
    checks["route_proof_available"] = static_route or runtime_route or reviewed_ctpc_route
    return {
        "accepted": checks["route_proof_available"],
        "checks": checks,
        "static_path_site_count": len(required_sites),
        "sarif_path_site_count": sum(observed_sites[site] > 0 for site in required_sites),
        "reviewed_dispatch_count": len(dispatches),
        "runtime_path_site_count": len(runtime_sites),
        "proof_kind": (
            "runtime_identity_probe_plus_reviewed_ccec_and_ctpc_path"
            if runtime_route
            else "static_dataflow_graph_plus_reviewed_ccec_and_ctpc_path"
            if static_route
            else "reviewed_ctpc_virtual_sink_path"
            if reviewed_ctpc_route
            else None
        ),
    }


def validate_finding_trace(
    sarif_path: Path,
    dataset_dir: Path,
    expected_source: dict[str, Any] | None = None,
    expected_sink: dict[str, Any] | None = None,
    runtime_path_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []
    for run_index, run in enumerate(sarif.get("runs") or []):
        for index, result in enumerate(run.get("results") or []):
            flows = []
            attributes = str((result.get("sinkInfo") or {}).get("sinkAttribute") or "")
            virtual = "virtual sink" in attributes.lower()
            for flow_index, flow in enumerate(result.get("codeFlows") or []):
                for thread_index, thread in enumerate(flow.get("threadFlows") or []):
                    locations = [_trace_location(item, dataset_dir) for item in thread.get("locations") or []]
                    sources = [i for i, x in enumerate(locations) if x["source_label"]]
                    sinks = [i for i, x in enumerate(locations) if x["sink_label"]]
                    sink_index = sinks[-1] if sinks else len(locations) - 1
                    sink = locations[sink_index] if locations else {}
                    source_matches = [
                        location_index for location_index, location in enumerate(locations)
                        if _endpoint_matches(
                            location, expected_source, dataset_dir,
                            allow_parameter_use=True,
                            allow_assignment_use=True,
                        ) is True
                    ]
                    source_at_trace_origin = bool(
                        locations and _endpoint_matches(
                            locations[0], expected_source, dataset_dir,
                            allow_parameter_use=True,
                            allow_assignment_use=True,
                        ) is True
                    )
                    sink_ok = _endpoint_matches(sink, expected_sink, dataset_dir)
                    valid = bool(locations) and all(x["exists"] and x["line_valid"] for x in locations)
                    needs_review = virtual or any(x["contract_evidence"] or x["trace_gap"] for x in locations)
                    route_evidence = _runtime_route_evidence_status(
                        runtime_path_evidence, locations, dataset_dir, expected_source, expected_sink,
                    ) if needs_review else {"accepted": False, "checks": {}, "proof_kind": None}
                    source_matches_before_sink = [i for i in source_matches if i <= sink_index]
                    route_source_exception = bool(
                        not source_at_trace_origin
                        and needs_review
                        and route_evidence.get("accepted") is True
                        and (
                            (
                                (route_evidence.get("checks") or {}).get("static_route_proven") is True
                                and (route_evidence.get("checks") or {}).get("configured_source_present_before_sink") is True
                                and (route_evidence.get("checks") or {}).get("configured_sink_present_in_trace") is True
                            )
                            or (
                                (route_evidence.get("checks") or {}).get("runtime_probe_source_binding_proven") is True
                                and (route_evidence.get("checks") or {}).get("runtime_probe_observed_source_identity_at_sink") is True
                            )
                        )
                    )
                    source_ok = bool(source_at_trace_origin or route_source_exception) if expected_source else None
                    source_index = (
                        0 if source_at_trace_origin
                        else source_matches_before_sink[0]
                        if route_source_exception and source_matches_before_sink
                        else 0
                        if route_source_exception
                        else sources[0] if sources else 0
                    )
                    source = locations[source_index] if locations else {}
                    ordered = bool(locations) and source_index <= sink_index
                    structure = bool(valid and ordered and (source_ok if expected_source else sources)
                                     and (sink_ok if expected_sink else sinks))
                    failures = []
                    if not valid:
                        failures.append("invalid_source_locations")
                    if not expected_source or not expected_sink:
                        failures.append("configured_endpoints_missing")
                    if expected_source and not source_matches and not route_source_exception:
                        failures.append("configured_source_not_in_trace")
                    elif expected_source and not source_ok:
                        failures.append("configured_source_not_at_trace_origin_without_reviewed_route_proof")
                    if expected_sink and not sink_ok:
                        failures.append("configured_sink_not_at_trace_end")
                    if not ordered:
                        failures.append("source_after_sink")
                    if needs_review and not route_evidence.get("accepted"):
                        failures.append("contract_evidence_requires_actual_propagation_proof")
                    flows.append({
                        "code_flow_index": flow_index, "thread_flow_index": thread_index,
                        "location_count": len(locations), "locations": locations,
                        "all_locations_valid": valid, "source_endpoint_present": bool(sources),
                        "sink_endpoint_present": bool(sinks), "source_at_trace_origin": source_at_trace_origin,
                        "expected_source_present": bool(source_matches_before_sink),
                        "expected_sink_present": sink_ok, "structurally_valid": structure,
                        "requires_propagation_review": needs_review and not route_evidence.get("accepted"),
                        "strict_actual_trace_accepted": not needs_review and not failures,
                        "runtime_path_evidence": route_evidence,
                        "acceptance_basis": route_evidence.get("proof_kind") if route_evidence.get("accepted") else "strict_actual_trace" if not needs_review and not failures else None,
                        "accepted": not failures, "failures": failures,
                    })
            locations = [x for flow in flows for x in flow["locations"]]
            findings.append({
                "run_index": run_index, "index": index, "location_count": len(locations),
                "all_locations_valid": bool(flows) and all(f["all_locations_valid"] for f in flows),
                "source_endpoint_present": any(f["source_endpoint_present"] for f in flows),
                "sink_endpoint_present": any(f["sink_endpoint_present"] for f in flows),
                "expected_source_present": any(f["expected_source_present"] is True for f in flows) if expected_source else None,
                "source_at_trace_origin": any(f["source_at_trace_origin"] for f in flows),
                "expected_sink_present": any(f["expected_sink_present"] is True for f in flows) if expected_sink else None,
                "accepted": bool(flows) and all(f["accepted"] for f in flows),
                "thread_flows": flows, "locations": locations,
            })
    accepted_count = sum(f["accepted"] for f in findings)
    strict_actual_trace_accepted = bool(findings) and all(
        flow.get("strict_actual_trace_accepted")
        for finding in findings for flow in finding.get("thread_flows", [])
    )
    route_reports = [
        flow.get("runtime_path_evidence") or {}
        for finding in findings for flow in finding.get("thread_flows", [])
    ]
    runtime_route_accepted = bool(route_reports) and all(
        flow.get("accepted") is True
        and flow.get("acceptance_basis") in {
            "runtime_identity_probe_plus_reviewed_ctpc_path",
            "runtime_identity_probe_plus_reviewed_ccec_and_ctpc_path",
            "static_dataflow_graph_plus_reviewed_ccec_and_ctpc_path",
        }
        for finding in findings for flow in finding.get("thread_flows", [])
    )
    return {
        "schema_version": "lapis.finding_trace_validation.v2",
        "finding_count": len(findings), "accepted_finding_count": accepted_count,
        "rejected_finding_count": len(findings) - accepted_count,
        "accepted": bool(findings) and accepted_count == len(findings),
        "expected_source": expected_source, "expected_sink": expected_sink, "findings": findings,
        "strict_actual_trace_accepted": strict_actual_trace_accepted,
        "acceptance_basis": (
            "static_dataflow_graph_plus_reviewed_ccec_and_ctpc_path"
            if route_reports and all(
                item.get("accepted") is True
                and item.get("proof_kind") == "static_dataflow_graph_plus_reviewed_ccec_and_ctpc_path"
                for item in route_reports
            )
            else "runtime_identity_probe_plus_reviewed_ctpc_path"
            if runtime_route_accepted
            else "strict_actual_trace" if strict_actual_trace_accepted else None
        ),
        "runtime_path_evidence": {
            "accepted": bool(route_reports) and all(item.get("accepted") is True for item in route_reports),
            "flows": route_reports,
        },
        "validation_scope": "configured endpoints and per-thread source locations; contract labels alone do not prove propagation",
    }
