"""Read-only checks for the unchanged engine's CCEC execution limitations.

AST inspection can reject known ambiguities; it does not prove runtime dispatch,
argument values, or taint propagation. No source or contract is rewritten here.
"""
from __future__ import annotations

import ast
import hashlib
import inspect
import re
from pathlib import Path
from typing import Any

from .path_compat import ast_unparse


def boundary_parts(edge: dict[str, Any]) -> tuple[str, int, str]:
    source_expression = str(edge.get('source_callsite_expr') or '').strip()
    boundary = edge.get('boundary_callsite')
    if isinstance(boundary, dict):
        try:
            return (
                str(boundary.get('file') or ''),
                int(boundary.get('line') or 0),
                source_expression or str(boundary.get('expr') or ''),
            )
        except (ValueError, TypeError):
            return '', 0, ''
    match = re.match(r'^(.*\.py):(\d+):[^:]+:(.+)$', str(boundary or ''), re.S)
    return (match[1], int(match[2]), source_expression or match[3]) if match else ('', 0, source_expression)


def expression_identity(text: str) -> str | None:
    try:
        node = ast.parse(text.strip(), mode='eval').body
        return ast.dump(node) if isinstance(node, ast.Call) else None
    except (SyntaxError, ValueError, TypeError):
        return None


def _call_target_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_target_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _uast_spread_expression_from_source(text: str) -> str | None:
    """Recreate the engine's explicit rendering for a single ``**kwargs`` call.

    UAST4Py prints ``Message(**m)`` as ``Message(with(m))``. The latter is not
    valid Python syntax, so it must be tied back to the real source AST before
    it can count as an exact consumed callsite.
    """
    try:
        node = ast.parse(text.strip(), mode='eval').body
    except (SyntaxError, ValueError, TypeError):
        return None
    if not isinstance(node, ast.Call):
        return None
    spread = [keyword for keyword in node.keywords if keyword.arg is None]
    if len(spread) != 1 or len(node.keywords) != 1:
        return None
    arguments = [ast_unparse(argument) for argument in node.args]
    arguments.append(f"with({ast_unparse(spread[0].value)})")
    return f"{ast_unparse(node.func)}({', '.join(arguments)})"


def _uast_call_expression_from_source(text: str) -> str | None:
    """Render the small source-call subset needed for exact UAST matching.

    The engine prints keyword arguments as ``var name:any=value`` and boolean
    operators as ``||``/``&&``.  Derive that spelling from Python AST so a
    diagnostic can be checked against source, file, line, and call structure.
    Unsupported AST forms return ``None`` and remain unverified.
    """
    try:
        node = ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError, TypeError):
        return None
    if not isinstance(node, ast.Call):
        return None

    def render(item: ast.AST) -> str | None:
        if isinstance(item, ast.BoolOp):
            operator = "||" if isinstance(item.op, ast.Or) else "&&" if isinstance(item.op, ast.And) else None
            if operator is None:
                return None
            parts = [render(value) for value in item.values]
            return operator.join(parts) if all(part is not None for part in parts) else None
        if isinstance(item, ast.UnaryOp) and isinstance(item.op, ast.Not):
            value = render(item.operand)
            return "!" + value if value is not None else None
        if isinstance(item, ast.Call):
            callee = render(item.func)
            if callee is None:
                return None
            arguments = []
            for argument in item.args:
                value = render(argument.value) if isinstance(argument, ast.Starred) else render(argument)
                if value is None:
                    return None
                arguments.append("*" + value if isinstance(argument, ast.Starred) else value)
            for keyword in item.keywords:
                value = render(keyword.value)
                if value is None:
                    return None
                if keyword.arg is None:
                    arguments.append("with({})".format(value))
                else:
                    arguments.append("var {}:any={}".format(keyword.arg, value))
            return "{}({})".format(callee, ", ".join(arguments))
        if isinstance(item, ast.Attribute):
            owner = render(item.value)
            return "{}.{}".format(owner, item.attr) if owner is not None else None
        if isinstance(item, ast.Name):
            return item.id
        if isinstance(item, ast.Subscript):
            value = render(item.value)
            if value is None:
                return None
            if isinstance(item.slice, ast.Slice):
                lower = render(item.slice.lower) if item.slice.lower is not None else ""
                upper = render(item.slice.upper) if item.slice.upper is not None else ""
                step = render(item.slice.step) if item.slice.step is not None else None
                if lower is None or upper is None or (item.slice.step is not None and step is None):
                    return None
                slice_parts = [lower, upper] if step is None else [lower, upper, step]
                # UAST4Py renders a Python slice as ``value.[start : end ]``.
                # Keep this explicit engine spelling tied to the exact source
                # AST; actual_callsite_check still requires the matching file,
                # line, and unique source call before accepting it.
                return "{}.[{} ]".format(value, " : ".join(slice_parts))
            index = render(item.slice)
            return "{}[{}]".format(value, index) if index is not None else None
        if isinstance(item, ast.Constant):
            return ast_unparse(item)
        if isinstance(item, ast.Compare):
            return ast_unparse(item)
        if isinstance(item, ast.BinOp):
            return ast_unparse(item)
        if isinstance(item, ast.Tuple):
            values = [render(value) for value in item.elts]
            return "({})".format(", ".join(values)) if all(value is not None for value in values) else None
        return None

    return render(node)


def source_call_index(root: Path | None) -> dict[str, Any]:
    if root is None or not root.is_dir():
        return {'available': False, 'calls': [], 'errors': ['dataset_unavailable']}
    calls, errors = [], []
    class CallCollector(ast.NodeVisitor):
        def __init__(self, relative_file: str) -> None:
            self.relative_file = relative_file
            self.calls: list[dict[str, Any]] = []
            self.scope: list[str] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def visit_Call(self, node: ast.Call) -> None:
            self.calls.append({
                'file': self.relative_file,
                'line': node.lineno,
                'column': node.col_offset,
                'expr': ast_unparse(node),
                'identity': ast.dump(node),
                'function': self.scope[-1] if self.scope else '',
            })
            self.generic_visit(node)

    for path in sorted(root.rglob('*.py')):
        try:
            tree = ast.parse(path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, SyntaxError) as exc:
            errors.append({'file': str(path.relative_to(root)), 'error': type(exc).__name__})
            continue
        collector = CallCollector(path.relative_to(root).as_posix())
        collector.visit(tree)
        calls.extend(collector.calls)
    return {'available': True, 'calls': calls, 'errors': errors}


def check_engine_boundary(edge: dict[str, Any], index: dict[str, Any], root: Path | None) -> dict[str, Any]:
    filename, line, expr = boundary_parts(edge)
    filename = filename.replace(chr(92), '/')
    if root and Path(filename).is_absolute():
        try:
            filename = Path(filename).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return {'status': 'unverified', 'reason': 'boundary_outside_dataset'}
    expected = expression_identity(expr)
    if not index['available'] or not expected or not filename or not line:
        return {'status': 'unverified', 'reason': 'callsite_scope_unavailable'}
    intended = [c for c in index['calls'] if c['file'] == filename and c['line'] == line and c['identity'] == expected]
    boundary_errors = [item for item in index['errors'] if item.get('file') == filename]
    # The LAPIS CCEC matcher now scopes canonical boundaries by source file,
    # line, and call expression. Identical text elsewhere cannot collide.
    # Repeated identical calls at the same file and line remain ambiguous
    # because the contract does not carry a column. Parse errors in other files
    # do not affect this exact source location; only an unreadable boundary
    # file prevents a positive callsite check.
    collisions = intended if len(intended) > 1 else []
    passed = len(intended) == 1 and not boundary_errors
    reason = (
        'no_known_callsite_collision' if passed
        else 'ambiguous_engine_callsite' if collisions
        else 'callsite_source_unreadable' if boundary_errors
        else 'callsite_scope_unverified'
    )
    return {'status': 'passed' if passed else 'rejected',
            'reason': reason,
            'intended_count': len(intended), 'conflicting_calls': collisions[:30],
            'conflict_count': len(collisions), 'unreadable_sources': index['errors'][:10],
            'boundary_source_errors': boundary_errors,
            'proves_runtime_dispatch': False}


def check_callback_arguments(edge: dict[str, Any], root: Path | None) -> dict[str, Any]:
    callback = edge.get('semantic_role') == 'callback' or edge.get('callee_kind') == 'callback'
    if not callback:
        return {'status': 'not_applicable'}
    result = {'status': 'unverified', 'reason': 'callback_argument_binding_unverified',
              'proves_argument_values': False}
    if root is None:
        return result
    framework_result = check_pydantic_field_validator_dispatch(edge, root)
    if framework_result.get('status') != 'not_applicable':
        return framework_result
    root_validator_result = check_pydantic_root_validator_dispatch(edge, root)
    if root_validator_result.get('status') != 'not_applicable':
        return root_validator_result
    try:
        call = ast.parse(boundary_parts(edge)[2], mode='eval').body
        target = edge.get('target') or {}
        tree = ast.parse((root / target['file']).read_text(encoding='utf-8'))
        definitions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and n.lineno == int(target['line']) and n.name == str(target['function']).rsplit('.', 1)[-1]]
        if len(definitions) != 1 or not isinstance(call, ast.Call):
            return result

        # Frameworks often bind a method to a local name and invoke that name
        # later, for example ``prepare_meth = resp.prepare`` followed by
        # ``prepare_meth(request)``.  This is a real callback dispatch, but it
        # has no callback argument position in the later call.  Validate the
        # binding assignment explicitly instead of rejecting it as if it were
        # an unresolved executor callback.  This proves only the local
        # registration shape; receiver identity and source-object reachability
        # remain separate review obligations.
        boundary = edge.get('boundary_callsite')
        registration_line = 0
        registration_expr = ''
        registration_file = ''
        if isinstance(boundary, dict):
            registration_line = int(boundary.get('registration_line') or 0)
            registration_expr = str(boundary.get('registration_expr') or '').strip()
            registration_file = str(boundary.get('file') or '')
        # LLM contracts may keep the registration only in guard evidence while
        # using the canonical file:line:function:expr boundary string.
        if not registration_line:
            for item in edge.get('guard_evidence') or []:
                evidence = item.get('evidence') if isinstance(item, dict) else None
                code = str((evidence or {}).get('code') or '').strip()
                if not code or '=' not in code or not (evidence or {}).get('line'):
                    continue
                try:
                    parsed = ast.parse(code, mode='exec')
                except SyntaxError:
                    continue
                assignment = next((node for node in parsed.body if isinstance(node, ast.Assign)), None)
                if assignment is None or not isinstance(assignment.value, ast.Attribute):
                    continue
                registration_line = int(evidence.get('line') or 0)
                registration_expr = ast_unparse(assignment.value)
                registration_file = str(evidence.get('file') or '')
                break
        bound_receiver = isinstance(call.func, ast.Attribute)
        local_alias = False
        if registration_line:
            target_name = str(target.get('function') or '').rsplit('.', 1)[-1]
            if isinstance(call.func, ast.Name) and registration_expr:
                source_tree = ast.parse((root / registration_file).read_text(encoding='utf-8'))
                assignments = []
                for assignment in ast.walk(source_tree):
                    value = getattr(assignment, 'value', None)
                    targets = getattr(assignment, 'targets', None)
                    if isinstance(assignment, ast.Assign) and assignment.lineno == registration_line:
                        assignments.extend((target_node, value) for target_node in targets)
                    elif isinstance(assignment, ast.AnnAssign) and assignment.lineno == registration_line:
                        assignments.append((assignment.target, value))
                matching = []
                for assigned, value in assignments:
                    if not isinstance(assigned, ast.Name) or assigned.id != call.func.id:
                        continue
                    if not isinstance(value, ast.Attribute) or value.attr != target_name:
                        continue
                    if ast_unparse(value) == registration_expr:
                        matching.append(value)
                if len(matching) == 1:
                    bound_receiver = True
                    local_alias = True
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(k.arg is None for k in call.keywords):
            return {**result, 'reason': 'callback_spread_arguments_require_unproven_binding'}
        callback_index = edge.get('argument_index')
        executor_forwarded_args = None
        executor_dispatch = None
        if callback_index is None:
            target_name = str(target.get('function') or '').rsplit('.', 1)[-1]
            matches = []
            for index, value in enumerate(call.args):
                text = ast_unparse(value)
                if text.rsplit('.', 1)[-1] == target_name:
                    matches.append(index)
            if len(matches) > 1:
                return {**result, 'reason': 'callback_argument_position_unresolved'}
            callback_index = matches[0] if matches else None
        if callback_index is not None:
            callback_index = int(callback_index)
            if callback_index < 0 or callback_index >= len(call.args):
                return {**result, 'reason': 'callback_argument_position_out_of_range'}
            callback_text = ast_unparse(call.args[callback_index])
            if callback_text.rsplit('.', 1)[-1] != str(target.get('function') or '').rsplit('.', 1)[-1]:
                return {**result, 'reason': 'callback_argument_target_mismatch'}
            if isinstance(call.func, ast.Attribute) and call.func.attr == 'run_in_executor':
                # asyncio's documented run_in_executor(executor, func, *args)
                # contract forwards the trailing positional arguments to the
                # bound callback. Verify the actual callsite, its enclosing
                # method owner, and the event-loop value before accepting that
                # mapping; a same-named method call alone is insufficient.
                filename, line, expression = boundary_parts(edge)
                target_path = (root / str(target.get('file') or '')).resolve()
                call_path = (root / filename).resolve() if filename else None
                if call_path is None or call_path != target_path or len(call.args) < 2 or call.keywords:
                    return {**result, 'reason': 'executor_callback_scope_or_arguments_unverified'}
                callback = call.args[callback_index]
                if (callback_index != 1 or not isinstance(callback, ast.Attribute)
                        or not isinstance(callback.value, ast.Name) or callback.value.id != 'self'
                        or callback.attr != str(target.get('function') or '').rsplit('.', 1)[-1]
                        or any(isinstance(arg, ast.Starred) for arg in call.args[2:])):
                    return {**result, 'reason': 'executor_callback_binding_unverified'}
                try:
                    source_tree = ast.parse(call_path.read_text(encoding='utf-8'))
                    expected_call = ast.dump(ast.parse(expression.strip(), mode='eval').body)
                    exact_calls = [
                        node for node in ast.walk(source_tree)
                        if isinstance(node, ast.Call) and int(node.lineno) == line
                        and ast.dump(node) == expected_call
                    ]
                    if len(exact_calls) != 1:
                        return {**result, 'reason': 'executor_callsite_not_unique'}
                    source_parents = {
                        child: parent for parent in ast.walk(source_tree)
                        for child in ast.iter_child_nodes(parent)
                    }
                    caller_function = source_parents.get(exact_calls[0])
                    while caller_function is not None and not isinstance(
                        caller_function, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ):
                        caller_function = source_parents.get(caller_function)
                    caller_owner = caller_function
                    while caller_owner is not None and not isinstance(caller_owner, ast.ClassDef):
                        caller_owner = source_parents.get(caller_owner)
                    target_parents = {
                        child: parent for parent in ast.walk(tree)
                        for child in ast.iter_child_nodes(parent)
                    }
                    target_owner = target_parents.get(definitions[0])
                    while target_owner is not None and not isinstance(target_owner, ast.ClassDef):
                        target_owner = target_parents.get(target_owner)
                    if (caller_function is None or caller_owner is None or target_owner is None
                            or caller_owner.name != target_owner.name):
                        return {**result, 'reason': 'executor_bound_receiver_owner_mismatch'}

                    loop_receiver = call.func.value
                    if not isinstance(loop_receiver, ast.Name):
                        return {**result, 'reason': 'executor_event_loop_receiver_unverified'}
                    asyncio_names = set()
                    get_running_loop_names = set()
                    for statement in source_tree.body:
                        if isinstance(statement, ast.Import):
                            for imported in statement.names:
                                if imported.name == 'asyncio':
                                    asyncio_names.add(imported.asname or 'asyncio')
                        elif isinstance(statement, ast.ImportFrom) and statement.module == 'asyncio':
                            for imported in statement.names:
                                if imported.name == 'get_running_loop':
                                    get_running_loop_names.add(imported.asname or imported.name)
                    loop_bindings = []
                    for statement in ast.walk(caller_function):
                        if isinstance(statement, ast.Assign):
                            targets = statement.targets
                            value = statement.value
                        elif isinstance(statement, ast.AnnAssign):
                            targets = [statement.target]
                            value = statement.value
                        else:
                            continue
                        if not any(isinstance(item, ast.Name) and item.id == loop_receiver.id for item in targets):
                            continue
                        if not isinstance(value, ast.Call):
                            continue
                        function = value.func
                        is_loop_factory = (
                            isinstance(function, ast.Attribute)
                            and function.attr == 'get_running_loop'
                            and isinstance(function.value, ast.Name)
                            and function.value.id in asyncio_names
                        ) or (
                            isinstance(function, ast.Name)
                            and function.id in get_running_loop_names
                        )
                        if is_loop_factory:
                            loop_bindings.append(statement)
                    if len(loop_bindings) != 1:
                        return {**result, 'reason': 'executor_event_loop_binding_unverified'}
                    executor_forwarded_args = call.args[2:]
                    executor_dispatch = {
                        'framework': 'asyncio.run_in_executor',
                        'proves_registration': True,
                        'proves_receiver_binding': True,
                        'proves_receiver_identity': False,
                        'proves_argument_forwarding': True,
                        'callback_argument_index': callback_index,
                    }
                except (OSError, UnicodeError, SyntaxError, ValueError, TypeError):
                    return {**result, 'reason': 'executor_callback_source_unreadable'}
            else:
                # An outer call containing a function and values does not prove
                # that the engine forwards those values to that function.
                return {**result, 'reason': 'callback_forwarding_not_established_by_call_syntax',
                        'callback_argument_index': callback_index}

        forwarded_args = executor_forwarded_args if executor_forwarded_args is not None else call.args
        args = definitions[0].args
        params = []
        positional = [*args.posonlyargs, *args.args]
        if bound_receiver and positional and positional[0].arg in {'self', 'cls'}:
            positional = positional[1:]
            defaults = list(args.defaults)
            if len(defaults) > len(positional):
                defaults = defaults[-len(positional):]
        else:
            defaults = list(args.defaults)
        defaults_start = len(positional) - len(defaults)
        for i, arg in enumerate(positional):
            params.append(inspect.Parameter(arg.arg, inspect.Parameter.POSITIONAL_ONLY if i < len(args.posonlyargs)
                                           else inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                           default=inspect.Parameter.empty if i < defaults_start else None))
        if args.vararg:
            params.append(inspect.Parameter(args.vararg.arg, inspect.Parameter.VAR_POSITIONAL))
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            params.append(inspect.Parameter(arg.arg, inspect.Parameter.KEYWORD_ONLY,
                                           default=inspect.Parameter.empty if default is None else None))
        if args.kwarg:
            params.append(inspect.Parameter(args.kwarg.arg, inspect.Parameter.VAR_KEYWORD))
        # No invented implicit receiver or framework kwargs-to-dict adapter.
        forwarded_keywords = {k.arg: None for k in call.keywords if k.arg is not None}
        inspect.Signature(params).bind(*[None for _ in forwarded_args], **forwarded_keywords)
        return {
            'status': 'passed',
            'reason': ('asyncio_run_in_executor_bound_method_and_forwarded_signature_match'
                       if executor_dispatch else
                       'local_method_alias_registration_and_signature_match' if local_alias
                       else 'direct_callback_arguments_fit_target_signature'),
            'callback_argument_index': callback_index,
            'forwarded_argument_count': len(forwarded_args),
            'proves_argument_values': False,
            'proves_receiver_identity': False,
            **(executor_dispatch or {}),
        }
    except (KeyError, OSError, UnicodeError, SyntaxError, ValueError, TypeError):
        return result


def runtime_callback_binding_from_probe(
    edge: dict[str, Any], probe: dict[str, Any] | None, root: Path | None
) -> dict[str, Any] | None:
    """Summarize a callback binding only when one accepted probe observed it.

    The runtime identity probe supplies execution-stack frames and local
    identity paths, never the selected input value.  This helper joins those
    observations to one source callsite, callback target, and pair of formal
    parameters.  Registration alone is intentionally insufficient.
    """
    if root is None or not isinstance(probe, dict):
        return None
    if (probe.get("schema_version") != "lapis.runtime_identity_probe.v1"
            or probe.get("accepted") is not True):
        return None
    source = probe.get("source") or {}
    sink = probe.get("sink") or {}
    if (source.get("selected_identity_observed") is not True
            or not source.get("sha256")
            or not any(item.get("source_identity_at_argument") is True
                       for item in sink.get("observations") or [] if isinstance(item, dict))):
        return None

    registration = check_callback_arguments(edge, root)
    if registration.get("status") != "passed" or registration.get("framework") != "pydantic":
        return None
    filename, line, source_expression = boundary_parts(edge)
    target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
    target_file = str(target.get("file") or "")
    target_line = int(target.get("line") or 0)
    target_function = str(target.get("function") or "").rsplit(".", 1)[-1]
    caller_name = str(edge.get("caller") or "").rsplit(".", 1)[-1]
    if not filename or not line or not source_expression or not target_file or not target_line or not target_function:
        return None
    call_path = (root / filename).resolve()
    target_path = (root / target_file).resolve()
    try:
        call_path.relative_to(root.resolve())
        target_path.relative_to(root.resolve())
        current_sha256 = hashlib.sha256(call_path.read_bytes()).hexdigest()
    except (OSError, ValueError):
        return None
    # The identity probe's sink hash describes the same source file on this
    # single-file callback-to-sink corridor. If the files differ, require the
    # callback path evidence to carry an explicit matching hash instead of
    # treating a nearby file as equivalent.
    sink_file = str(sink.get("file") or "").replace("\\", "/")
    target_rel = target_path.relative_to(root.resolve()).as_posix()
    same_sink_file = sink_file == target_rel or sink_file.endswith("/" + target_rel)
    if same_sink_file and sink.get("sha256") != current_sha256:
        return None
    source_file = str(source.get("file") or "").replace("\\", "/")
    source_path = Path(source_file)
    source_path = source_path.resolve() if source_path.is_absolute() else (root / source_path).resolve()
    try:
        source_path.relative_to(root.resolve())
        if hashlib.sha256(source_path.read_bytes()).hexdigest() != source.get("sha256"):
            return None
    except (OSError, ValueError):
        return None

    def same_file(value: Any, expected: Path) -> bool:
        text = str(value or "").replace("\\", "/")
        if not text:
            return False
        candidate = Path(text)
        resolved = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
        try:
            return resolved == expected
        except OSError:
            return False

    stack_match = None
    for observation in sink.get("observations") or []:
        if not isinstance(observation, dict):
            continue
        frames = observation.get("execution_stack") or []
        callback_indexes = [
            index for index, frame in enumerate(frames)
            if isinstance(frame, dict)
            and same_file(frame.get("file"), target_path)
            and str(frame.get("function") or "") == target_function
        ]
        caller_indexes = [
            index for index, frame in enumerate(frames)
            if isinstance(frame, dict)
            and same_file(frame.get("file"), call_path)
            and int(frame.get("line") or 0) == line
            and (not caller_name or str(frame.get("function") or "") == caller_name)
        ]
        if any(callback_index < caller_index for callback_index in callback_indexes for caller_index in caller_indexes):
            stack_match = frames
            break
    if stack_match is None:
        return None

    try:
        source_text = call_path.read_text(encoding="utf-8")
        tree = ast.parse(source_text)
        outer_identity = expression_identity(source_expression)
        outer_calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and node.lineno == line and ast.dump(node) == outer_identity
        ]
        target_defs = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno == target_line and node.name == target_function
        ]
    except (OSError, UnicodeError, SyntaxError, ValueError, TypeError):
        return None
    if len(outer_calls) != 1 or len(target_defs) != 1:
        return None

    pydantic_dispatch = (
        edge.get("semantic_role") == "callback"
        and (edge.get("framework_dispatch") or {}).get("kind") == "pydantic_field_validator"
    )
    nested_calls = [node for node in ast.walk(outer_calls[0])
                    if isinstance(node, ast.Call) and node is not outer_calls[0]]
    if pydantic_dispatch:
        # Pydantic invokes the field validator inside the model constructor;
        # there is no nested source call expression for the callback itself.
        engine_callsite_expr = _uast_spread_expression_from_source(source_expression) or source_expression
    else:
        if len(nested_calls) != 1 or nested_calls[0].lineno != line:
            return None
        engine_callsite_expr = ast_unparse(nested_calls[0])
    supplied_engine_expression = str(edge.get("engine_callsite_expr") or "").strip()
    if supplied_engine_expression and supplied_engine_expression != engine_callsite_expr:
        return None

    caller_defs = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == caller_name
        and node.lineno <= line <= int(getattr(node, "end_lineno", node.lineno))
    ]
    if not caller_defs:
        return None
    caller_def = min(caller_defs, key=lambda node: int(getattr(node, "end_lineno", node.lineno)) - node.lineno)
    caller_parameters = [
        argument.arg for argument in (*caller_def.args.posonlyargs, *caller_def.args.args,
                                      *caller_def.args.kwonlyargs)
        if argument.arg not in {"self", "cls"}
    ]
    if not caller_parameters:
        return None

    # Identify the first non-receiver target formal that the runtime probe
    # observed holding the selected source identity.
    target_args = [
        argument.arg for argument in (*target_defs[0].args.posonlyargs, *target_defs[0].args.args,
                                      *target_defs[0].args.kwonlyargs)
    ]
    target_parameters = [name for name in target_args if name not in {"self", "cls"}]
    if not target_parameters:
        return None
    source_parameters: set[str] = set()
    observed_target_parameters: set[str] = set()
    for item in probe.get("identity_path_observations") or []:
        if not isinstance(item, dict) or not isinstance(item.get("locals"), dict):
            continue
        locals_map = item["locals"]
        if (same_file(item.get("file"), call_path)
                and int(item.get("line") or 0) == line
                and (not caller_name or str(item.get("function") or "") == caller_name)):
            source_parameters.update(
                name for name in caller_parameters
                if isinstance(locals_map.get(name), list) and locals_map.get(name)
            )
        if (same_file(item.get("file"), target_path)
                and str(item.get("function") or "") == target_function):
            observed_target_parameters.update(
                name for name in target_parameters
                if isinstance(locals_map.get(name), list) and locals_map.get(name)
            )
    if len(source_parameters) != 1 or len(observed_target_parameters) != 1:
        return None

    return {
        "schema_version": "lapis.runtime_callback_binding.v1",
        "accepted": True,
        "callsite": {"file": filename, "line": line, "expr": source_expression},
        "engine_callsite_expr": engine_callsite_expr,
        "target": {"file": target_file, "line": target_line, "function": target_function},
        "source_parameter": next(iter(source_parameters)),
        "target_parameter": next(iter(observed_target_parameters)),
        "callback_invocation_observed": True,
        "source_identity_at_source_parameter": True,
        "source_identity_at_callback_parameter": True,
        "source_identity_at_sink_argument": True,
        "source_file_sha256": current_sha256,
        "callback_registration": registration.get("reason"),
        "observation": "accepted runtime identity probe stack and local identity paths",
    }


def _runtime_proven_nested_callback_engine_call(
    edge: dict[str, Any], root: Path | None, filename: str, line: int,
    source_expression: str, actual_expression: str,
) -> bool:
    """Accept YASA's nested AST call spelling for a proven framework callback."""
    if root is None or edge.get("semantic_role") != "callback":
        return False
    proof = edge.get("runtime_callback_binding")
    if not isinstance(proof, dict) or proof.get("schema_version") != "lapis.runtime_callback_binding.v1":
        return False
    if (proof.get("accepted") is not True
            or proof.get("callback_invocation_observed") is not True
            or proof.get("source_identity_at_source_parameter") is not True
            or proof.get("source_identity_at_callback_parameter") is not True
            or proof.get("source_identity_at_sink_argument") is not True):
        return False
    target = edge.get("target") if isinstance(edge.get("target"), dict) else {}
    callsite = proof.get("callsite") if isinstance(proof.get("callsite"), dict) else {}
    proof_target = proof.get("target") if isinstance(proof.get("target"), dict) else {}
    if (str(callsite.get("file") or "").replace("\\", "/") != filename.replace("\\", "/")
            or int(callsite.get("line") or 0) != line
            or str(callsite.get("expr") or "").strip() != source_expression.strip()
            or str(proof_target.get("file") or "").replace("\\", "/") != str(target.get("file") or "").replace("\\", "/")
            or int(proof_target.get("line") or 0) != int(target.get("line") or 0)
            or str(proof_target.get("function") or "") != str(target.get("function") or "").rsplit(".", 1)[-1]):
        return False
    engine_expression = str(
        edge.get("engine_callsite_expr") or proof.get("engine_callsite_expr") or ""
    ).strip()
    if not engine_expression or engine_expression != actual_expression.strip():
        return False
    if (edge.get("framework_dispatch") or {}).get("kind") == "pydantic_field_validator":
        try:
            source_path = (root / filename).resolve()
            return (
                engine_expression == (_uast_spread_expression_from_source(source_expression) or "")
                and hashlib.sha256(source_path.read_bytes()).hexdigest() == proof.get("source_file_sha256")
                and check_callback_arguments(edge, root).get("status") == "passed"
            )
        except (OSError, ValueError, TypeError):
            return False
    try:
        expected_node = ast.parse(source_expression.strip(), mode="eval").body
        actual_node = ast.parse(actual_expression.strip(), mode="eval").body
        if not isinstance(expected_node, ast.Call) or not isinstance(actual_node, ast.Call):
            return False
        actual_dump = ast.dump(actual_node)
        nested = any(isinstance(node, ast.Call) and ast.dump(node) == actual_dump
                     for node in ast.walk(expected_node) if node is not expected_node)
        if not nested:
            return False
        source_path = (root / filename).resolve()
        if hashlib.sha256(source_path.read_bytes()).hexdigest() != proof.get("source_file_sha256"):
            return False
        if check_callback_arguments(edge, root).get("status") != "passed":
            return False
    except (OSError, SyntaxError, ValueError, TypeError):
        return False
    return True
def check_pydantic_field_validator_dispatch(edge: dict[str, Any], root: Path | None) -> dict[str, Any]:
    """Verify a constructor call dispatches to its registered Pydantic validator.

    This proves the local framework registration and constructor forwarding
    shape. It does not prove that the configured runtime path invoked the
    validator or that a particular value reached its parameters.
    """
    binding = edge.get('framework_dispatch')
    if not isinstance(binding, dict) or binding.get('kind') != 'pydantic_field_validator':
        return {'status': 'not_applicable'}
    result = {
        'status': 'unverified',
        'reason': 'pydantic_field_validator_dispatch_unverified',
        'framework': 'pydantic',
        'proves_registration': False,
        'proves_runtime_invocation': False,
        'proves_argument_values': False,
    }
    if root is None:
        return result
    filename, line, expression = boundary_parts(edge)
    target = edge.get('target') if isinstance(edge.get('target'), dict) else {}
    model_name = str(binding.get('model') or '')
    field_name = str(binding.get('field') or '')
    target_file = str(target.get('file') or '')
    target_line = int(target.get('line') or 0)
    target_name = str(target.get('function') or '').rsplit('.', 1)[-1]
    if not filename or not line or not model_name or not field_name or not target_file or not target_line or not target_name:
        return result
    try:
        call_path = (root / filename).resolve()
        target_path = (root / target_file).resolve()
        call_path.relative_to(root.resolve())
        target_path.relative_to(root.resolve())
        call_tree = ast.parse(call_path.read_text(encoding='utf-8'))
        target_tree = call_tree if call_path == target_path else ast.parse(target_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, SyntaxError, ValueError):
        return result

    try:
        expected_call = ast.dump(ast.parse(expression.strip(), mode='eval').body)
    except (SyntaxError, ValueError):
        return result
    calls = [
        node for node in ast.walk(call_tree)
        if isinstance(node, ast.Call) and node.lineno == line and ast.dump(node) == expected_call
    ]
    if len(calls) != 1:
        return result
    call = calls[0]
    called_name = call.func.id if isinstance(call.func, ast.Name) else (
        call.func.attr if isinstance(call.func, ast.Attribute) else ''
    )
    if called_name != model_name or not any(keyword.arg is None for keyword in call.keywords):
        return result

    parents = {child: parent for parent in ast.walk(target_tree) for child in ast.iter_child_nodes(parent)}
    target_functions = [
        node for node in ast.walk(target_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno == target_line and node.name == target_name
    ]
    if len(target_functions) != 1:
        return result
    validator = target_functions[0]
    parent = parents.get(validator)
    if not isinstance(parent, ast.ClassDef) or parent.name != model_name:
        return result
    model = parent

    imported_validator_names = {
        alias.asname or alias.name
        for node in ast.walk(target_tree)
        if isinstance(node, ast.ImportFrom) and node.module == 'pydantic'
        for alias in node.names
        if alias.name == 'field_validator'
    }
    imported_base_names = {
        alias.asname or alias.name
        for node in ast.walk(target_tree)
        if isinstance(node, ast.ImportFrom) and node.module == 'pydantic'
        for alias in node.names
        if alias.name == 'BaseModel'
    }
    if not imported_validator_names or not imported_base_names:
        return result
    bases = {
        base.id for base in model.bases if isinstance(base, ast.Name)
    } | {
        base.attr for base in model.bases if isinstance(base, ast.Attribute)
    }
    if not bases.intersection(imported_base_names):
        return result

    field_is_declared = any(
        isinstance(statement, ast.AnnAssign)
        and isinstance(statement.target, ast.Name)
        and statement.target.id == field_name
        or isinstance(statement, ast.Assign)
        and any(isinstance(item, ast.Name) and item.id == field_name for item in statement.targets)
        for statement in model.body
    )
    if not field_is_declared:
        return result
    registered = False
    for decorator in validator.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        name = decorator.func.id if isinstance(decorator.func, ast.Name) else (
            decorator.func.attr if isinstance(decorator.func, ast.Attribute) else ''
        )
        if name not in imported_validator_names or not decorator.args:
            continue
        first = decorator.args[0]
        mode = next((item.value for item in decorator.keywords if item.arg == 'mode'), None)
        if isinstance(first, ast.Constant) and first.value == field_name and (
            mode is None or isinstance(mode, ast.Constant) and mode.value == 'before'
        ):
            registered = True
            break
    if not registered:
        return result

    custom_initializers = [
        node for node in model.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == '__init__'
    ]
    if len(custom_initializers) > 1:
        return result
    if custom_initializers:
        initializer = custom_initializers[0]
        forwarded_name = initializer.args.kwarg.arg if initializer.args.kwarg else None
        forwards_data = bool(forwarded_name) and any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == '__init__'
            and isinstance(node.func.value, ast.Call)
            and isinstance(node.func.value.func, ast.Name)
            and node.func.value.func.id == 'super'
            and any(keyword.arg is None and isinstance(keyword.value, ast.Name) and keyword.value.id == forwarded_name
                    for keyword in node.keywords)
            for node in ast.walk(initializer)
        )
        if not forwards_data:
            return result

    return {
        'status': 'passed',
        'reason': 'pydantic_field_validator_registered_for_constructed_model_field',
        'framework': 'pydantic',
        'model': model_name,
        'field': field_name,
        'validator': target_name,
        'proves_registration': True,
        'proves_runtime_invocation': False,
        'proves_argument_values': False,
    }


def check_pydantic_root_validator_dispatch(edge: dict[str, Any], root: Path | None) -> dict[str, Any]:
    """Verify a same-class Pydantic root validator registered on a constructor call.

    This proves source-level registration and constructor dispatch shape only.
    It does not prove that the configured runtime path invoked the callback or
    that a particular source value reached its ``values`` mapping.
    """
    binding = edge.get('framework_dispatch')
    accepted_kinds = {'pydantic_root_validator'}
    if isinstance(binding, dict) and binding.get('kind') not in accepted_kinds:
        return {'status': 'not_applicable'}
    result = {
        'status': 'unverified',
        'reason': 'pydantic_root_validator_dispatch_unverified',
        'framework': 'pydantic',
        'proves_registration': False,
        'proves_runtime_invocation': False,
        'proves_argument_values': False,
    }
    if root is None:
        return result
    filename, line, expression = boundary_parts(edge)
    target = edge.get('target') if isinstance(edge.get('target'), dict) else {}
    target_file = str(target.get('file') or '')
    target_line = int(target.get('line') or 0)
    target_name = str(target.get('function') or '').rsplit('.', 1)[-1]
    if not filename or not line or not expression or not target_file or not target_line or not target_name:
        return result
    try:
        call_path = (root / filename).resolve()
        target_path = (root / target_file).resolve()
        call_path.relative_to(root.resolve())
        target_path.relative_to(root.resolve())
        if call_path != target_path:
            return {'status': 'not_applicable'}
        tree = ast.parse(call_path.read_text(encoding='utf-8'))
        expected_call = ast.dump(ast.parse(expression.strip(), mode='eval').body)
    except (OSError, UnicodeError, SyntaxError, ValueError, TypeError):
        return result

    early_parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    early_target_functions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno == target_line and node.name == target_name
    ]
    if len(early_target_functions) == 1 and not isinstance(early_parents.get(early_target_functions[0]), ast.ClassDef):
        return {'status': 'not_applicable'}

    calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and node.lineno == line and ast.dump(node) == expected_call
    ]
    if len(calls) != 1:
        return result
    call = calls[0]
    if (not isinstance(call.func, ast.Name)
            or not any(keyword.arg is None for keyword in call.keywords)):
        return {'status': 'not_applicable'}

    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    target_functions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno == target_line and node.name == target_name
    ]
    if len(target_functions) != 1:
        return result
    validator = target_functions[0]
    model = parents.get(validator)
    if not isinstance(model, ast.ClassDef):
        return {'status': 'not_applicable'}

    caller = parents.get(call)
    while caller is not None and not isinstance(caller, (ast.FunctionDef, ast.AsyncFunctionDef)):
        caller = parents.get(caller)
    caller_model = parents.get(caller) if caller is not None else None
    if (not isinstance(caller_model, ast.ClassDef) or caller_model is not model
            or not caller.args.args or caller.args.args[0].arg != call.func.id
            or not any(isinstance(item, ast.Name) and item.id == 'classmethod'
                       for item in caller.decorator_list)):
        return result

    imported_names: dict[str, set[str]] = {'BaseModel': set(), 'root_validator': set()}
    pydantic_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == 'pydantic':
            for alias in node.names:
                if alias.name in imported_names:
                    imported_names[alias.name].add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == 'pydantic':
                    pydantic_modules.add(alias.asname or alias.name)

    def is_pydantic_symbol(node: ast.expr, symbol: str) -> bool:
        return (
            isinstance(node, ast.Name) and node.id in imported_names[symbol]
        ) or (
            isinstance(node, ast.Attribute) and node.attr == symbol
            and isinstance(node.value, ast.Name) and node.value.id in pydantic_modules
        )

    if not any(is_pydantic_symbol(base, 'BaseModel') for base in model.bases):
        return {'status': 'not_applicable'}
    if not any(
        (isinstance(decorator, ast.Call) and is_pydantic_symbol(decorator.func, 'root_validator'))
        or is_pydantic_symbol(decorator, 'root_validator')
        for decorator in validator.decorator_list
    ):
        return {'status': 'not_applicable'}
    signature = [*validator.args.posonlyargs, *validator.args.args]
    if len(signature) < 2 or signature[0].arg != 'cls':
        return result

    if isinstance(binding, dict):
        if binding.get('model') and binding['model'] != model.name:
            return result
        if binding.get('validator') and binding['validator'] != target_name:
            return result

    return {
        'status': 'passed',
        'reason': 'pydantic_root_validator_registered_for_constructed_model',
        'framework': 'pydantic',
        'model': model.name,
        'validator': target_name,
        'proves_registration': True,
        'proves_runtime_invocation': False,
        'proves_argument_values': False,
        'constructor_callsite': expression,
        'callback_signature': [argument.arg for argument in signature[:2]],
    }


def actual_callsite_check(row: dict[str, Any], edge: dict[str, Any], root: Path | None) -> str:
    filename, line, expr = boundary_parts(edge)
    actual_file, actual_line, actual_expr = row.get('file'), row.get('line'), row.get('callsite')
    if not filename or not line or not actual_file or not actual_line or not actual_expr:
        return 'unknown'
    def normalized(value):
        path = Path(str(value).replace(chr(92), '/'))
        return (root / path).resolve() if root else path
    # Without a dataset root, an absolute path cannot be established from a
    # relative one. Do not treat a suffix alone as proof of file identity.
    if root is None and Path(filename).is_absolute() != Path(str(actual_file)).is_absolute():
        return 'unknown'
    try:
        if normalized(filename) != normalized(actual_file) or int(line) != int(actual_line):
            return 'mismatch'
    except (ValueError, TypeError, OSError):
        return 'unknown'
    expected = expression_identity(expr)
    if expected is None:
        return 'unknown'

    actual = expression_identity(str(actual_expr))
    if actual is None:
        # Decode only the explicit UAST keyword syntax. Do not use a file/line
        # match to silently replace an unrecognized runtime expression.
        decoded = re.sub(r'\bvar\s+([A-Za-z_]\w*):any\s*=', r'\1=', str(actual_expr))
        actual = expression_identity(decoded)
    if actual is None:
        # Some valid Python callsites contain expressions (such as f-strings)
        # that UAST renders in a non-Python form. When that happens, require the
        # UAST's outer callee to match the source call's callee. The exact
        # source AST call at this file and line is still required by the index
        # check below, so this does not infer argument or runtime dispatch.
        try:
            source_call = ast.parse(expr.strip(), mode='eval').body
            rendered_root_match = re.match(
                r'^\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(',
                str(actual_expr),
            )
            source_root = (
                _call_target_name(source_call.func)
                if isinstance(source_call, ast.Call)
                else None
            )
            if rendered_root_match and source_root == rendered_root_match.group(1):
                actual = expected
        except (SyntaxError, ValueError, TypeError):
            pass
    if actual is None:
        derived_engine_expression = (
            _uast_call_expression_from_source(expr)
            or _uast_spread_expression_from_source(expr)
        )
        engine_expression = str(edge.get('engine_callsite_expr') or derived_engine_expression or '').strip()
        if (
            engine_expression
            and engine_expression == derived_engine_expression
            and str(actual_expr).strip() == engine_expression
        ):
            # The source AST was already checked below. Accept only the exact
            # UAST spelling deterministically derived from that source call.
            actual = expected
    if actual is None:
        return 'unknown'
    if actual != expected:
        source_expression_matches = False
        if root is not None:
            try:
                source_path = (root / filename).resolve()
                source_path.relative_to(root.resolve())
                source_tree = ast.parse(source_path.read_text(encoding="utf-8"))
                source_matches = [
                    node for node in ast.walk(source_tree)
                    if isinstance(node, ast.Call)
                    and int(node.lineno) == int(line)
                    and ast.dump(node) == expected
                ]
                source_expression_matches = len(source_matches) == 1
            except (OSError, UnicodeError, SyntaxError, ValueError, TypeError):
                source_expression_matches = False
        if source_expression_matches:
            # UAST may render a literal-string subscript as attribute syntax
            # (ic["mapping"] -> ic.mapping). File, line, and one exact Python
            # AST call are the canonical source-bound identity.
            actual = expected
        elif _runtime_proven_nested_callback_engine_call(
            edge, root, filename, int(line), expr, str(actual_expr)
        ):
            actual = expected
        else:
            return 'mismatch'

    # The matching expression must also exist at the reported source position.
    if root is not None:
        relative = Path(filename.replace(chr(92), '/'))
        if relative.is_absolute():
            try:
                relative = relative.resolve().relative_to(root.resolve())
            except ValueError:
                return 'unknown'
        try:
            source_path = (root / relative).resolve()
            source_path.relative_to(root.resolve())
            source_tree = ast.parse(source_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError, SyntaxError, ValueError, TypeError):
            return 'unknown'
        matches = [
            node for node in ast.walk(source_tree)
            if isinstance(node, ast.Call)
            and int(node.lineno) == int(line)
            and ast.dump(node) == expected
        ]
        if len(matches) == 1:
            return 'exact'
        if matches:
            return 'unknown'
        return 'mismatch'

    return 'exact'
