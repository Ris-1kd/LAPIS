"""Conservative lexical binding evidence. This module never executes input code."""

from __future__ import annotations

import ast


def definition_identity(tree: ast.Module, node: ast.AST, filename: str) -> str:
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    names = []
    while node is not None:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.append(node.name)
        node = parents.get(node)
    return '.'.join([module_identity(filename), *reversed(names)])


def matching_calls(tree: ast.Module, line: int, expression: str = '', function: str = '') -> list[ast.Call]:
    """Match complete expressions, never substrings or the widest call on a line."""
    expected = None
    if expression:
        try:
            expected = ast.dump(ast.parse(expression.strip(), mode='eval').body)
        except SyntaxError:
            return []
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    result = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or (line and node.lineno != line):
            continue
        if expected is not None and ast.dump(node) != expected:
            continue
        parent = parents.get(node)
        while parent is not None and not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            parent = parents.get(parent)
        if function and (parent is None or parent.name != function.rsplit('.', 1)[-1]):
            continue
        result.append(node)
    return result


def module_identity(filename: str) -> str:
    normalized = filename.replace('\\', '/')
    if normalized.endswith('.py'):
        normalized = normalized[:-3]
    parts = normalized.split('/')
    if parts and parts[0] == 'src':
        parts.pop(0)
    if parts and parts[-1] == '__init__':
        parts.pop()
    return '.'.join(parts)


def definition_identity_aliases(filename: str, definition_name: str) -> set[str]:
    """Return import identities that can name a definition in a source layout.

    A repository can contain nested source roots such as
    ``src/lfx/src/lfx/graph.py`` while code imports ``lfx.graph``.  The physical
    module identity is still useful for the analysis engine, but validating an
    imported call also needs the package-root suffixes that resolve to the same
    exact file and definition.
    """
    normalized = filename.replace('\\', '/')
    if normalized.endswith('.py'):
        normalized = normalized[:-3]
    parts = [part for part in normalized.split('/') if part]
    if parts and parts[-1] == '__init__':
        parts.pop()
    name = str(definition_name or '').strip('.')
    if not parts or not name:
        return set()
    return {'.'.join([*parts[index:], name]) for index in range(len(parts))}


def imported_identity_matches_definition(
    imported_identity: str,
    filename: str,
    definition_name: str,
    dataset_root: str | None = None,
) -> bool:
    """Check a direct import or an explicit package re-export against a file.

    Direct import identities are matched to package-root suffixes of the exact
    target file. If the source imports a name from a package ``__init__.py``,
    one explicit ``ImportFrom`` re-export is followed and checked against that
    same target. Dynamic exports and wildcard imports remain unresolved.
    """
    direct_aliases = definition_identity_aliases(filename, definition_name)
    if imported_identity in direct_aliases:
        return True
    if not dataset_root or not imported_identity:
        return False

    from pathlib import Path

    root = Path(dataset_root).resolve()
    target = Path(filename)
    if not target.is_absolute():
        target = root / target
    try:
        target = target.resolve()
        target.relative_to(root)
    except (OSError, ValueError):
        return False

    package_dir = target.parent
    while package_dir != root and root in package_dir.parents:
        try:
            package_parts = list(package_dir.relative_to(root).parts)
        except ValueError:
            break
        init_file = package_dir / '__init__.py'
        if init_file.is_file():
            try:
                tree = ast.parse(init_file.read_text(encoding='utf-8'))
            except (OSError, UnicodeError, SyntaxError):
                tree = None
            if tree is not None:
                for start in range(len(package_parts)):
                    package_name = '.'.join(package_parts[start:])
                    prefix = package_name + '.'
                    if not imported_identity.startswith(prefix):
                        continue
                    exported_path = imported_identity[len(prefix):]
                    exported_name, dot, tail = exported_path.partition('.')
                    for node in tree.body:
                        if not isinstance(node, ast.ImportFrom):
                            continue
                        if node.level:
                            keep = max(0, len(package_name.split('.')) - (node.level - 1))
                            module_parts = package_name.split('.')[:keep]
                            if node.module:
                                module_parts.extend(node.module.split('.'))
                        else:
                            module_parts = (node.module or '').split('.') if node.module else []
                        resolved_module = '.'.join(part for part in module_parts if part)
                        for alias in node.names:
                            if alias.name == '*' or (alias.asname or alias.name) != exported_name:
                                continue
                            resolved_name = '.'.join(
                                part for part in (resolved_module, alias.name, tail if dot else '') if part
                            )
                            if resolved_name in direct_aliases:
                                return True
        package_dir = package_dir.parent
    return False


def call_identity(tree: ast.Module, call: ast.Call, filename: str) -> str | None:
    """Resolve simple lexical calls, leaving dynamic/ambiguous bindings unknown.

    Local parameters and assignments shadow imports throughout their function.
    Conditional writes invalidate a binding. Constructor aliases are followed
    only for a class definition known in this source file.
    """
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    scopes = []
    current = parents.get(call)
    while current is not None:
        if isinstance(current, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return None
        if isinstance(current, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes.append(current)
        current = parents.get(current)
    scopes.reverse()
    module = module_identity(filename)
    env: dict[str, tuple[str, str] | None] = {}
    qualified = module

    def resolve(node):
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            base = resolve(node.value)
            if base:
                return (base[0] + '.' + node.attr, 'symbol')
        if isinstance(node, ast.Call):
            ctor = resolve(node.func)
            if ctor and ctor[1] == 'class':
                return (ctor[0], 'instance')
        return None

    def local_nodes(scope):
        for statement in scope.body:
            yield statement
            if not isinstance(statement, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                pending = list(ast.iter_child_nodes(statement))
                while pending:
                    child = pending.pop()
                    yield child
                    if not isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                        pending.extend(ast.iter_child_nodes(child))

    for scope in scopes:
        if isinstance(scope, ast.ClassDef):
            # Class namespaces are not enclosing lexical scopes for methods.
            qualified += '.' + scope.name
            continue
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qualified += '.' + scope.name
            for node in local_nodes(scope):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    env[node.id] = None
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    env[node.name] = None
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        env[alias.asname or alias.name.split('.')[0]] = None
                elif isinstance(node, (ast.Global, ast.Nonlocal)):
                    # Cross-scope writes need a dataflow analysis, not a lexical guess.
                    return None
            parameters = [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]
            parameters += [p for p in (scope.args.vararg, scope.args.kwarg) if p]
            for parameter in parameters:
                env[parameter.arg] = None
            # An implicit receiver can be a subclass instance. Its method
            # dispatch remains unresolved without separate type evidence.
        for statement in scope.body:
            if statement.lineno > call.lineno:
                break
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                env[statement.name] = (qualified + '.' + statement.name,
                                       'class' if isinstance(statement, ast.ClassDef) else 'function')
            elif isinstance(statement, ast.Import):
                for alias in statement.names:
                    env[alias.asname or alias.name.split('.')[0]] = (
                        alias.name if alias.asname else alias.name.split('.')[0], 'module')
            elif isinstance(statement, ast.ImportFrom):
                prefix = statement.module or ''
                if statement.level:
                    package = module.split('.') if filename.endswith('__init__.py') else module.split('.')[:-1]
                    prefix = '.'.join(package[:len(package) - statement.level + 1] + ([prefix] if prefix else []))
                for alias in statement.names:
                    env[alias.asname or alias.name] = (prefix + '.' + alias.name, 'symbol')
            elif isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.lineno < call.lineno:
                value = resolve(statement.value)
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = value
            elif not isinstance(statement, (ast.Expr, ast.Return, ast.Raise)):
                for node in ast.walk(statement):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        env[node.id] = None
                    elif isinstance(node, (ast.Import, ast.ImportFrom)):
                        for alias in node.names:
                            env[alias.asname or alias.name.split('.')[0]] = None
                    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        env[node.name] = None
    result = resolve(call.func)
    return result[0] if result else None
