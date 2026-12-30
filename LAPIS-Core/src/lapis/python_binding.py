"""Conservative lexical binding evidence. This module never executes input code."""

from __future__ import annotations

import ast


def definition_identity(
    tree: ast.Module, node: ast.AST, filename: str,
    parents: dict[ast.AST, ast.AST] | None = None,
) -> str:
    if parents is None:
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


def call_identity(
    tree: ast.Module, call: ast.Call, filename: str,
    parents: dict[ast.AST, ast.AST] | None = None,
) -> str | None:
    """Resolve simple lexical calls, leaving dynamic/ambiguous bindings unknown.

    Local parameters and assignments shadow imports throughout their function.
    Conditional writes invalidate a binding. Constructor aliases are followed
    only for a class definition known in this source file.
    """
    if parents is None:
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
