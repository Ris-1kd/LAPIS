"""Path helpers compatible with the project's Python 3.8 floor."""

from __future__ import annotations

import ast
from pathlib import Path


def is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def ast_unparse(node: ast.AST, source: str | None = None) -> str:
    """Use stdlib AST source rendering, with a small Python 3.8 fallback."""
    if source:
        segment = ast.get_source_segment(source, node)
        if segment:
            return segment
    if hasattr(ast, "unparse"):
        return ast.unparse(node)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Attribute):
        return f"{ast_unparse(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        args = [ast_unparse(arg) for arg in node.args]
        args.extend(ast_unparse(keyword) for keyword in node.keywords)
        return f"{ast_unparse(node.func)}({', '.join(args)})"
    if isinstance(node, ast.keyword):
        return f"{node.arg}={ast_unparse(node.value)}" if node.arg else f"**{ast_unparse(node.value)}"
    if isinstance(node, ast.Starred):
        return f"*{ast_unparse(node.value)}"
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = ", ".join(ast_unparse(item) for item in node.elts)
        if isinstance(node, ast.List):
            return f"[{values}]"
        if isinstance(node, ast.Set):
            return f"{{{values}}}"
        return f"({values}{',' if len(node.elts) == 1 else ''})"
    if isinstance(node, ast.Dict):
        return "{" + ", ".join(
            f"{ast_unparse(key)}: {ast_unparse(value)}" if key is not None else f"**{ast_unparse(value)}"
            for key, value in zip(node.keys, node.values)
        ) + "}"
    if isinstance(node, ast.Subscript):
        return f"{ast_unparse(node.value)}[{ast_unparse(node.slice)}]"
    if isinstance(node, ast.BinOp):
        operators = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.Mod: "%", ast.BitOr: "|"}
        return f"{ast_unparse(node.left)} {operators.get(type(node.op), type(node.op).__name__)} {ast_unparse(node.right)}"
    if isinstance(node, ast.UnaryOp):
        operators = {ast.Not: "not ", ast.USub: "-", ast.UAdd: "+", ast.Invert: "~"}
        return f"{operators.get(type(node.op), '')}{ast_unparse(node.operand)}"
    if isinstance(node, ast.BoolOp):
        operator = " and " if isinstance(node.op, ast.And) else " or "
        return operator.join(ast_unparse(value) for value in node.values)
    if isinstance(node, ast.Compare):
        operators = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}
        parts = [ast_unparse(node.left)]
        for op, comparator in zip(node.ops, node.comparators):
            parts.extend((operators.get(type(op), type(op).__name__), ast_unparse(comparator)))
        return " ".join(parts)
    return ast.dump(node, include_attributes=False)
