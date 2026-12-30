"""Parse a requested Python definition when unrelated syntax blocks the module.

The fallback is deliberately scope-limited: it extracts the outermost
function containing a requested line, preserves its original line numbers,
and wraps class methods in their source class name. Tokenization is enough to
find block boundaries even when the running Python parser predates syntax in
an unrelated function elsewhere in the file.
"""
from __future__ import annotations

import ast
import io
import textwrap
import tokenize
from pathlib import Path
from typing import Any


def _definition_ranges(source: str) -> list[dict[str, Any]]:
    lines = source.splitlines()
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    indent_stack = [0]
    definitions: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    active: list[dict[str, Any]] = []

    for index, item in enumerate(tokens):
        if item.type == tokenize.NAME and item.string in {"def", "class"}:
            name = None
            for following in tokens[index + 1:]:
                if following.type in {tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT}:
                    continue
                if following.type == tokenize.NAME:
                    name = following.string
                break
            if name:
                definition = {
                    "kind": item.string,
                    "name": name,
                    "line": item.start[0],
                    "column": indent_stack[-1],
                    "body_indent": None,
                    "end_line": len(lines),
                }
                definitions.append(definition)
                pending.append(definition)
        elif item.type == tokenize.INDENT:
            indent_stack.append(len(item.string.expandtabs(8)))
            waiting = [definition for definition in pending
                       if definition["body_indent"] is None and item.start[0] > definition["line"]]
            if waiting:
                definition = waiting[-1]
                definition["body_indent"] = indent_stack[-1]
                active.append(definition)
                pending.remove(definition)
        elif item.type == tokenize.DEDENT and len(indent_stack) > 1:
            popped_indent = indent_stack.pop()
            current_indent = indent_stack[-1]
            for definition in list(active):
                if (definition["body_indent"] == popped_indent
                        and definition["column"] == current_indent):
                    definition["end_line"] = max(int(definition["line"]), item.start[0] - 1)
                    active.remove(definition)
    return definitions


def parse_source_scope(path: Path, line: int) -> ast.Module | None:
    """Parse a full file, or only the containing function when that fails.

    The isolated AST retains source line numbers, so existing callsite and
    target-signature checks can continue to compare exact file locations.
    """
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    try:
        return ast.parse(source)
    except SyntaxError:
        pass

    try:
        definitions = _definition_ranges(source)
    except (IndentationError, tokenize.TokenError, SyntaxError):
        return None
    containing_functions = [
        item for item in definitions
        if item["kind"] == "def" and int(item["line"]) <= line <= int(item["end_line"])
    ]
    if not containing_functions:
        return None
    # Keep an enclosing method/function so nested callbacks and local helpers
    # remain visible to the ordinary AST checks.
    function = min(containing_functions, key=lambda item: (int(item["column"]), -int(item["line"])))
    start_line = int(function["line"])
    end_line = int(function["end_line"])
    source_lines = source.splitlines(keepends=True)
    snippet = textwrap.dedent("".join(source_lines[start_line - 1:end_line]))
    if not snippet.strip():
        return None

    enclosing_classes = [
        item for item in definitions
        if item["kind"] == "class"
        and int(item["line"]) <= start_line <= int(item["end_line"])
        and int(item["column"]) < int(function["column"])
    ]
    if enclosing_classes:
        owner = max(enclosing_classes, key=lambda item: int(item["line"]))
        padding = "\n" * max(0, start_line - 2)
        scoped_source = "class {}:\n{}{}".format(
            owner["name"], padding, textwrap.indent(snippet, "    ")
        )
    else:
        scoped_source = "\n" * max(0, start_line - 1) + snippet
    try:
        return ast.parse(scoped_source)
    except SyntaxError:
        return None
