"""Parse newer Python source with the Python 3.8 orchestration runtime.

The benchmark corpus can use syntax newer than the LAPIS runtime.  This
fallback is for static evidence discovery only: it preserves source line
numbers and retains calls in ``match`` branches by lowering the branch headers
to unconditional ``if`` blocks.  It does not execute or rewrite the benchmark.
"""
from __future__ import annotations

import ast
import re


def _lower_match_case_headers(text: str) -> str:
    """Replace one-line ``match``/``case`` headers with parseable ``if``s.

    Keeping each branch body gives static call-site discovery access to calls
    inside cases on Python 3.8.  Pattern semantics are intentionally not
    modeled here; the returned tree is evidence for locations and syntax only.
    """
    lowered: list[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        stripped = body.lstrip(" \t")
        indent = body[:len(body) - len(stripped)]
        if re.match(r"^match\s+.+:\s*$", stripped):
            lowered.append(f"{indent}if True:{ending or chr(10)}")
        elif re.match(r"^case\s+.+:\s*$", stripped):
            lowered.append(f"{indent}if True:{ending or chr(10)}")
        else:
            lowered.append(line)
    return "".join(lowered)


def _mask_match_blocks(text: str) -> str:
    """Last-resort fallback for multiline pattern headers unsupported here."""
    lines = text.splitlines(keepends=True)
    masked: list[str] = []
    masking_indent: int | None = None
    for line in lines:
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if masking_indent is not None:
            if stripped and indent <= masking_indent and not stripped.startswith("#"):
                masking_indent = None
            else:
                masked.append(" " * masking_indent + "pass\n")
                continue
        if stripped.startswith("match "):
            masking_indent = indent
            masked.append(" " * indent + "pass\n")
        else:
            masked.append(line)
    return "".join(masked)


def parse_python_text(text: str) -> ast.Module:
    """Parse Python text, retaining useful static evidence on Python 3.8."""
    try:
        return ast.parse(text)
    except SyntaxError as original_error:
        lowered = _lower_match_case_headers(text)
        try:
            return ast.parse(lowered)
        except SyntaxError:
            try:
                return ast.parse(_mask_match_blocks(text))
            except SyntaxError:
                raise original_error
