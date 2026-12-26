"""Verify the selected Python entry before staging an overload-free analysis copy."""

from __future__ import annotations

import ast
import json
import shutil
import tempfile
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class _Candidate:
    file: str
    name: str
    implementation: tuple[int, int]
    declarations: tuple[tuple[int, int, int], ...]  # decorator, def, end

    def matches_stub(self, span):
        return any(span in ((a, end), (b, end)) for a, b, end in self.declarations)


def _relative(value):
    path = Path(str(value or "").replace("\\", "/").lstrip("/"))
    return path.as_posix() if path.suffix == ".py" and ".." not in path.parts else None


def _qualified_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _candidate(tree, relative, entry):
    """Only accept a contiguous, module-level overload group with one real body."""
    name = entry["functionName"]
    defs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name == name]
    if len(defs) < 2:
        return None
    real = defs[-1]
    if real.lineno != entry["funcLocStart"] or entry.get("funcLocEnd") not in (None, real.end_lineno):
        return None
    first = tree.body.index(defs[0])
    if tree.body[first:first + len(defs)] != defs or real.decorator_list:
        return None
    decorators = set()
    for node in tree.body[:first]:
        # A local definition or later import can shadow typing.overload.
        names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)
                 and isinstance(n.ctx, (ast.Store, ast.Del))}
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if any(a.name == "*" for a in node.names):
                decorators.clear()
            names.update(a.asname or a.name.split(".")[0] for a in node.names)
        decorators = {d for d in decorators if d.split(".")[0] not in names}
        if isinstance(node, ast.ImportFrom) and node.module in {"typing", "typing_extensions"} and not node.level:
            decorators.update(a.asname or a.name for a in node.names if a.name == "overload")
        if isinstance(node, ast.Import):
            decorators.update((a.asname or a.name) + ".overload" for a in node.names
                              if a.name in {"typing", "typing_extensions"})
    declarations = []
    for node in defs:
        stmt = node.body[0]
        empty = len(node.body) == 1 and (
            isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
        )
        if node is real:
            if empty:
                return None
            break
        if (not empty or len(node.decorator_list) != 1
                or _qualified_name(node.decorator_list[0]) not in decorators):
            return None
        declarations.append((node.decorator_list[0].lineno, node.lineno, node.end_lineno))
    return _Candidate(relative, name, (real.lineno, real.end_lineno), tuple(declarations))


def _candidates(root, rules, checker_ids):
    active = set(checker_ids.split(","))
    grouped = {}
    for rule in rules if isinstance(rules, list) else [rules]:
        if not isinstance(rule, dict) or (rule.get("checkerIds") and active.isdisjoint(rule["checkerIds"])):
            continue
        for entry in rule.get("entrypoints") or []:
            if not isinstance(entry, dict):
                continue
            rel, name = _relative(entry.get("filePath")), entry.get("functionName")
            if rel and isinstance(name, str) and name:
                grouped.setdefault((rel, name), []).append(entry)
    for (rel, _), entries in grouped.items():
        entry = entries[0]
        if len(entries) != 1 or not entry.get("funcLocStart") or entry.get("funcReceiverType"):
            continue
        path = root / rel
        if not _is_relative_to(path.resolve(), root) or not path.is_file():
            continue
        raw = path.read_bytes()
        if b"overload" not in raw:
            continue
        candidate = _candidate(ast.parse(raw), rel, entry)
        if candidate:
            yield candidate


def _locations(report):
    locations = Counter()
    for entry in report["entryPoints"]:
        pos = entry.get("location") or {}
        rel = _relative(pos.get("sourcefile") or entry.get("filePath"))
        span = ((pos.get("start") or {}).get("line"), (pos.get("end") or {}).get("line"))
        locations[rel, entry.get("functionName"), span] += 1
    return locations


def _blank_stubs(path, group):
    """Keep original bytes on every other line, including non-ASCII text and CRLF."""
    raw = path.read_bytes()
    tree = ast.parse(raw)
    lines = raw.splitlines(keepends=True)
    removed = {start for _, start, _ in group.declarations}
    tree.body = [n for n in tree.body if n.lineno not in removed]
    for start, _, end in group.declarations:
        for index in range(start - 1, end):
            line = lines[index]
            lines[index] = line[len(line.rstrip(b"\r\n")):]
    updated = b"".join(lines)
    if ast.dump(ast.parse(updated), include_attributes=True) != ast.dump(tree, include_attributes=True):
        raise ValueError("staging changed other syntax or source coordinates")
    path.write_bytes(updated)


def _prepare(root, rules, checker_ids, probe, temp, audit):
    candidates = list(_candidates(root, rules, checker_ids))
    if not candidates:
        return root
    before = _locations(probe(root, temp / "before"))
    expected = before.copy()
    changes = []
    for group in candidates:
        locations = [span for path, name, span in before.elements()
                     if (path, name) == (group.file, group.name)]
        if len(locations) != 1:
            audit["status"] = "ambiguous_entry"
            return root
        observed = locations[0]
        if observed == group.implementation:
            continue
        if not group.matches_stub(observed):
            audit["status"] = "unexpected_location"
            return root
        del expected[group.file, group.name, observed]
        expected[group.file, group.name, group.implementation] += 1
        changes.append(group)
        audit["entries"].append(dict(file=group.file, function=group.name,
                                     observed=list(observed), expected=list(group.implementation)))
    if not changes:
        audit["status"] = "already_correct"
        return root
    copy = temp / "input" / root.name
    if _is_relative_to(copy, root) or any(p.is_symlink() for p in root.rglob("*")):
        audit["status"] = "unsafe_copy"
        return root
    shutil.copytree(root, copy)
    for group in changes:
        _blank_stubs(copy / group.file, group)
    if _locations(probe(copy, temp / "after")) != expected:
        audit["status"] = "verification_failed"
        return root
    audit["status"] = "verified_copy"
    return copy


@contextmanager
def verified_entrypoint_source(root, rule_file, checker_ids, probe):
    """Run the caller once. Failed probes leave the original input selected."""
    root = root.resolve()
    audit = {"status": "not_applicable", "entries": []}
    with tempfile.TemporaryDirectory(prefix="lapis-entry-") as folder:
        try:
            rules = json.loads(rule_file.read_bytes())
            selected = _prepare(root, rules, checker_ids, probe, Path(folder).resolve(), audit)
        except (OSError, ValueError, KeyError, TypeError, SyntaxError, AttributeError, RecursionError) as exc:
            selected = root
            audit.update(status="preparation_failed", reason=str(exc))
        yield selected, audit


def restore_report_paths(directory, staged, original):
    """Keep file references usable by the evidence gate after the copy is removed."""
    if staged == original:
        return
    replacements = [(staged.as_uri(), original.as_uri()), (str(staged), str(original))]
    if quote(str(staged)) != str(staged):
        replacements.append((quote(str(staged)), quote(str(original))))
    for path in directory.iterdir():
        if path.suffix not in {".json", ".jsonl", ".sarif"} or not path.is_file():
            continue
        data = path.read_bytes()
        updated = data
        for src, dest in replacements:
            updated = updated.replace(src.encode(), json.dumps(dest, ensure_ascii=False)[1:-1].encode())
        if updated != data:
            path.write_bytes(updated)
