"""Static endpoint-rule probing independent of YASA symbolic execution."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any


def _canonical_name(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        name = node.id
    elif isinstance(node, ast.Attribute):
        prefix = _canonical_name(node.value, aliases)
        name = f"{prefix}.{node.attr}" if prefix else node.attr
    elif isinstance(node, ast.Call):
        name = _canonical_name(node.func, aliases)
    else:
        return ""
    first, separator, rest = name.partition(".")
    replacement = aliases.get(first)
    return f"{replacement}.{rest}" if replacement and separator else replacement or name


def _aliases(module: ast.Module) -> dict[str, str]:
    result = {}
    for node in module.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                result[item.asname or item.name.split(".", 1)[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                if item.name != "*":
                    result[item.asname or item.name] = f"{node.module}.{item.name}"
    return result


def _normalize_path(value: str) -> str:
    path = value.replace("\\", "/").lstrip("/")
    return path[7:] if path.startswith("source/") else path


def _function(module: ast.Module, name: str) -> ast.AST | None:
    return next((node for node in ast.walk(module) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name), None)


def _scoped_files(dataset: Path, scope_file: str) -> list[Path]:
    normalized = _normalize_path(scope_file)
    if normalized in {"", "all"}:
        return list(dataset.rglob("*.py"))
    exact = dataset / normalized
    if exact.is_file():
        return [exact]
    return [path for path in dataset.rglob("*.py") if path.as_posix().endswith("/" + normalized) or path.name == Path(normalized).name]


def _function_symbols(function: ast.AST) -> set[str]:
    names = set()
    if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        names.update(argument.arg for argument in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs])
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
    return names


def probe_endpoint_rules(dataset_dir: Path, rule_path: Path, baseline_summary: Path | None = None) -> dict[str, Any]:
    """Check whether YASA endpoint rules reference existing AST anchors."""

    dataset = dataset_dir.resolve()
    rules = json.loads(rule_path.read_text(encoding="utf-8"))
    if not isinstance(rules, list):
        raise ValueError("rule file must contain a list")
    static = {"entrypoints": [], "sources": [], "sinks": []}
    for rule in rules:
        for entry in rule.get("entrypoints") or []:
            files = _scoped_files(dataset, str(entry.get("filePath") or ""))
            matched = False
            for path in files:
                try:
                    module = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
                except SyntaxError:
                    continue
                matched = _function(module, str(entry.get("functionName") or "")) is not None
                if matched:
                    break
            static["entrypoints"].append({"rule": entry, "matched": matched})
        for items in (rule.get("sources") or {}).values():
            for source in items if isinstance(items, list) else [items]:
                files = _scoped_files(dataset, str(source.get("scopeFile") or ""))
                matched = False
                for path in files:
                    try:
                        module = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
                    except SyntaxError:
                        continue
                    function = _function(module, str(source.get("scopeFunc") or "")) if source.get("scopeFunc") not in {None, "all"} else module
                    if function is None:
                        continue
                    if source.get("path"):
                        matched = str(source["path"]) in _function_symbols(function)
                    elif source.get("fsig"):
                        aliases = _aliases(module)
                        matched = any(_canonical_name(call.func, aliases).endswith(str(source["fsig"])) for call in ast.walk(function) if isinstance(call, ast.Call))
                    if matched:
                        break
                static["sources"].append({"rule": source, "matched": matched})
        for sink in (rule.get("sinks") or {}).get("FuncCallTaintSink", []):
            files = _scoped_files(dataset, str(sink.get("scopeFile") or ""))
            matched = False
            for path in files:
                try:
                    module = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
                except SyntaxError:
                    continue
                function = _function(module, str(sink.get("scopeFunc") or "")) if sink.get("scopeFunc") not in {None, "all"} else module
                if function is None:
                    continue
                aliases = _aliases(module)
                for call in [node for node in ast.walk(function) if isinstance(node, ast.Call)]:
                    callee = _canonical_name(call.func, aliases)
                    signature = str(sink.get("fsig") or "")
                    regex = str(sink.get("fregex") or "")
                    by_name = bool(signature and (callee == signature or callee.endswith("." + signature) or callee.rsplit(".", 1)[-1] == signature.rsplit(".", 1)[-1]))
                    by_regex = bool(regex and re.search(regex, callee))
                    if by_name or by_regex:
                        matched = True
                        break
                if matched:
                    break
            static["sinks"].append({"rule": sink, "matched": matched})
    baseline = json.loads(baseline_summary.read_text(encoding="utf-8")) if baseline_summary else {}
    counts = {
        "entrypoints": int(baseline.get("entryPointCount", 0) or 0),
        "sources": int(baseline.get("markedSourceCount", 0) or 0),
        "sinks": int(baseline.get("matchedSinkCount", 0) or 0),
    }
    states = {}
    for role in ("entrypoints", "sources", "sinks"):
        static_ok = bool(static[role]) and all(item["matched"] for item in static[role])
        runtime_ok = counts[role] > 0 if baseline else None
        states[role] = (
            "rule_anchor_invalid" if not static_ok
            else "runtime_unreached_or_unmatched" if runtime_ok is False
            else "runtime_matched" if runtime_ok is True
            else "static_anchor_valid"
        )
    return {
        "schema_version": "lapis.endpoint_probe.v1",
        "dataset_dir": str(dataset), "rule_file": str(rule_path),
        "static": static, "baseline_counts": counts if baseline else None,
        "role_states": states,
    }


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser("probe-endpoint-rules", help="Validate rule anchors against AST and baseline counters")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--rules", required=True, type=Path)
    parser.add_argument("--baseline-summary", type=Path)
    parser.add_argument("--out", required=True, type=Path)


def run_command(args: Any) -> None:
    report = probe_endpoint_rules(args.dataset, args.rules, args.baseline_summary)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(args.out)
