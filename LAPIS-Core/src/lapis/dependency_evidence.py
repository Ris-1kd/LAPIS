"""Read versioned dependency source for contract evidence; never execute it."""
from __future__ import annotations

import ast
import hashlib
import json
import re
try:
    import tomllib
except ImportError:  # Python 3.8 support; stdlib tomllib starts in Python 3.11.
    tomllib = None
from collections import deque
from email.parser import Parser
from pathlib import Path
from typing import Any

from .path_compat import is_relative_to


def inspect_dependency_sources(dataset: Path, diagnostics: dict[str, Any], roots: list[Path]) -> dict[str, Any]:
    result = {"available": False, "packages": [], "errors": [],
              "purpose": "contract_generation_and_validation_only",
              "proves_runtime_invocation": False}
    requested = {}
    for request in diagnostics.get("local_ccec_review_requests") or []:
        for item in request.get("imports") or []:
            try:
                tree = ast.parse(item.get("code") or "")
            except SyntaxError:
                continue
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    for alias in node.names:
                        requested.setdefault(node.module.split(".")[0], set()).add((node.module, alias.name))
    requirements = []
    manifest = dataset / "pyproject.toml"
    if manifest.is_file():
        try:
            manifest_text = manifest.read_text(encoding="utf-8")
            if tomllib is not None:
                requirements = tomllib.loads(manifest_text).get("project", {}).get("dependencies", [])
            else:
                requirements = _pep621_dependencies_fallback(manifest_text)
        except (OSError, ValueError):
            result["errors"].append("project_dependency_manifest_unreadable")

    for package, imports in sorted(requested.items()):
        candidates = [(root.resolve(), root.resolve() / package) for root in roots
                      if (root / package / "__init__.py").is_file()]
        if not candidates:
            continue
        if len(candidates) != 1:
            result["errors"].append({"package": package, "reason": "ambiguous_dependency_source_roots"})
            continue
        root, package_dir = candidates[0]
        metadata = []
        for info in root.glob("*.dist-info/METADATA"):
            msg = Parser().parsestr(info.read_text(errors="replace"), headersonly=True)
            if str(msg.get("Name", "")).lower().replace("-", "_") == package.lower().replace("-", "_"):
                metadata.append((info, msg))
        if len(metadata) != 1:
            result["errors"].append({"package": package, "reason": "unique_version_metadata_required"})
            continue
        info, meta = metadata[0]
        version = meta.get("Version")
        applicable = []
        compatible = None
        try:
            from packaging.requirements import Requirement
            reqs = [Requirement(r) for r in requirements]
            applicable = [str(r) for r in reqs if r.name.lower().replace("-", "_") == package.lower().replace("-", "_")]
            if applicable and version:
                compatible = all(Requirement(r).specifier.contains(version) for r in applicable)
        except (ImportError, ValueError):
            pass
        package_record = {
            "package": package, "version": version, "metadata_file": str(info),
            "metadata_sha256": hashlib.sha256(info.read_bytes()).hexdigest(),
            "project_requirements": applicable, "compatible_with_direct_requirements": compatible,
            "runtime_version_confirmed": False, "transitive_constraints_verified": False,
            "version_scope": "reference_source_version; do not assume the project runtime is pinned to this version",
            "source_root": str(root), "snippets": [], "unresolved_symbols": [],
        }
        result["packages"].append(package_record)
        if compatible is False:
            package_record["excluded_reason"] = "reference_version_conflicts_with_project"
            continue
        modules = {}

        def module_data(name):
            if name in modules:
                return modules[name]
            relative = Path(*name.split("."))
            files = [root / relative.with_suffix(".py"), root / relative / "__init__.py"]
            path = next((p for p in files if p.is_file()), None)
            if path is None or not is_relative_to(path.resolve(), package_dir.resolve()):
                return None
            try:
                text = path.read_text(encoding="utf-8")
                tree = ast.parse(text)
            except (OSError, UnicodeError, SyntaxError):
                return None
            symbols = {}
            aliases = {}
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    symbols[node.name] = node  # final overload/implementation
                elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            symbols[target.id] = node
                elif isinstance(node, ast.ImportFrom):
                    base = name.split(".") if path.name == "__init__.py" else name.split(".")[:-1]
                    if node.level:
                        base = base[:len(base) - node.level + 1]
                        module = ".".join(base + ([node.module] if node.module else []))
                    else:
                        module = node.module or ""
                    for alias in node.names:
                        if module == package or module.startswith(package + "."):
                            aliases[("*:" + module) if alias.name == "*" else (alias.asname or alias.name)] = (module, alias.name)
            data = path, text, symbols, aliases
            modules[name] = data
            return data

        queue = deque((module, name, 0, "imported_in_project") for module, name in sorted(imports))
        visited = set()
        while queue and len(package_record["snippets"]) < 40:
            module, name, depth, reason = queue.popleft()
            if (module, name) in visited:
                continue
            visited.add((module, name))
            data = module_data(module)
            if data is None:
                package_record["unresolved_symbols"].append(module + "." + name)
                continue
            path, text, symbols, aliases = data
            if name in aliases:
                queue.appendleft((*aliases[name], depth, "import_alias"))
                continue
            node = symbols.get(name)
            if node is None:
                exports = []
                for key, (target_module, _) in aliases.items():
                    if not key.startswith("*:"):
                        continue
                    imported = module_data(target_module)
                    if imported is None:
                        continue
                    declared = imported[2].get("__all__")
                    try:
                        names = ast.literal_eval(declared.value) if isinstance(declared, (ast.Assign, ast.AnnAssign)) else []
                    except (ValueError, TypeError):
                        names = []
                    if name in names:
                        exports.append((target_module, name))
                if len(exports) == 1:
                    queue.appendleft((*exports[0], depth, "explicit_star_export"))
                    continue
                package_record["unresolved_symbols"].append(module + "." + name)
                continue
            parts = []
            if isinstance(node, ast.ClassDef):
                parts.append((node.lineno, node.body[0].lineno - 1, node))
                for method in node.body:
                    if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and method.name in {"__new__", "__init__"}:
                        parts.append((method.lineno, method.end_lineno, method))
            else:
                parts.append((node.lineno, node.end_lineno, node))
            lines = text.splitlines()
            for start, end, part in parts:
                end = max(start, end)
                limit = min(end, start + 219)
                # Numbered chunks survive bounded prompt serialization without
                # silently losing the callback registration or invocation.
                chunks = [{"start_line": i, "end_line": min(i + 49, limit),
                           "lines": [{"line": n, "code": lines[n - 1]} for n in range(i, min(i + 49, limit) + 1)]}
                          for i in range(start, limit + 1, 50)]
                package_record["snippets"].append({
                    "file": path.relative_to(root).as_posix(), "symbol": module + "." + name,
                    "member": getattr(part, "name", None), "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "reason": reason, "chunks": chunks, "truncated": limit < end,
                })
                if depth < 2:
                    # Follow lexical references, including constants used to
                    # register callbacks. This does not infer runtime edges.
                    subtree = part if not isinstance(part, ast.ClassDef) else ast.Tuple(elts=[*part.bases, *[k.value for k in part.keywords]])
                    names = dict.fromkeys(n.id for n in ast.walk(subtree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load))
                    for ref in names:
                        if ref in symbols or ref in aliases:
                            queue.append((module, ref, depth + 1, "lexical_reference_from:" + module + "." + name))
        package_record["selection_truncated"] = bool(queue)
        result["available"] |= bool(package_record["snippets"])
    return result


def _pep621_dependencies_fallback(text: str) -> list[str]:
    """Read project.dependencies from a PEP 621 manifest on Python 3.8."""
    section = re.search(r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)", text)
    if not section:
        return []
    match = re.search(r"(?ms)^dependencies\s*=\s*\[(.*?)^\s*\]", section.group(1))
    if not match:
        return []
    values = re.findall(r"(?m)^\s*['\"]([^'\"]+)['\"]\s*,?\s*$", match.group(1))
    if not values and match.group(1).strip():
        raise ValueError("project.dependencies must be a TOML string array")
    return values
