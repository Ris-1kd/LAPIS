"""Oracle-blind endpoint discovery and YASA rule generation."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

from .llm import LLMConfig, chat_text, config_from_env, extract_json_object, write_llm_artifacts
from .rule_knowledge import bundle


SINK_SPECS = (
    ("command_injection", ("os.system", "subprocess.run", "subprocess.call", "subprocess.Popen"), 0),
    ("ssrf", ("requests.get", "requests.post", "httpx.get", "httpx.post", "client.get", "client.post"), 0),
    ("path_traversal", ("open", "os.open", "shutil.copy", "shutil.copyfile"), 0),
    ("unsafe_deserialization", ("pickle.loads", "pickle.load", "yaml.load"), 0),
    ("sql_injection", ("execute", "executemany", "_query"), 0),
)

SOURCE_CALLS = {
    "input", "sys.stdin.read", "sys.stdin.readline", "os.getenv", "os.environ.get",
    "request.args.get", "request.form.get", "request.json.get",
}

ENTRY_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "command", "task", "callback"}

GENERATOR_PROMPT = """You are LLM-A. Select endpoint rules only from the supplied candidate IDs.
Use the generic vulnerability and framework background. Do not infer target CVE facts.
Each rule must contain rule_id, threat_kind, entrypoint_id, source_id, sink_id, reason,
and evidence_refs. Return exactly {"rules": [...]}.
Prefer pairs whose trust boundary, data kind, entrypoint context, and dangerous sink position agree.
Do not emit a rule when evidence is insufficient."""

REVIEWER_PROMPT = """You are LLM-B, an independent endpoint-rule reviewer. Review each proposed
entrypoint/source/sink triple against the supplied candidate facts and generic knowledge. Do not use
target CVE knowledge. Return exactly {"reviews": [...]}. Each review must contain rule_id,
verdict supported|contradicted|unknown, issue_type, evidence_refs, reason, and revision_constraints.
Check framework registration, trust boundary, callee identity, dangerous argument position, scope,
and whether the three candidates can belong to one analysis context."""


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _call_name(node.func)
    return ""


def _segment(text: str, node: ast.AST) -> str:
    return ast.get_source_segment(text, node) or ""


def _candidate_id(role: str, file_name: str, line: int, position: str) -> str:
    digest = hashlib.sha256(f"{role}|{file_name}|{line}|{position}".encode()).hexdigest()[:12]
    return f"{role}-{digest}"


def _enclosing_function(module: ast.Module, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    functions = [
        node for node in ast.walk(module)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= getattr(node, "end_lineno", line)
    ]
    return min(functions, key=lambda node: getattr(node, "end_lineno", line) - node.lineno) if functions else None


def _sink_spec(callee: str) -> tuple[str, int] | None:
    for threat, names, argument in SINK_SPECS:
        if any(callee == name or callee.endswith("." + name) or callee.rsplit(".", 1)[-1] == name for name in names):
            return threat, argument
    return None


def index_endpoint_candidates(dataset_dir: Path, max_files: int = 2000) -> dict[str, Any]:
    """Build deterministic entrypoint, source, and sink candidates from Python ASTs."""

    dataset = dataset_dir.resolve()
    candidates: dict[str, list[dict[str, Any]]] = {"entrypoints": [], "sources": [], "sinks": []}
    files = sorted(dataset.rglob("*.py"))[:max_files]
    for path in files:
        relative = path.relative_to(dataset).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            module = ast.parse(text)
        except (OSError, SyntaxError, ValueError):
            continue
        entry_functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        for function in [node for node in ast.walk(module) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            decorators = [_call_name(item).rsplit(".", 1)[-1] for item in function.decorator_list]
            registered = any(name in ENTRY_DECORATORS for name in decorators)
            conventional = function.name in {"main", "cli", "handle", "handler", "run"}
            if not (registered or conventional):
                continue
            evidence = _segment(text, function.decorator_list[0]) if function.decorator_list else f"def {function.name}"
            entry_id = _candidate_id("entry", relative, function.lineno, function.name)
            candidates["entrypoints"].append({
                "id": entry_id, "file": relative, "line": function.lineno,
                "end_line": getattr(function, "end_lineno", function.lineno),
                "function": function.name, "async": isinstance(function, ast.AsyncFunctionDef),
                "registration_evidence": evidence, "decorators": decorators,
            })
            entry_functions.append(function)
            for argument in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]:
                if argument.arg in {"self", "cls"}:
                    continue
                candidates["sources"].append({
                    "id": _candidate_id("source", relative, argument.lineno, f"parameter.{argument.arg}"),
                    "file": relative, "line": argument.lineno, "function": function.name,
                    "kind": "parameter", "symbol": argument.arg,
                    "position": f"parameter.{argument.arg}", "entrypoint_id": entry_id,
                    "evidence": f"registered entrypoint parameter {argument.arg}",
                })
        for call in [node for node in ast.walk(module) if isinstance(node, ast.Call)]:
            callee = _call_name(call.func)
            function = _enclosing_function(module, call.lineno)
            function_name = function.name if function else "<module>"
            if callee in SOURCE_CALLS:
                candidates["sources"].append({
                    "id": _candidate_id("source", relative, call.lineno, "return_value"),
                    "file": relative, "line": call.lineno, "function": function_name,
                    "kind": "call_return", "callee": callee, "position": "return_value",
                    "evidence": _segment(text, call),
                })
            spec = _sink_spec(callee)
            if spec is None:
                continue
            threat, argument_index = spec
            if argument_index >= len(call.args):
                continue
            argument = call.args[argument_index]
            candidates["sinks"].append({
                "id": _candidate_id("sink", relative, call.lineno, f"argument.arg{argument_index}"),
                "file": relative, "line": call.lineno, "function": function_name,
                "callee": callee, "threat_kind": threat,
                "position": f"argument.arg{argument_index}", "argument_index": argument_index,
                "argument": _segment(text, argument), "evidence": _segment(text, call),
                "argument_is_constant": isinstance(argument, ast.Constant),
            })
    for values in candidates.values():
        values.sort(key=lambda item: (item["file"], item["line"], item["id"]))
    return {
        "schema_version": "lapis.endpoint_candidates.v1",
        "dataset_dir": str(dataset), "files_indexed": len(files), **candidates,
    }


def _candidate_maps(index: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for key in ("entrypoints", "sources", "sinks") for item in index.get(key, [])}


def _validate_rules(response: dict[str, Any], index: dict[str, Any]) -> list[dict[str, Any]]:
    rules = response.get("rules")
    if not isinstance(rules, list):
        raise ValueError("LLM-A response must contain rules")
    candidates = _candidate_maps(index)
    result = []
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or not all(key in rule for key in (
            "rule_id", "threat_kind", "entrypoint_id", "source_id", "sink_id", "reason", "evidence_refs"
        )):
            raise ValueError("incomplete LLM-A endpoint rule")
        rule_id = str(rule["rule_id"])
        if not rule_id or rule_id in seen:
            raise ValueError("duplicate or empty endpoint rule ID")
        seen.add(rule_id)
        entry = candidates.get(rule["entrypoint_id"])
        source = candidates.get(rule["source_id"])
        sink = candidates.get(rule["sink_id"])
        if not entry or not source or not sink:
            raise ValueError("endpoint rule references a candidate outside the index")
        if not entry["id"].startswith("entry-") or not source["id"].startswith("source-") or not sink["id"].startswith("sink-"):
            raise ValueError("endpoint candidate role mismatch")
        if rule["threat_kind"] != sink["threat_kind"]:
            raise ValueError("endpoint rule threat kind does not match sink knowledge")
        if sink.get("argument_is_constant"):
            raise ValueError("constant-valued sink candidate cannot form an endpoint rule")
        result.append({**rule, "entrypoint": entry, "source": source, "sink": sink})
    return result


def _review_rules(rules: list[dict[str, Any]], knowledge: dict[str, Any], config: LLMConfig) -> dict[str, Any]:
    raw = chat_text(REVIEWER_PROMPT + "\n\n" + json.dumps({"knowledge": knowledge, "rules": rules}, ensure_ascii=False), config)
    response = extract_json_object(raw)
    reviews = response.get("reviews")
    if not isinstance(reviews, list):
        raise ValueError("LLM-B response must contain reviews")
    expected = {rule["rule_id"] for rule in rules}
    by_id = {}
    for review in reviews:
        if not isinstance(review, dict) or review.get("rule_id") not in expected or review.get("rule_id") in by_id:
            raise ValueError("invalid endpoint-rule review ID")
        if review.get("verdict") not in {"supported", "contradicted", "unknown"}:
            raise ValueError("invalid endpoint-rule review verdict")
        if not isinstance(review.get("evidence_refs"), list) or not isinstance(review.get("revision_constraints"), list):
            raise ValueError("incomplete endpoint-rule review")
        by_id[review["rule_id"]] = review
    missing = sorted(expected - by_id.keys())
    status = "accepted" if not missing and all(item.get("verdict") == "supported" for item in by_id.values()) else "needs_revision"
    return {"status": status, "reviews": [by_id[key] for key in sorted(by_id)], "missing_rule_ids": missing, "raw": raw}


def _compile_yasa_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output = []
    for rule in rules:
        entry, source, sink = rule["entrypoint"], rule["source"], rule["sink"]
        sources: dict[str, list[dict[str, Any]]]
        if source["kind"] == "parameter":
            sources = {"TaintSource": [{
                "path": source["symbol"], "kind": "PYTHON_INPUT",
                "scopeFile": "/" + source["file"], "scopeFunc": source["function"],
                "locStart": source["line"], "locEnd": source["line"],
                "attribute": f"oracle-blind {rule['threat_kind']} source",
            }]}
        else:
            sources = {"FuncCallReturnValueTaintSource": [{
                "fsig": source["callee"], "values": ["0"],
                "scopeFile": "/" + source["file"], "scopeFunc": source["function"],
            }]}
        output.append({
            "checkerIds": ["taint_flow_python_input"],
            "entrypoints": [{
                "filePath": "/" + entry["file"], "functionName": entry["function"],
                "attribute": f"oracle-blind {rule['threat_kind']} entrypoint",
            }],
            "sources": sources,
            "sinks": {"FuncCallTaintSink": [{
                "fsig": sink["callee"], "args": [str(sink["argument_index"])],
                "scopeFile": "/" + sink["file"], "scopeFunc": sink["function"],
                "locStart": sink["line"], "locEnd": sink["line"],
                "attribute": f"oracle-blind {rule['threat_kind']} sink",
            }]},
            "sanitizers": [], "outputAtTaint": {"traceStrategy": "full"},
        })
    return output


def generate_endpoint_rules(
    dataset_dir: Path,
    out_dir: Path,
    generator_config: LLMConfig,
    reviewer_config: LLMConfig,
    max_attempts: int = 3,
    max_files: int = 2000,
) -> Path:
    """Generate, independently review, freeze, and compile endpoint rules."""

    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    index = index_endpoint_candidates(dataset_dir, max_files=max_files)
    knowledge = bundle()
    (out / "candidates.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    feedback: dict[str, Any] | None = None
    previous_fingerprint = None
    accepted_rules: list[dict[str, Any]] | None = None
    for attempt in range(1, max_attempts + 1):
        prompt = GENERATOR_PROMPT + "\n\n" + json.dumps({
            "knowledge": knowledge, "candidates": index,
            "previous_review": feedback,
        }, ensure_ascii=False)
        raw = chat_text(prompt, generator_config)
        response = extract_json_object(raw)
        rules = _validate_rules(response, index)
        fingerprint = hashlib.sha256(json.dumps(rules, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        write_llm_artifacts(out / f"rules.attempt-{attempt}.json", {"rules": rules, "fingerprint": fingerprint}, raw)
        if fingerprint == previous_fingerprint:
            feedback = {"status": "duplicate_rule_set", "reviews": []}
            break
        previous_fingerprint = fingerprint
        review = _review_rules(rules, knowledge, reviewer_config)
        write_llm_artifacts(
            out / f"review.attempt-{attempt}.json",
            {key: value for key, value in review.items() if key != "raw"},
            review["raw"],
        )
        if review["status"] == "accepted":
            accepted_rules = rules
            feedback = review
            break
        feedback = review
    freeze = {
        "schema_version": "lapis.endpoint_rule_freeze.v1",
        "status": "accepted" if accepted_rules is not None else "unresolved",
        "knowledge_version": knowledge["version"],
        "knowledge_sha256": knowledge["sha256"],
        "rules": accepted_rules or [],
        "final_review": feedback,
    }
    freeze_path = out / "frozen_rules.json"
    freeze_path.write_text(json.dumps(freeze, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    freeze_path.with_suffix(".sha256").write_text(hashlib.sha256(freeze_path.read_bytes()).hexdigest() + "\n", encoding="utf-8")
    if accepted_rules is not None:
        (out / "yasa-rules.json").write_text(
            json.dumps(_compile_yasa_rules(accepted_rules), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return freeze_path


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "generate-endpoint-rules",
        help="Generate and independently review oracle-blind Python endpoint rules",
    )
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--generator-model")
    parser.add_argument("--reviewer-model")
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--max-files", type=int, default=2000)


def run_command(args: Any) -> None:
    path = generate_endpoint_rules(
        args.dataset,
        args.out_dir,
        config_from_env(model=args.generator_model),
        config_from_env(model=args.reviewer_model),
        max_attempts=max(1, min(args.max_attempts, 5)),
        max_files=max(1, args.max_files),
    )
    print(path)
