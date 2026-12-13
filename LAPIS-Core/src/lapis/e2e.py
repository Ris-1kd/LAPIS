"""End-to-end orchestration for oracle-blind LAPIS repair experiments."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .cases import discover_cases
from .ccec import build_ccec_candidates, validate_ccec_candidates
from .diagnosis import build_gap_diagnosis_report
from .feedback import (
    build_feedback_chain_report,
    build_revision_prompt,
    build_runtime_feedback,
    contract_fingerprint,
)
from .gate import build_evidence_gate_report
from .llm import LLMConfig, chat_text, extract_json_object, write_llm_artifacts
from .prompt import build_ctpc_prompt
from .prompt import build_ccec_prompt
from .yasa_runner import run_yasa_case


INFERENCE_FORBIDDEN_CASE_KEYS = {
    "gap_type",
    "repair_branch",
    "category",
    "difficulty",
    "case_id",
    "project",
    "affected_version",
    "vulnerability",
    "official_references",
    "references",
    "breakpoint",
    "observed_callsite",
    "public_callsite",
    "expected_repair_order",
    "expected_result",
    "oracle",
}


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_inference_case(case_path: Path, out_path: Path) -> Path:
    """Write the only case metadata object visible to inference stages."""

    original = load_json(case_path)
    clean = {key: value for key, value in original.items() if key not in INFERENCE_FORBIDDEN_CASE_KEYS}
    clean["analysis_scope"] = {
        "source_files": [str((clean.get("source") or {}).get("file") or "")],
        "sink_files": [str((clean.get("sink") or {}).get("file") or "")],
        "functions_of_interest": [],
        "scope_source": "derived_from_allowed_source_sink_anchors",
    }
    case_dir = case_path.parent
    for key in ("dataset_dir", "baseline_summary", "rule_file", "callgraph"):
        value = clean.get(key)
        if value and not Path(value).is_absolute():
            clean[key] = str((case_dir / value).resolve())
    clean["inference_policy"] = {
        "answer_labels_removed": True,
        "forbidden_keys": sorted(INFERENCE_FORBIDDEN_CASE_KEYS),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def _materialize_contract_evidence_paths(contract: dict[str, Any], dataset_dir: Path, out_path: Path) -> dict[str, Any]:
    """Resolve anonymized evidence locations from source text, never an oracle."""

    source_files = list(dataset_dir.rglob("*.py"))
    rules = [
        *(contract.get("propagation_edges") or []),
        *(contract.get("function_summaries") or []),
        *(contract.get("risk_upgrades") or []),
        *(contract.get("kill_conditions") or []),
    ]
    for rule in rules:
        evidence = rule.get("evidence") or {}
        file_name = evidence.get("file")
        line = evidence.get("line")
        code = str(evidence.get("code") or "").strip()
        if not file_name or not isinstance(line, int) or line < 1:
            continue
        direct = dataset_dir / str(file_name)
        if direct.exists():
            continue
        matches: list[Path] = []
        for candidate in source_files:
            try:
                lines = candidate.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError):
                continue
            if line > len(lines):
                continue
            observed = lines[line - 1].strip()
            if code and (observed == code or observed.replace(" ", "") == code.replace(" ", "")):
                matches.append(candidate)
        if len(matches) == 1:
            evidence["file"] = str(matches[0].relative_to(dataset_dir))
            evidence["path_resolution"] = "matched_current_source_by_line_and_code"
    out_path.write_text(json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return contract


STRICT_FORBIDDEN_PATTERN_KINDS = {"sink_argument", "sql_sink_argument", "filesystem_sink_argument"}


def _enforce_strict_contract(contract: dict[str, Any], out_path: Path) -> dict[str, Any]:
    """Remove generated shortcuts so the analyzer's native sink must close the path."""

    kept: list[dict[str, Any]] = []
    removed: list[str] = []
    for edge in contract.get("propagation_edges") or []:
        pattern = edge.get("pattern") or {}
        kind = pattern.get("kind")
        if kind in STRICT_FORBIDDEN_PATTERN_KINDS or pattern.get("virtual_final_sink"):
            removed.append(str(edge.get("edge_id") or kind or "unnamed"))
            continue
        kept.append(edge)
    contract["propagation_edges"] = kept
    contract["strict_inference_policy"] = {
        "direct_sink_shortcuts_allowed": False,
        "removed_edges": removed,
    }
    out_path.write_text(json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return contract


def _summary_from_run(run_report: dict[str, Any]) -> Path | None:
    report_dir = run_report.get("report_dir")
    if not report_dir:
        return None
    path = Path(report_dir) / "scan_summary.json"
    return path if path.exists() else None


def _callgraph_from_run(run_report: dict[str, Any]) -> Path | None:
    report_dir = run_report.get("report_dir")
    if not report_dir:
        return None
    path = Path(report_dir) / "callgraph.json"
    return path if path.exists() else None


def _prepare_ctpc_synthesis(evidence_path: Path, out_dir: Path) -> dict[str, Any]:
    ctpc_dir = out_dir / "ctpc"
    ctpc_dir.mkdir(parents=True, exist_ok=True)
    todo_path = ctpc_dir / "ctpc_synthesis_todo.json"
    prompt_path = ctpc_dir / "ctpc_prompt.md"
    todo = {
        "schema_version": "lapis.ctpc_synthesis_todo.v1",
        "status": "awaiting_ctpc_contract",
        "evidence_pack": str(evidence_path) if evidence_path.exists() else None,
        "generated_output": "ctpc/ctpc.generated.json",
        "next_steps": [
            "build or review oracle-blind CTPC prompt",
            "LLM synthesizes CTPC contract from evidence only",
            "materialize-ctpc",
            "materialize-validation",
            "validate-ctpc",
            "rerun end-to-end case",
        ],
    }
    if evidence_path.exists():
        evidence = load_json(evidence_path)
        prompt_path.write_text(build_ctpc_prompt(evidence), encoding="utf-8")
        todo["ctpc_prompt"] = str(prompt_path)
    else:
        todo["note"] = "No evidence/evidence_pack.json exists yet; build CTPC evidence before synthesis."
    todo_path.write_text(json.dumps(todo, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"todo": str(todo_path), "prompt": str(prompt_path) if prompt_path.exists() else None}


def _llm_generate_ccec(
    *,
    case: dict[str, Any],
    gate: dict[str, Any],
    diagnosis: dict[str, Any],
    out_path: Path,
    config: LLMConfig,
    previous: dict[str, Any] | None = None,
    feedback: dict[str, Any] | None = None,
) -> dict[str, Any]:
    prompt_text = build_ccec_prompt(case, gate, diagnosis, oracle_safe=True)
    if previous is not None and feedback is not None:
        prompt_text = build_revision_prompt(prompt_text, previous, feedback)
    raw_text = chat_text(prompt_text, config)
    response = extract_json_object(raw_text)
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _llm_generate_ctpc(
    *,
    evidence_path: Path,
    out_path: Path,
    config: LLMConfig,
    previous: dict[str, Any] | None = None,
    feedback: dict[str, Any] | None = None,
) -> dict[str, Any]:
    evidence = load_json(evidence_path)
    prompt_text = build_ctpc_prompt(evidence)
    if previous is not None and feedback is not None:
        prompt_text = build_revision_prompt(prompt_text, previous, feedback)
    raw_text = chat_text(prompt_text, config)
    response = extract_json_object(raw_text)
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _write_report(report: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_path.with_suffix(".md").write_text(render_end_to_end_markdown(report), encoding="utf-8")
    out_path.with_suffix(".sha256").write_text(
        hashlib.sha256(out_path.read_bytes()).hexdigest() + "  " + out_path.name + "\n",
        encoding="utf-8",
    )


def run_end_to_end_case(
    *,
    tool_dir: Path,
    case_path: Path,
    out_dir: Path,
    uast_sdk_path: Path,
    timeout_seconds: int = 180,
    checker_ids: str = "taint_flow_python_input_inner",
    llm_config: LLMConfig | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    """Run evidence-only inference. Hidden oracles are forbidden in this stage."""

    case_path = case_path.resolve()
    case = load_json(case_path)
    case_key = hashlib.sha256(case_path.read_bytes()).hexdigest()[:16]
    out_dir = out_dir.resolve()
    inference_case_path = _write_inference_case(case_path, out_dir / "inputs" / "case.inference.json")
    inference_case = load_json(inference_case_path)
    evidence_dir = out_dir / "evidence"
    ccec_dir = out_dir / "ccec"
    runs_dir = out_dir / "runs"

    stages: list[dict[str, Any]] = []
    artifacts: dict[str, Any] = {}

    baseline_run = run_yasa_case(
        tool_dir=tool_dir,
        case_path=inference_case_path,
        out_dir=runs_dir,
        uast_sdk_path=uast_sdk_path,
        label="baseline",
        timeout_seconds=timeout_seconds,
        checker_ids=checker_ids,
        dump_cg=True,
    )
    stages.append({"name": "baseline_rerun", "status": baseline_run["status"], "result": baseline_run["result"]})
    artifacts["baseline_run"] = str(runs_dir / "baseline_full_cve_report.json")

    baseline_summary = _summary_from_run(baseline_run)
    baseline_callgraph = _callgraph_from_run(baseline_run)
    if baseline_summary is None:
        raise RuntimeError("blind inference baseline produced no scan_summary.json; pre-existing baseline artifacts are not allowed")
    from .cli import build_evidence

    current_evidence_path = evidence_dir / "evidence_pack.json"
    build_evidence(inference_case_path, current_evidence_path, baseline_summary_path=baseline_summary)
    artifacts["inference_evidence"] = str(current_evidence_path)
    initial_gate_path = evidence_dir / "initial_evidence_gate.json"
    initial_gate = build_evidence_gate_report(
        case_path=inference_case_path,
        out_path=initial_gate_path,
        evidence_path=current_evidence_path,
        callgraph_path=baseline_callgraph,
        baseline_summary_path=baseline_summary,
    )
    initial_diagnosis_path = evidence_dir / "initial_gap_diagnosis.json"
    initial_diagnosis = build_gap_diagnosis_report(initial_gate_path, initial_diagnosis_path)
    stages.append(
        {
            "name": "initial_diagnosis",
            "gate_status": initial_gate["gate_status"],
            "predicted_gap_type": initial_diagnosis["diagnosis"]["predicted_gap_type"],
            "next_step": initial_diagnosis["diagnosis"]["next_step"],
        }
    )

    ccec_path: Path | None = None
    post_ccec_run: dict[str, Any] | None = None
    post_ccec_diagnosis: dict[str, Any] | None = None
    next_step = initial_diagnosis["diagnosis"].get("next_step")
    if next_step in {"run_ccec", "run_ccec_first"}:
        ccec_attempts: list[dict[str, Any]] = []
        ccec_termination_reason = "initializing"
        ccec_path = ccec_dir / "candidate_edges.json"
        ccec_report = build_ccec_candidates(inference_case_path, ccec_path, evidence_path=current_evidence_path)
        if llm_config and (ccec_report.get("llm_required") or not ccec_report.get("candidate_edges")):
            ccec_path = ccec_dir / "candidate_edges.llm.json"
            ccec_report = _llm_generate_ccec(
                case=inference_case,
                gate=initial_gate,
                diagnosis=initial_diagnosis,
                out_path=ccec_path,
                config=llm_config,
            )
            stages.append(
                {
                    "name": "llm_ccec_generation",
                    "model": llm_config.model,
                    "candidate_count": len(ccec_report.get("candidate_edges", []) or []),
                }
            )
        ccec_validation_path = ccec_dir / "validation_report.json"
        ccec_validation = validate_ccec_candidates(ccec_path, ccec_validation_path)
        stages.append(
            {
                "name": "ccec_generation",
                "mode": ccec_report.get("ccec_mode"),
                "candidate_count": len(ccec_report.get("candidate_edges", [])),
                "validation_status": ccec_validation.get("status"),
            }
        )
        artifacts["ccec_candidates"] = str(ccec_path)
        artifacts["ccec_validation"] = str(ccec_validation_path)

        post_ccec_run = run_yasa_case(
            tool_dir=tool_dir,
            case_path=inference_case_path,
            out_dir=runs_dir,
            uast_sdk_path=uast_sdk_path,
            label="post-ccec",
            timeout_seconds=timeout_seconds,
            ccec_file=ccec_path,
            checker_ids=checker_ids,
            dump_cg=True,
        )
        stages.append({"name": "post_ccec_rerun", "status": post_ccec_run["status"], "result": post_ccec_run["result"]})
        artifacts["post_ccec_run"] = str(runs_dir / "post-ccec_full_cve_report.json")

        initial_feedback = build_runtime_feedback(
            post_ccec_run,
            "ccec",
            evidence=load_json(current_evidence_path),
            contract=ccec_report,
        )
        ccec_attempts.append({
            "attempt": 1,
            "contract": str(ccec_path),
            "contract_sha256": contract_fingerprint(ccec_report),
            "validation": str(ccec_validation_path),
            "validation_status": ccec_validation.get("status"),
            "run": str(runs_dir / "post-ccec_full_cve_report.json"),
            "run_status": post_ccec_run.get("status"),
            "run_result": post_ccec_run.get("result"),
            "feedback": initial_feedback,
        })
        seen_contracts = {ccec_attempts[0]["contract_sha256"]}

        for attempt in range(2, max_attempts + 1):
            if post_ccec_run.get("result") == "finding":
                ccec_termination_reason = "finding_recovered"
                break
            if not llm_config:
                ccec_termination_reason = "llm_automation_disabled"
                break
            feedback = ccec_attempts[-1]["feedback"]
            attempt_dir = out_dir / "attempts" / f"ccec-{attempt - 1}"
            feedback_path = attempt_dir / "runtime_feedback.json"
            feedback_path.parent.mkdir(parents=True, exist_ok=True)
            feedback_path.write_text(json.dumps(feedback, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            revised_path = ccec_dir / f"candidate_edges.attempt-{attempt}.json"
            ccec_report = _llm_generate_ccec(
                case=inference_case,
                gate=initial_gate,
                diagnosis=initial_diagnosis,
                out_path=revised_path,
                config=llm_config,
                previous=ccec_report,
                feedback=feedback,
            )
            validation_path = ccec_dir / f"validation.attempt-{attempt}.json"
            validation = validate_ccec_candidates(revised_path, validation_path)
            revised_sha256 = contract_fingerprint(ccec_report)
            attempt_record = {
                "attempt": attempt,
                "contract": str(revised_path),
                "contract_sha256": revised_sha256,
                "validation": str(validation_path),
                "validation_status": validation.get("status"),
                "prompt_feedback_from_attempt": attempt - 1,
                "run": None,
                "run_status": None,
                "run_result": None,
                "feedback": None,
            }
            if validation.get("status") != "accepted":
                attempt_record["decision"] = "structure_rejected"
                ccec_attempts.append(attempt_record)
                stages.append({"name": "ccec_attempt", "attempt": attempt, "status": "structure_rejected"})
                continue
            if revised_sha256 in seen_contracts:
                attempt_record["decision"] = "duplicate_contract"
                ccec_attempts.append(attempt_record)
                ccec_termination_reason = "duplicate_contract"
                stages.append({"name": "ccec_attempt", "attempt": attempt, "status": "duplicate_contract"})
                break
            seen_contracts.add(revised_sha256)
            ccec_path = revised_path
            post_ccec_run = run_yasa_case(
                tool_dir=tool_dir,
                case_path=inference_case_path,
                out_dir=runs_dir,
                uast_sdk_path=uast_sdk_path,
                label=f"post-ccec-attempt-{attempt}",
                timeout_seconds=timeout_seconds,
                ccec_file=ccec_path,
                checker_ids=checker_ids,
                dump_cg=True,
            )
            stages.append({
                "name": "ccec_attempt",
                "attempt": attempt,
                "feedback": feedback["failure_kind"],
                "status": post_ccec_run["status"],
                "result": post_ccec_run["result"],
            })
            attempt_feedback = build_runtime_feedback(
                post_ccec_run,
                "ccec",
                evidence=load_json(current_evidence_path),
                contract=ccec_report,
            )
            attempt_record.update({
                "decision": "executed",
                "run": str(runs_dir / f"post-ccec-attempt-{attempt}_full_cve_report.json"),
                "run_status": post_ccec_run.get("status"),
                "run_result": post_ccec_run.get("result"),
                "feedback": attempt_feedback,
            })
            ccec_attempts.append(attempt_record)
            artifacts[f"ccec_attempt_{attempt}"] = str(revised_path)

        if ccec_termination_reason == "initializing":
            if post_ccec_run.get("result") == "finding":
                ccec_termination_reason = "finding_recovered"
            elif len(ccec_attempts) >= max_attempts:
                ccec_termination_reason = "max_attempts_exhausted"
            else:
                ccec_termination_reason = "no_executable_revision"
        ccec_chain = build_feedback_chain_report(
            ccec_attempts,
            max_attempts=max_attempts,
            termination_reason=ccec_termination_reason,
        )
        ccec_chain_path = ccec_dir / "feedback_chain.json"
        ccec_chain_path.write_text(json.dumps(ccec_chain, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        artifacts["ccec_feedback_chain"] = str(ccec_chain_path)
        stages.append({
            "name": "ccec_feedback_chain",
            "attempts_generated": ccec_chain["attempts_generated"],
            "attempts_executed": ccec_chain["attempts_executed"],
            "success": ccec_chain["success"],
            "pass_at": ccec_chain["pass_at"],
            "termination_reason": ccec_chain["termination_reason"],
        })

        post_ccec_summary = _summary_from_run(post_ccec_run)
        post_ccec_callgraph = _callgraph_from_run(post_ccec_run)
        if post_ccec_summary is None:
            raise RuntimeError("post-CCEC inference produced no scan_summary.json; stale artifacts are not allowed")
        post_ccec_gate_path = evidence_dir / "post_ccec_evidence_gate.json"
        post_ccec_evidence_path = evidence_dir / "post_ccec_evidence_pack.json"
        build_evidence(inference_case_path, post_ccec_evidence_path, baseline_summary_path=post_ccec_summary)
        build_evidence_gate_report(
            case_path=inference_case_path,
            out_path=post_ccec_gate_path,
            evidence_path=post_ccec_evidence_path,
            callgraph_path=post_ccec_callgraph,
            baseline_summary_path=post_ccec_summary,
        )
        post_ccec_diagnosis_path = evidence_dir / "post_ccec_gap_diagnosis.json"
        post_ccec_diagnosis = build_gap_diagnosis_report(post_ccec_gate_path, post_ccec_diagnosis_path)
        stages.append(
            {
                "name": "post_ccec_rediagnosis",
                "predicted_gap_type": post_ccec_diagnosis["diagnosis"]["predicted_gap_type"],
                "next_step": post_ccec_diagnosis["diagnosis"]["next_step"],
            }
        )
        artifacts["post_ccec_diagnosis"] = str(post_ccec_diagnosis_path)

    # A case-local CTPC is a pre-authored reference repair and must never be
    # consumed during blind inference.
    ctpc_path: Path | None = None
    final_run = post_ccec_run or baseline_run
    should_try_ctpc = False
    if post_ccec_diagnosis:
        diagnosis = post_ccec_diagnosis["diagnosis"]
        should_try_ctpc = diagnosis.get("next_step") == "run_ctpc" or (
            diagnosis.get("predicted_gap_type") == "propagation_gap"
        )
    elif initial_diagnosis["diagnosis"].get("next_step") == "run_ctpc":
        should_try_ctpc = True

    if should_try_ctpc:
        if llm_config and current_evidence_path.exists():
            ctpc_dir = out_dir / "ctpc"
            ctpc_path = ctpc_dir / "ctpc.llm.json"
            ctpc_response = _llm_generate_ctpc(
                evidence_path=(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                out_path=ctpc_path,
                config=llm_config,
            )
            ctpc_response = _materialize_contract_evidence_paths(
                ctpc_response, Path(inference_case["dataset_dir"]), ctpc_path
            )
            ctpc_response = _enforce_strict_contract(ctpc_response, ctpc_path)
            stages.append(
                {
                    "name": "llm_ctpc_generation",
                    "model": llm_config.model,
                    "schema_version": ctpc_response.get("schema_version"),
                    "propagation_edges": len(ctpc_response.get("propagation_edges", []) or []),
                }
            )
            final_run = run_yasa_case(
                tool_dir=tool_dir,
                case_path=inference_case_path,
                out_dir=runs_dir,
                uast_sdk_path=uast_sdk_path,
                label="post-ccec-ctpc" if ccec_path else "post-ctpc",
                timeout_seconds=timeout_seconds,
                ctpc_file=ctpc_path,
                ccec_file=ccec_path,
                checker_ids=checker_ids,
                dump_cg=True,
            )
            stages.append(
                {
                    "name": "ctpc_rerun",
                    "ctpc_file": str(ctpc_path),
                    "status": final_run["status"],
                    "result": final_run["result"],
                }
            )
            artifacts["ctpc_file"] = str(ctpc_path)
            for attempt in range(2, max_attempts + 1):
                if final_run.get("result") == "finding":
                    break
                feedback = build_runtime_feedback(
                    final_run,
                    "ctpc",
                    evidence=load_json(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                    contract=ctpc_response,
                )
                attempt_dir = out_dir / "attempts" / f"ctpc-{attempt - 1}"
                feedback_path = attempt_dir / "runtime_feedback.json"
                feedback_path.parent.mkdir(parents=True, exist_ok=True)
                feedback_path.write_text(json.dumps(feedback, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                revised_path = ctpc_dir / f"ctpc.attempt-{attempt}.json"
                ctpc_response = _llm_generate_ctpc(
                    evidence_path=(post_ccec_evidence_path if post_ccec_run else current_evidence_path),
                    out_path=revised_path,
                    config=llm_config,
                    previous=ctpc_response,
                    feedback=feedback,
                )
                ctpc_response = _materialize_contract_evidence_paths(
                    ctpc_response, Path(inference_case["dataset_dir"]), revised_path
                )
                ctpc_response = _enforce_strict_contract(ctpc_response, revised_path)
                ctpc_path = revised_path
                final_run = run_yasa_case(
                    tool_dir=tool_dir,
                    case_path=inference_case_path,
                    out_dir=runs_dir,
                    uast_sdk_path=uast_sdk_path,
                    label=f"post-ctpc-attempt-{attempt}",
                    timeout_seconds=timeout_seconds,
                    ctpc_file=ctpc_path,
                    ccec_file=ccec_path,
                    checker_ids=checker_ids,
                    dump_cg=True,
                )
                stages.append({
                    "name": "ctpc_attempt",
                    "attempt": attempt,
                    "feedback": feedback["failure_kind"],
                    "status": final_run["status"],
                    "result": final_run["result"],
                })
                artifacts[f"ctpc_attempt_{attempt}"] = str(revised_path)
        else:
            ctpc_todo = _prepare_ctpc_synthesis(
                post_ccec_evidence_path if post_ccec_run else current_evidence_path,
                out_dir,
            )
            stages.append(
                {
                    "name": "ctpc_rerun",
                    "status": "blocked",
                    "reason": "evidence diagnosis requires CTPC synthesis, but LLM automation is disabled",
                    "ctpc_todo": ctpc_todo["todo"],
                    "ctpc_prompt": ctpc_todo["prompt"],
                }
            )
            artifacts["ctpc_synthesis_todo"] = ctpc_todo["todo"]
            if ctpc_todo["prompt"]:
                artifacts["ctpc_prompt"] = ctpc_todo["prompt"]

    final_diagnosis = (post_ccec_diagnosis or initial_diagnosis)["diagnosis"]
    attempted_repair = ccec_path is not None or ctpc_path is not None
    attempt_count = (1 if attempted_repair else 0) + sum(
        1 for stage in stages if stage.get("name") in {"ccec_attempt", "ctpc_attempt"}
    )
    pass_at = attempt_count if attempted_repair and final_run and final_run.get("result") == "finding" else None
    report = {
        "schema_version": "lapis.blind_inference.v1",
        "case_key": case_key,
        "inference_case": str(inference_case_path),
        "out_dir": str(out_dir),
        "tool_dir": str(tool_dir.resolve()),
        "uast_sdk_path": str(uast_sdk_path.resolve()),
        "stages": stages,
        "artifacts": artifacts,
        "inference_result": {
            "predicted_gap_type": initial_diagnosis["diagnosis"]["predicted_gap_type"],
            "selected_repair_order": initial_diagnosis["selected_repair_order"],
            "final_diagnosis": final_diagnosis["predicted_gap_type"],
            "final_result": final_run.get("result") if final_run else "not_run",
            "attempt_count": attempt_count,
            "pass_at": pass_at,
        },
        "oracle_accessed": False,
    }
    _write_report(report, out_dir / "end_to_end_report.json")
    return report


def run_end_to_end_cases(
    *,
    tool_dir: Path,
    cases_root: Path,
    out_dir: Path,
    uast_sdk_path: Path,
    timeout_seconds: int = 180,
    checker_ids: str = "taint_flow_python_input_inner",
    llm_config: LLMConfig | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    rows = []
    out_dir = out_dir.resolve()
    for case_path in discover_cases(cases_root):
        case = load_json(case_path)
        try:
            report = run_end_to_end_case(
                tool_dir=tool_dir,
                case_path=case_path,
                out_dir=out_dir / str(case.get("case_id")),
                uast_sdk_path=uast_sdk_path,
                timeout_seconds=timeout_seconds,
                checker_ids=checker_ids,
                llm_config=llm_config,
                max_attempts=max_attempts,
            )
            rows.append(
                {
                    "case_id": case.get("case_id"),
                    "case_key": report["case_key"],
                    "stage_count": len(report["stages"]),
                    "predicted_gap_type": report["inference_result"]["predicted_gap_type"],
                    "final_result": report["inference_result"]["final_result"],
                    "report": str(Path(report["out_dir"]) / "end_to_end_report.json"),
                }
            )
        except Exception as exc:  # pragma: no cover - suite runner should summarize external tool failures.
            rows.append(
                {
                    "case_id": case.get("case_id"),
                    "stage_count": 0,
                    "final_result": "error",
                    "error": str(exc),
                    "report": None,
                }
            )
    report = {
        "schema_version": "lapis.end_to_end_suite.v1",
        "cases_root": str(cases_root.resolve()),
        "out_dir": str(out_dir),
        "case_count": len(rows),
        "cases": rows,
    }
    _write_report(report, out_dir / "end_to_end_suite_report.json")
    return report


def render_end_to_end_markdown(report: dict[str, Any]) -> str:
    if report.get("schema_version") == "lapis.end_to_end_suite.v1":
        lines = [
            "# LAPIS End-to-End Suite Report",
            "",
            f"- Cases root: `{report['cases_root']}`",
            f"- Case count: `{report['case_count']}`",
            "",
            "| Case | Predicted gap | Final | Report |",
            "|---|---|---|---|",
        ]
        for item in report["cases"]:
            lines.append(
                f"| {item['case_id']} | {item.get('predicted_gap_type')} | "
                f"{item['final_result']} | `{item['report']}` |"
            )
        lines.append("")
        return "\n".join(lines)

    inference = report["inference_result"]
    lines = [
        "# LAPIS End-to-End Repair Report",
        "",
        f"- Blind case key: `{report['case_key']}`",
        f"- Predicted gap: `{inference['predicted_gap_type']}`",
        f"- Selected repair order: `{inference['selected_repair_order']}`",
        f"- Final result: `{inference['final_result']}`",
        "- Oracle accessed: `False`",
        "",
        "## Stages",
        "",
    ]
    for stage in report["stages"]:
        details = ", ".join(f"{key}={value}" for key, value in stage.items() if key != "name")
        lines.append(f"- `{stage['name']}`: {details}")
    lines.extend(["", "## Artifacts", ""])
    for key, value in report["artifacts"].items():
        lines.append(f"- `{key}`: `{value}`")
    lines.append("")
    return "\n".join(lines)
