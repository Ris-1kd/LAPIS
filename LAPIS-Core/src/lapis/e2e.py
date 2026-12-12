"""End-to-end orchestration for oracle-blind LAPIS repair experiments."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from .cases import discover_cases
from .ccec import build_ccec_candidates, resolve_case_runtime_paths, validate_ccec_candidates
from .diagnosis import build_gap_diagnosis_report
from .gate import build_evidence_gate_report
from .llm import LLMConfig, chat_text, extract_json_object, write_llm_artifacts
from .prompt import build_ctpc_prompt
from .prompt import build_ccec_prompt
from .yasa_runner import run_yasa_case


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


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


def _existing_ctpc(case_dir: Path) -> Path | None:
    for relative in ("ctpc/ctpc.v2.json", "ctpc/ctpc.json"):
        path = case_dir / relative
        if path.exists():
            return path
    return None


def _default_oracle(case_dir: Path) -> Path | None:
    for relative in ("oracle/final_oracle.json", "oracle/expected.json", "hidden_oracle.json"):
        path = case_dir / relative
        if path.exists():
            return path
    return None


def _prepare_ctpc_synthesis(case_dir: Path, out_dir: Path) -> dict[str, Any]:
    evidence_path = case_dir / "evidence" / "evidence_pack.json"
    ctpc_dir = out_dir / "ctpc"
    ctpc_dir.mkdir(parents=True, exist_ok=True)
    todo_path = ctpc_dir / "ctpc_synthesis_todo.json"
    prompt_path = ctpc_dir / "ctpc_prompt.md"
    todo = {
        "schema_version": "lapis.ctpc_synthesis_todo.v1",
        "status": "awaiting_ctpc_contract",
        "evidence_pack": str(evidence_path) if evidence_path.exists() else None,
        "expected_outputs": ["ctpc/ctpc.v2.json", "ctpc/ctpc.json"],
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
) -> dict[str, Any]:
    prompt_text = build_ccec_prompt(case, gate, diagnosis, oracle_safe=True)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.with_suffix(".prompt.txt").write_text(prompt_text, encoding="utf-8")
    raw_text = chat_text(prompt_text, config)
    response = extract_json_object(raw_text)
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _llm_generate_ctpc(
    *,
    evidence_path: Path,
    out_path: Path,
    config: LLMConfig,
) -> dict[str, Any]:
    evidence = load_json(evidence_path)
    prompt_text = build_ctpc_prompt(evidence)
    raw_text = chat_text(prompt_text, config)
    response = extract_json_object(raw_text)
    write_llm_artifacts(out_path, response, raw_text)
    return response


def _evaluate_final(
    case: dict[str, Any],
    final_run: dict[str, Any] | None,
    oracle_path: Path | None,
) -> dict[str, Any]:
    result = final_run.get("result") if final_run else "not_run"
    reported = result == "finding"
    oracle = load_json(oracle_path) if oracle_path and oracle_path.exists() else None
    if oracle:
        expected = (
            oracle.get("expected_result")
            or oracle.get("expected")
            or ("finding" if oracle.get("should_report") is True else None)
            or ("no_finding" if oracle.get("should_report") is False else None)
        )
        matched = expected == result if expected in {"finding", "no_finding"} else None
        status = "matched_oracle" if matched else "mismatched_oracle" if matched is False else "oracle_uninterpretable"
    else:
        expected = None
        matched = None
        status = "reported_without_oracle" if reported else "not_reported_without_oracle"
    return {
        "case_id": case.get("case_id"),
        "declared_case_group": case.get("gap_type"),
        "final_result": result,
        "accepted_by_final_finding": reported,
        "oracle_path": str(oracle_path) if oracle_path else None,
        "oracle_expected_result": expected,
        "oracle_matched": matched,
        "status": status,
        "oracle_note": (
            "Hidden oracle is read only in this final evaluation block. It is not "
            "passed to gate, diagnosis, CCEC, CTPC, or rerun stages."
        ),
    }


def _write_report(report: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_path.with_suffix(".md").write_text(render_end_to_end_markdown(report), encoding="utf-8")


def _classify_runtime_edges(
    previous: dict[str, Any], diagnostic_path: Path
) -> tuple[list[dict[str, Any]], dict[str, str], list[str]]:
    """Keep consumed and unresolved edges; remove only explicit consumer rejections.

    A valid first edge in a multi-gap chain may not be observed until a later
    edge is added. Treating absence of a diagnostic as rejection makes those
    repairs impossible, so pending is a first-class state.
    """

    edges = [edge for edge in previous.get("candidate_edges", []) if isinstance(edge, dict)]
    states = {str(edge.get("edge_id")): "pending" for edge in edges if edge.get("edge_id")}
    rejection_reasons: set[str] = set()
    if diagnostic_path.exists():
        with diagnostic_path.open(encoding="utf-8") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                edge_id = str((row.get("edge") or {}).get("edge_id") or "")
                if not edge_id or edge_id not in states:
                    continue
                if row.get("matched"):
                    states[edge_id] = "consumed"
                elif states[edge_id] != "consumed" and row.get("reason"):
                    reason = str(row["reason"])
                    if reason.startswith("guard unknown") or reason.startswith("kill condition unknown"):
                        states[edge_id] = "guard_unknown"
                    elif reason.startswith("guard false") or reason.startswith("kill condition matched"):
                        states[edge_id] = "guard_failed"
                    elif reason == "target not materialized":
                        states[edge_id] = "target_not_materialized"
                    else:
                        states[edge_id] = "rejected"
                    rejection_reasons.add(f"{edge_id}: {reason}")
    retained = [edge for edge in edges if states.get(str(edge.get("edge_id"))) in {"pending", "consumed"}]
    return retained, states, sorted(rejection_reasons)


def run_end_to_end_case(
    *,
    tool_dir: Path,
    case_path: Path,
    out_dir: Path,
    uast_sdk_path: Path,
    timeout_seconds: int = 180,
    checker_ids: str | None = None,
    oracle_path: Path | None = None,
    llm_config: LLMConfig | None = None,
    max_ccec_rounds: int = 1,
) -> dict[str, Any]:
    """Run baseline -> CCEC -> post-CCEC rediagnosis -> optional CTPC -> final evaluation."""

    if type(max_ccec_rounds) is not int or not 1 <= max_ccec_rounds <= 3:
        raise ValueError("max_ccec_rounds must be in [1, 3]")
    case_path = case_path.resolve()
    case_dir = case_path.parent
    case = resolve_case_runtime_paths(load_json(case_path), case_path)
    out_dir = out_dir.resolve()
    evidence_dir = out_dir / "evidence"
    ccec_dir = out_dir / "ccec"
    runs_dir = out_dir / "runs"

    stages: list[dict[str, Any]] = []
    artifacts: dict[str, Any] = {}

    baseline_run = run_yasa_case(
        tool_dir=tool_dir,
        case_path=case_path,
        out_dir=runs_dir,
        uast_sdk_path=uast_sdk_path,
        label="baseline",
        timeout_seconds=timeout_seconds,
        checker_ids=checker_ids,
        dump_cg=True,
    )
    stages.append({"name": "baseline_rerun", "status": baseline_run["status"], "result": baseline_run["result"]})
    artifacts["baseline_run"] = str(runs_dir / "baseline_full_cve_report.json")
    if baseline_run.get("result") == "error":
        report = {
            "schema_version": "lapis.end_to_end_repair.v1", "case_id": case.get("case_id"),
            "case": str(case_path), "out_dir": str(out_dir), "tool_dir": str(tool_dir.resolve()),
            "uast_sdk_path": str(uast_sdk_path.resolve()), "declared_case_group": case.get("gap_type"),
            "declared_repair_branch": case.get("repair_branch"), "stages": stages, "artifacts": artifacts,
            "evaluation": _evaluate_final(case, baseline_run, oracle_path or _default_oracle(case_dir)),
            "repair_status": "blocked", "stop_reason": "yasa_engine_error",
        }
        _write_report(report, out_dir / "end_to_end_report.json")
        return report

    baseline_summary = _summary_from_run(baseline_run)
    baseline_callgraph = _callgraph_from_run(baseline_run)
    initial_gate_path = evidence_dir / "initial_evidence_gate.json"
    initial_gate = build_evidence_gate_report(
        case_path=case_path,
        out_path=initial_gate_path,
        evidence_path=case_dir / "evidence" / "evidence_pack.json",
        callgraph_path=baseline_callgraph,
        baseline_summary_path=baseline_summary,
    )
    initial_diagnosis_path = evidence_dir / "initial_gap_diagnosis.json"
    initial_diagnosis = build_gap_diagnosis_report(initial_gate_path, initial_diagnosis_path)
    stages.append(
        {
            "name": "initial_diagnosis",
            "gate_status": initial_gate["gate_status"],
            "gap_type": initial_diagnosis["diagnosis"]["gap_type"],
            "next_step": initial_diagnosis["diagnosis"]["next_step"],
        }
    )

    ccec_path: Path | None = None
    post_ccec_run: dict[str, Any] | None = None
    post_ccec_diagnosis: dict[str, Any] | None = None
    next_step = initial_diagnosis["diagnosis"].get("next_step")
    if next_step in {"run_ccec", "run_ccec_first"}:
        ccec_path = ccec_dir / "candidate_edges.json"
        ccec_report = build_ccec_candidates(case_path, ccec_path)
        if llm_config and (ccec_report.get("llm_required") or not ccec_report.get("candidate_edges")):
            ccec_path = ccec_dir / "candidate_edges.llm.json"
            ccec_report = _llm_generate_ccec(
                case=case,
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
        contract_round = 1
        # A rejected model contract is actionable feedback, not a terminal
        # analysis result.  Retry within the same global round budget without
        # exposing the benchmark oracle or executing an invalid contract.
        while ccec_validation.get("status") != "accepted" and llm_config and contract_round < max_ccec_rounds:
            contract_round += 1
            rejected = [item for item in ccec_validation.get("edge_results", []) if not item.get("passed")]
            correction_diagnosis = deepcopy(initial_diagnosis)
            correction_diagnosis["diagnosis"]["repair_feedback"] = {
                "round": contract_round,
                "previous_result": "ccec_validation_rejected",
                "validation_errors": rejected,
                "instruction": (
                    "Replace invalid edges with predicates observable at their exact boundary. "
                    "Do not repeat placeholder or unobservable predicates. If several targets "
                    "share a boundary, make them provably mutually exclusive or return an "
                    "evidence-supported strict subset."
                ),
            }
            correction_dir = ccec_dir / f"round-{contract_round}"
            ccec_path = correction_dir / "candidate_edges.llm.json"
            ccec_report = _llm_generate_ccec(
                case=case, gate=initial_gate, diagnosis=correction_diagnosis,
                out_path=ccec_path, config=llm_config,
            )
            ccec_validation_path = correction_dir / "validation.json"
            ccec_validation = validate_ccec_candidates(ccec_path, ccec_validation_path)
            stages.append({
                "name": "llm_ccec_validation_correction", "round": contract_round,
                "validation_status": ccec_validation.get("status"), "response": str(ccec_path),
            })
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

        if ccec_validation.get("status") != "accepted":
            stages.append({"name": "post_ccec_rerun", "status": "blocked", "reason": "ccec_validation_rejected"})
            report = {
                "schema_version": "lapis.end_to_end_repair.v1", "case_id": case.get("case_id"),
                "case": str(case_path), "out_dir": str(out_dir),
                "tool_dir": str(tool_dir.resolve()), "uast_sdk_path": str(uast_sdk_path.resolve()),
                "declared_case_group": case.get("gap_type"), "declared_repair_branch": case.get("repair_branch"),
                "stages": stages, "artifacts": artifacts,
                "evaluation": _evaluate_final(case, baseline_run, oracle_path or _default_oracle(case_dir)),
                "repair_status": "blocked", "stop_reason": "ccec_validation_rejected",
            }
            _write_report(report, out_dir / "end_to_end_report.json")
            return report

        post_ccec_run = run_yasa_case(
            tool_dir=tool_dir,
            case_path=case_path,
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
        if post_ccec_run.get("result") == "error":
            report = {
                "schema_version": "lapis.end_to_end_repair.v1", "case_id": case.get("case_id"),
                "case": str(case_path), "out_dir": str(out_dir), "tool_dir": str(tool_dir.resolve()),
                "uast_sdk_path": str(uast_sdk_path.resolve()), "declared_case_group": case.get("gap_type"),
                "declared_repair_branch": case.get("repair_branch"), "stages": stages, "artifacts": artifacts,
                "evaluation": _evaluate_final(case, post_ccec_run, oracle_path or _default_oracle(case_dir)),
                "repair_status": "blocked", "stop_reason": "yasa_engine_error",
            }
            _write_report(report, out_dir / "end_to_end_report.json")
            return report

        post_ccec_summary = _summary_from_run(post_ccec_run)
        post_ccec_callgraph = _callgraph_from_run(post_ccec_run)
        post_ccec_gate_path = evidence_dir / "post_ccec_evidence_gate.json"
        build_evidence_gate_report(
            case_path=case_path,
            out_path=post_ccec_gate_path,
            evidence_path=case_dir / "evidence" / "evidence_pack.json",
            callgraph_path=post_ccec_callgraph,
            baseline_summary_path=post_ccec_summary,
        )
        post_ccec_diagnosis_path = evidence_dir / "post_ccec_gap_diagnosis.json"
        post_ccec_diagnosis = build_gap_diagnosis_report(post_ccec_gate_path, post_ccec_diagnosis_path)
        stages.append(
            {
                "name": "post_ccec_rediagnosis",
                "gap_type": post_ccec_diagnosis["diagnosis"]["gap_type"],
                "next_step": post_ccec_diagnosis["diagnosis"]["next_step"],
            }
        )
        artifacts["post_ccec_diagnosis"] = str(post_ccec_diagnosis_path)

    # Opt-in bounded retries. Only runtime evidence is fed back; the oracle is
    # read by final evaluation after every model response has been frozen.
    for round_index in range((contract_round if ccec_path else 1) + 1, max_ccec_rounds + 1):
        if not llm_config or not post_ccec_run or not post_ccec_diagnosis:
            break
        if post_ccec_run.get("result") != "no_finding":
            break
        if post_ccec_diagnosis["diagnosis"].get("next_step") not in {"run_ccec", "run_ccec_first"}:
            break
        runtime_dir = Path(post_ccec_run["report_dir"])
        diagnostic_path = runtime_dir / "lapis-ccec-materialized-diagnostics.jsonl"
        previous = load_json(ccec_path)
        retained, edge_states, rejection_reasons = _classify_runtime_edges(previous, diagnostic_path)
        consumed_ids = {edge_id for edge_id, state in edge_states.items() if state == "consumed"}
        current_gate = load_json(post_ccec_gate_path)
        round_case = deepcopy(case)
        # Increase exposure from the existing independently derived evidence.
        round_case["ccec_evidence_limits"] = {
            "calls": 10 * round_index, "functions": 20 * round_index,
            "candidates": 5 * round_index, "definitions": 2 * round_index,
        }
        round_diagnosis = deepcopy(post_ccec_diagnosis)
        round_diagnosis["diagnosis"]["repair_feedback"] = {
            "round": round_index, "previous_result": post_ccec_run.get("result"),
            "consumed_edge_ids": sorted(consumed_ids), "consumer_rejections": sorted(rejection_reasons),
            "edge_states": edge_states,
            "retained_edges": retained,
        }
        round_dir = ccec_dir / f"round-{round_index}"
        response_path = round_dir / "candidate_edges.llm.json"
        response = _llm_generate_ccec(case=round_case, gate=current_gate, diagnosis=round_diagnosis,
                                      out_path=response_path, config=llm_config)
        validation_path = round_dir / "validation.json"
        validation = validate_ccec_candidates(response_path, validation_path)
        stages.append({"name": "llm_ccec_iteration", "round": round_index,
                       "validation_status": validation["status"], "response": str(response_path)})
        if validation["status"] != "accepted":
            break
        # Preserve frozen responses. A separate cumulative contract records the
        # exact set tested; retain consumed and still-pending edges. Only an
        # explicit consumer rejection removes an earlier hypothesis.
        merged = deepcopy(response)
        merged_edges = deepcopy(retained)
        for index, edge in enumerate(response.get("candidate_edges", [])):
            copied = deepcopy(edge)
            if any({k: v for k, v in old.items() if k != "edge_id"} ==
                   {k: v for k, v in copied.items() if k != "edge_id"} for old in merged_edges):
                continue
            copied["edge_id"] = f"round-{round_index}-{index}-{edge['edge_id']}"
            merged_edges.append(copied)
        merged["candidate_edges"] = merged_edges
        def semantic_edges(payload: dict[str, Any]) -> set[str]:
            return {json.dumps({k: v for k, v in e.items() if k not in {"edge_id", "confidence"}}, sort_keys=True)
                    for e in payload.get("candidate_edges", [])}
        if semantic_edges(merged) == semantic_edges(previous):
            stages.append({"name": "ccec_iteration_stop", "reason": "unchanged_contract", "round": round_index})
            break
        cumulative_path = round_dir / "candidate_edges.cumulative.json"
        cumulative_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if validate_ccec_candidates(cumulative_path, round_dir / "cumulative_validation.json")["status"] != "accepted":
            break
        ccec_path = cumulative_path
        label = f"post-ccec-round-{round_index}"
        post_ccec_run = run_yasa_case(tool_dir=tool_dir, case_path=case_path, out_dir=runs_dir,
                                     uast_sdk_path=uast_sdk_path, label=label, timeout_seconds=timeout_seconds,
                                     ccec_file=ccec_path, checker_ids=checker_ids, dump_cg=True)
        stages.append({"name": "post_ccec_rerun", "round": round_index, "result": post_ccec_run["result"]})
        artifacts[f"round_{round_index}_ccec"] = str(ccec_path)
        artifacts[f"round_{round_index}_run"] = str(runs_dir / f"{label}_full_cve_report.json")
        if not _summary_from_run(post_ccec_run):
            break
        post_ccec_gate_path = evidence_dir / f"round-{round_index}_evidence_gate.json"
        build_evidence_gate_report(case_path=case_path, out_path=post_ccec_gate_path,
            evidence_path=case_dir / "evidence" / "evidence_pack.json",
            callgraph_path=_callgraph_from_run(post_ccec_run), baseline_summary_path=_summary_from_run(post_ccec_run))
        post_ccec_diagnosis = build_gap_diagnosis_report(post_ccec_gate_path,
            evidence_dir / f"round-{round_index}_gap_diagnosis.json")

    ctpc_path = _existing_ctpc(case_dir)
    final_run = post_ccec_run or baseline_run
    should_try_ctpc = False
    if post_ccec_diagnosis:
        diagnosis = post_ccec_diagnosis["diagnosis"]
        should_try_ctpc = diagnosis.get("next_step") == "run_ctpc" or (
            diagnosis.get("gap_type") == "propagation_gap"
        )
    elif initial_diagnosis["diagnosis"].get("next_step") == "run_ctpc":
        should_try_ctpc = True

    if should_try_ctpc:
        if ctpc_path:
            final_run = run_yasa_case(
                tool_dir=tool_dir,
                case_path=case_path,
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
        elif llm_config and (case_dir / "evidence" / "evidence_pack.json").exists():
            ctpc_dir = out_dir / "ctpc"
            ctpc_path = ctpc_dir / "ctpc.llm.json"
            ctpc_response = _llm_generate_ctpc(
                evidence_path=case_dir / "evidence" / "evidence_pack.json",
                out_path=ctpc_path,
                config=llm_config,
            )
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
                case_path=case_path,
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
        else:
            ctpc_todo = _prepare_ctpc_synthesis(case_dir, out_dir)
            stages.append(
                {
                    "name": "ctpc_rerun",
                    "status": "blocked",
                    "reason": "post-CCEC diagnosis requires CTPC, but no ctpc/ctpc.v2.json or ctpc/ctpc.json exists",
                    "ctpc_todo": ctpc_todo["todo"],
                    "ctpc_prompt": ctpc_todo["prompt"],
                }
            )
            artifacts["ctpc_synthesis_todo"] = ctpc_todo["todo"]
            if ctpc_todo["prompt"]:
                artifacts["ctpc_prompt"] = ctpc_todo["prompt"]

    evaluation = _evaluate_final(case, final_run, oracle_path or _default_oracle(case_dir))
    report = {
        "schema_version": "lapis.end_to_end_repair.v1",
        "case_id": case.get("case_id"),
        "case": str(case_path),
        "out_dir": str(out_dir),
        "tool_dir": str(tool_dir.resolve()),
        "uast_sdk_path": str(uast_sdk_path.resolve()),
        "declared_case_group": case.get("gap_type"),
        "declared_repair_branch": case.get("repair_branch"),
        "stages": stages,
        "artifacts": artifacts,
        "evaluation": evaluation,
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
    checker_ids: str | None = None,
    oracle_root: Path | None = None,
    llm_config: LLMConfig | None = None,
) -> dict[str, Any]:
    rows = []
    out_dir = out_dir.resolve()
    for case_path in discover_cases(cases_root):
        case = load_json(case_path)
        oracle_path = None
        if oracle_root:
            candidate = oracle_root / f"{case.get('case_id')}.json"
            oracle_path = candidate if candidate.exists() else None
        try:
            report = run_end_to_end_case(
                tool_dir=tool_dir,
                case_path=case_path,
                out_dir=out_dir / str(case.get("case_id")),
                uast_sdk_path=uast_sdk_path,
                timeout_seconds=timeout_seconds,
                checker_ids=checker_ids,
                oracle_path=oracle_path,
                llm_config=llm_config,
            )
            rows.append(
                {
                    "case_id": report["case_id"],
                    "declared_case_group": report["declared_case_group"],
                    "stage_count": len(report["stages"]),
                    "final_result": report["evaluation"]["final_result"],
                    "evaluation_status": report["evaluation"]["status"],
                    "report": str(Path(report["out_dir"]) / "end_to_end_report.json"),
                }
            )
        except Exception as exc:  # pragma: no cover - suite runner should summarize external tool failures.
            rows.append(
                {
                    "case_id": case.get("case_id"),
                    "declared_case_group": case.get("gap_type"),
                    "stage_count": 0,
                    "final_result": "error",
                    "evaluation_status": "runner_error",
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
            "| Case | Group | Final | Evaluation | Report |",
            "|---|---|---|---|---|",
        ]
        for item in report["cases"]:
            lines.append(
                f"| {item['case_id']} | {item['declared_case_group']} | "
                f"{item['final_result']} | {item['evaluation_status']} | `{item['report']}` |"
            )
        lines.append("")
        return "\n".join(lines)

    evaluation = report["evaluation"]
    lines = [
        "# LAPIS End-to-End Repair Report",
        "",
        f"- Case: `{report['case_id']}`",
        f"- Declared group: `{report['declared_case_group']}`",
        f"- Final result: `{evaluation['final_result']}`",
        f"- Evaluation: `{evaluation['status']}`",
        f"- Oracle: `{evaluation['oracle_path']}`",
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
