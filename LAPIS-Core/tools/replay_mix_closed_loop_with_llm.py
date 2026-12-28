#!/usr/bin/env python3
"""Freshly rerun the four frozen MIX cases with saved contract seeds.

Contracts and previously accepted reviews are loaded from the checked-in
replay bundle. If current evidence no longer matches a saved review, the E2E
runner asks the configured LLM to review the seeded contract against the new
evidence. Every run writes to a new output directory and reports its closure
gate; this script never overwrites the archived evidence.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from verify_closed_loop_replay import _case_input_fingerprint, main as verify_bundle


ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "LAPIS-Experiments/reports/mix-closed-loop-four-replay-2026-12-27"
ARCHIVES = BUNDLE / "archives"


CASES: tuple[dict[str, Any], ...] = (
    {
        "case_id": "cve-2025-55156-pyload",
        "portable_name": "pyload",
        "archive": ARCHIVES / "full-loop/cve-2025-55156-pyload",
        "ccec_contract": "ccec/candidate_edges.json",
        "ccec_review": "ccec/llm_b_review.json",
        "ccec_evidence": "evidence/evidence_pack.json",
        "ctpc_contract": "ctpc/ctpc.llm.json",
        "ctpc_review": "ctpc/llm_b_review.json",
        "ctpc_evidence": "evidence/post_ccec_evidence_pack.json",
        "runtime_probe": True,
        "runtime_sink_argument_index": 0,
    },
    {
        "case_id": "cve-2026-24486-python-multipart",
        "portable_name": "python-multipart",
        "archive": ARCHIVES / "full-loop/cve-2026-24486-python-multipart",
        "ccec_contract": "ccec/candidate_edges.attempt-2.json",
        "ccec_review": "ccec/llm_b_review.attempt-2.json",
        "ccec_evidence": "evidence/evidence_pack.json",
        "ctpc_contract": "ctpc/ctpc.llm.json",
        "ctpc_review": "ctpc/llm_b_review.json",
        "ctpc_evidence": "evidence/post_ccec_evidence_pack.json",
        "runtime_probe": True,
    },
    {
        "case_id": "cve-2025-54412-skops",
        "portable_name": "skops",
        "archive": ARCHIVES / "skops-full-loop",
        "ccec_contract": "ccec/candidate_edges.llm-supported-subset.json",
        "ccec_review": "ccec/llm_b_review.supported-subset.json",
        "ccec_evidence": "evidence/evidence_pack.json",
        "ctpc_contract": "ctpc/ctpc.llm.json",
        "ctpc_review": "ctpc/llm_b_review.json",
        "ctpc_evidence": "evidence/post_ccec_evidence_pack.json",
        "runtime_probe": True,
    },
    {
        "case_id": "cve-2024-9774-python-sql",
        "portable_name": "python-sql",
        "archive": ARCHIVES / "mix-pr12-27/cve-2024-9774-python-sql",
        "ccec_contract": "ccec/candidate_edges.llm.json",
        "ccec_review": "ccec/llm_b_review.json",
        "ccec_evidence": "evidence/evidence_pack.json",
        "ctpc_contract": "ctpc/ctpc.attempt-7.json",
        "ctpc_review": "ctpc/llm_b_review.attempt-7.json",
        "ctpc_evidence": "evidence/post-ccec-2/evidence_pack.json",
        "runtime_probe": True,
    },
)


def _run_case(
    case: dict[str, Any], record: dict[str, Any], out_root: Path,
    tool_dir: Path, sdk_path: Path, timeout: int,
    *, frozen: bool, model: str, provider: str, base_url: str | None,
    freeze_success: bool,
) -> bool:
    case_path = BUNDLE / "cases" / str(case["portable_name"]) / "inputs/case.inference.json"
    archive = (BUNDLE / str(record["archive"])).resolve()
    seeds = record.get("stage_seeds") or {}
    required_seeds = (
        "ccec_contract", "ccec_review", "ccec_evidence",
        "ctpc_contract", "ctpc_review", "ctpc_evidence",
    )
    missing = [key for key in required_seeds
               if not isinstance(seeds.get(key), str) or not (archive / seeds[key]).is_file()]
    if missing:
        print(f"FROZEN_SEEDS_INCOMPLETE {case['case_id']} missing={','.join(missing)}", flush=True)
        return False
    output = out_root / str(case["case_id"])
    command = [
        sys.executable,
        "-m",
        "lapis",
        "run-end-to-end-case",
        "--tool-dir",
        str(tool_dir),
        "--case",
        str(case_path),
        "--out-dir",
        str(output),
        "--uast-sdk-path",
        str(sdk_path),
        "--timeout-seconds",
        str(timeout),
        "--ccec-seed-contract",
        str(archive / seeds["ccec_contract"]),
        "--ccec-review-seed",
        str(archive / seeds["ccec_review"]),
        "--ccec-review-seed-evidence",
        str(archive / seeds["ccec_evidence"]),
        "--ctpc-seed-contract",
        str(archive / seeds["ctpc_contract"]),
        "--ctpc-review-seed",
        str(archive / seeds["ctpc_review"]),
        "--ctpc-review-seed-evidence",
        str(archive / seeds["ctpc_evidence"]),
    ]
    if record.get("runtime_probe"):
        command.append("--runtime-probe")
    if record.get("runtime_probe_sink_argument_index") is not None:
        command.extend([
            "--runtime-probe-sink-argument-index",
            str(record["runtime_probe_sink_argument_index"]),
        ])
    if frozen:
        command.append("--frozen-review-replay")
    else:
        command.extend(["--llm-auto", "--model", model])
        if base_url:
            command.extend(["--base-url", base_url])

    print(f"\n=== {case['case_id']} ===", flush=True)
    completed = subprocess.run(command, cwd=ROOT, check=False)
    report_path = output / "end_to_end_report.json"
    if completed.returncode != 0 or not report_path.is_file():
        print(f"REPLAY_ERROR {case['case_id']} exit={completed.returncode}", flush=True)
        return False

    report = json.loads(report_path.read_text(encoding="utf-8"))
    closure = report.get("closure_validation") or {}
    accepted = closure.get("accepted") is True
    failures = closure.get("failures") or []
    print(
        f"REPLAY_RESULT {case['case_id']} final={report.get('inference_result', {}).get('final_result')} "
        f"closure_accepted={str(accepted).lower()} failures={','.join(failures) or 'none'}",
        flush=True,
    )
    if accepted and freeze_success:
        freeze_command = [
            sys.executable,
            str(ROOT / "LAPIS-Core/tools/freeze_mix_closed_loop_run.py"),
            "--case-id", str(case["case_id"]),
            "--llm-provider", provider,
            "--llm-model", model,
            "--run-dir", str(output),
        ]
        frozen_run = subprocess.run(freeze_command, cwd=ROOT, check=False)
        if frozen_run.returncode != 0:
            print(f"FREEZE_ERROR {case['case_id']} exit={frozen_run.returncode}", flush=True)
            return False
    return accepted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool-dir", type=Path, default=ROOT / "LAPIS-Tool")
    parser.add_argument("--uast-sdk-path", type=Path, required=True)
    parser.add_argument("--out-root", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--llm-provider", default="deepseek")
    parser.add_argument("--llm-model", default="deepseek-chat")
    parser.add_argument("--no-freeze-successes", action="store_true",
                        help="Do not append closure-accepted fresh runs to the frozen replay store")
    parser.add_argument("--base-url", default=None,
                        help="Optional OpenAI-compatible endpoint override for fresh model reviews")
    parser.add_argument(
        "--frozen-review-replay",
        action="store_true",
        help="Replay saved accepted LLM reviews against fresh YASA runs; no LLM request is made",
    )
    parser.add_argument(
        "--case-id",
        action="append",
        choices=[str(case["case_id"]) for case in CASES],
        help="Run only this case (repeat the option to select several; default is all four)",
    )
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    tool_dir = args.tool_dir.resolve()
    sdk_path = args.uast_sdk_path.resolve()
    out_root = args.out_root.resolve()
    if not tool_dir.is_dir():
        parser.error(f"YASA tool directory does not exist: {tool_dir}")
    if not sdk_path.is_file():
        parser.error(f"UAST SDK does not exist: {sdk_path}")
    out_root.mkdir(parents=True, exist_ok=True)

    selected = set(args.case_id or [])
    cases = [case for case in CASES if not selected or case["case_id"] in selected]
    if verify_bundle() != 0:
        return 2
    manifest = json.loads((BUNDLE / "manifest.json").read_text(encoding="utf-8"))
    selected_records: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for case in cases:
        entry = next(item for item in manifest["cases"] if item.get("case_id") == case["case_id"])
        fingerprint = _case_input_fingerprint(entry)
        record = next((item for item in reversed(entry.get("successful_runs", []))
                       if item.get("accepted") is True
                       and item.get("llm_provider") == args.llm_provider
                       and item.get("llm_model") == args.llm_model
                       and item.get("input_fingerprint") == fingerprint), None)
        if record is None:
            print(
                f"NO_ACCEPTED_SEED {case['case_id']} provider={args.llm_provider} model={args.llm_model}",
                file=sys.stderr,
            )
            return 2
        selected_records.append((case, record))

    results = [
        _run_case(case, record, out_root, tool_dir, sdk_path, args.timeout_seconds,
                  frozen=args.frozen_review_replay, model=args.llm_model,
                  provider=args.llm_provider, base_url=args.base_url,
                  freeze_success=not args.no_freeze_successes)
        for case, record in selected_records
    ]
    accepted = sum(results)
    print(f"\nFresh MIX replays accepted: {accepted}/{len(cases)}", flush=True)
    print(f"Reports: {out_root}", flush=True)
    return 0 if accepted == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
