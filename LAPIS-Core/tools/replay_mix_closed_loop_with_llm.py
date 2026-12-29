#!/usr/bin/env python3
"""Freshly rerun every frozen MIX case in the replay bundle.

The manifest supplies the portable case, accepted CCEC/CTPC contracts and
reviews, and any accepted runtime probe seed. In frozen review mode this
script reruns YASA and the closure/trace gates without calling an LLM.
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


def _run_case(
    case: dict[str, Any],
    record: dict[str, Any],
    out_root: Path,
    tool_dir: Path,
    sdk_path: Path,
    timeout: int,
    *,
    frozen: bool,
    model: str,
    provider: str,
    base_url: str | None,
    freeze_success: bool,
) -> bool:
    case_path = BUNDLE / str(case["portable_case"])
    archive = (BUNDLE / str(record["archive"])).resolve()
    seeds = record.get("stage_seeds") or {}
    required_seeds = ["ccec_contract", "ccec_review", "ccec_evidence"]
    ctpc_required = record.get("ctpc_required", bool(seeds.get("ctpc_contract")))
    if ctpc_required:
        required_seeds.extend(("ctpc_contract", "ctpc_review", "ctpc_evidence"))
    missing = [
        key
        for key in required_seeds
        if not isinstance(seeds.get(key), str) or not (archive / seeds[key]).is_file()
    ]
    if missing:
        print(
            f"FROZEN_SEEDS_INCOMPLETE {case['case_id']} missing={','.join(missing)}",
            flush=True,
        )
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
    ]
    if ctpc_required:
        command.extend([
            "--ctpc-seed-contract",
            str(archive / seeds["ctpc_contract"]),
            "--ctpc-review-seed",
            str(archive / seeds["ctpc_review"]),
            "--ctpc-review-seed-evidence",
            str(archive / seeds["ctpc_evidence"]),
        ])
    probe_seed = record.get("runtime_probe_seed")
    if not (isinstance(probe_seed, str) and probe_seed) and record.get("runtime_probe"):
        # Older manifests mark that a probe was used but omit its path. The
        # accepted seed is still part of the full-loop archive; prefer it so
        # replay does not silently re-execute a Python 3.8-incompatible probe.
        for relative in (
            "evidence/runtime_path_probe.seed.json",
            "evidence/runtime_path_probe.json",
            "evidence/runtime_path_probe.pre-ccec.json",
        ):
            candidate = archive / relative
            if not candidate.is_file():
                continue
            try:
                saved_probe = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(saved_probe, dict) and (
                saved_probe.get("schema_version") == "lapis.runtime_identity_probe.v1"
                and saved_probe.get("status") == "accepted"
                and saved_probe.get("accepted") is True
            ):
                probe_seed = relative
                print(
                    f"RUNTIME_PROBE_SEED_DISCOVERED {case['case_id']} path={relative}",
                    flush=True,
                )
                break
    if isinstance(probe_seed, str) and probe_seed:
        seed_path = archive / probe_seed
        if not seed_path.is_file():
            print(f"RUNTIME_PROBE_SEED_MISSING {case['case_id']} path={seed_path}", flush=True)
            return False
        command.extend(["--runtime-probe-seed", str(seed_path)])
    elif record.get("runtime_probe"):
        command.append("--runtime-probe")

    sink_index = record.get("runtime_probe_sink_argument_index")
    if sink_index is not None:
        command.extend(["--runtime-probe-sink-argument-index", str(sink_index)])
    if record.get("replay_prepared_ctpc") is True:
        command.append("--replay-prepared-ctpc")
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
    accepted = closure.get("accepted") is True and closure.get("failures") == []
    failures = closure.get("failures") or []
    print(
        f"REPLAY_RESULT {case['case_id']} "
        f"final={report.get('inference_result', {}).get('final_result')} "
        f"closure_accepted={str(accepted).lower()} "
        f"failures={','.join(failures) or 'none'}",
        flush=True,
    )
    if accepted and freeze_success:
        freeze_command = [
            sys.executable,
            str(ROOT / "LAPIS-Core/tools/freeze_mix_closed_loop_run.py"),
            "--case-id",
            str(case["case_id"]),
            "--llm-provider",
            provider,
            "--llm-model",
            model,
            "--run-dir",
            str(output),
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
    parser.add_argument("--timeout-seconds", type=int, default=300)
    parser.add_argument("--llm-provider", default="deepseek")
    parser.add_argument("--llm-model", default="deepseek-chat")
    parser.add_argument(
        "--no-freeze-successes",
        action="store_true",
        help="Keep fresh outputs separate from the frozen replay store",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional OpenAI-compatible endpoint override for fresh model reviews",
    )
    parser.add_argument(
        "--frozen-review-replay",
        action="store_true",
        help="Replay saved accepted reviews against fresh YASA runs without LLM requests",
    )
    parser.add_argument(
        "--case-id",
        action="append",
        help="Run one manifest case; repeat this option to select multiple cases",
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

    if verify_bundle() != 0:
        return 2
    manifest_path = BUNDLE / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    all_cases = manifest.get("cases") or []
    available_ids = {str(case.get("case_id")) for case in all_cases}
    requested_ids = set(args.case_id or [])
    unknown_ids = requested_ids - available_ids
    if unknown_ids:
        parser.error(f"unknown case id(s): {', '.join(sorted(unknown_ids))}")
    cases = [
        case for case in all_cases
        if not requested_ids or str(case.get("case_id")) in requested_ids
    ]

    selected_records: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for case in cases:
        fingerprint = _case_input_fingerprint(case)
        record = next(
            (
                item
                for item in reversed(case.get("successful_runs", []))
                if item.get("accepted") is True
                and item.get("llm_provider") == args.llm_provider
                and item.get("llm_model") == args.llm_model
                and item.get("input_fingerprint") == fingerprint
            ),
            None,
        )
        if record is None:
            print(
                f"NO_ACCEPTED_SEED {case['case_id']} "
                f"provider={args.llm_provider} model={args.llm_model}",
                file=sys.stderr,
            )
            return 2
        selected_records.append((case, record))

    results = [
        _run_case(
            case,
            record,
            out_root,
            tool_dir,
            sdk_path,
            args.timeout_seconds,
            frozen=args.frozen_review_replay,
            model=args.llm_model,
            provider=args.llm_provider,
            base_url=args.base_url,
            freeze_success=not args.no_freeze_successes,
        )
        for case, record in selected_records
    ]
    accepted = sum(results)
    print(f"\nFresh MIX replays accepted: {accepted}/{len(cases)}", flush=True)
    print(f"Reports: {out_root}", flush=True)
    return 0 if accepted == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
