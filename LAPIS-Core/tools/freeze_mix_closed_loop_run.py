#!/usr/bin/env python3
"""Append a successful fresh MIX E2E run to the portable replay store."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys

from verify_closed_loop_replay import BUNDLE, _case_input_fingerprint, main as verify_bundle


def _write_checksums() -> int:
    paths = sorted(
        path
        for area in ("archives", "cases", "evidence", "provenance")
        for path in (BUNDLE / area).rglob("*")
        if path.is_file() and path.suffix != ".pyc" and "__pycache__" not in path.parts
    )
    requirements = BUNDLE / "runtime-requirements.txt"
    if requirements.is_file():
        paths.append(requirements)
    manifest = BUNDLE / "manifest.json"
    if manifest.is_file():
        paths.append(manifest)
    paths = sorted(set(paths))
    lines = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(BUNDLE).as_posix()}\n"
        for path in paths
    ]
    (BUNDLE / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
    return len(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--llm-provider", required=True)
    parser.add_argument("--llm-model", required=True)
    parser.add_argument("--run-dir", required=True, type=Path,
                        help="A fresh run-end-to-end-case output directory")
    args = parser.parse_args()

    if verify_bundle() != 0:
        return 1
    run_dir = args.run_dir.resolve()
    report_path = run_dir / "end_to_end_report.json"
    if not report_path.is_file():
        parser.error(f"run directory has no end_to_end_report.json: {run_dir}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    closure = report.get("closure_validation") or {}
    checks = closure.get("checks")
    if (report.get("oracle_accessed") is not False
            or report.get("inference_result", {}).get("final_result") != "finding"
            or closure.get("accepted") is not True
            or closure.get("failures") != []
            or not isinstance(checks, dict)
            or not checks
            or not all(value is True for value in checks.values())):
        print("run is not an accepted oracle-blind closed loop; nothing was archived", file=sys.stderr)
        return 1

    review_models = set()
    for path in run_dir.rglob("llm_b_review*.json"):
        try:
            review = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        model = review.get("model")
        if model:
            review_models.add(str(model))
    if review_models and review_models != {args.llm_model}:
        print(f"review model metadata does not match --llm-model: {sorted(review_models)}", file=sys.stderr)
        return 1

    manifest_path = BUNDLE / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    case = next((item for item in manifest["cases"] if item.get("case_id") == args.case_id), None)
    if case is None:
        parser.error(f"case is not present in the MIX replay manifest: {args.case_id}")
    fingerprint = _case_input_fingerprint(case)
    expected_fingerprint = case.get("input_fingerprint")
    if expected_fingerprint and fingerprint != expected_fingerprint:
        print("portable case inputs changed; refusing to attach this run to the existing key", file=sys.stderr)
        return 1

    report_hash = hashlib.sha256(report_path.read_bytes()).hexdigest()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + report_hash[:12]
    relative_archive = Path("archives") / "records" / args.case_id / run_id
    archive = BUNDLE / relative_archive
    archive.parent.mkdir(parents=True, exist_ok=True)
    if archive.exists():
        print(f"archive already exists: {archive}", file=sys.stderr)
        return 1
    shutil.copytree(
        run_dir,
        archive,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".env", ".env.*", ".lapis-llm.env", "*.pem", "*.key"),
    )

    artifacts = report.get("artifacts") or {}

    def relative_artifact(key: str) -> str:
        value = artifacts.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"accepted run is missing required phase artifact: {key}")
        path = Path(value)
        resolved = path.resolve() if path.is_absolute() else (run_dir / path).resolve()
        try:
            return resolved.relative_to(run_dir).as_posix()
        except ValueError as exc:
            raise ValueError(f"phase artifact is outside the run directory: {key}") from exc

    try:
        stage_seeds = {
            "ccec_contract": relative_artifact("ccec_candidates"),
            "ccec_review": relative_artifact("ccec_llm_b_review"),
            "ccec_evidence": relative_artifact("ccec_review_evidence"),
        }
        ctpc_required = bool(artifacts.get("ctpc_file"))
        if ctpc_required:
            stage_seeds.update({
                "ctpc_contract": relative_artifact("ctpc_file"),
                "ctpc_review": relative_artifact("ctpc_llm_b_review"),
                "ctpc_evidence": relative_artifact("ctpc_review_evidence"),
            })
    except ValueError as exc:
        shutil.rmtree(archive)
        print(str(exc), file=sys.stderr)
        return 1

    for relative in stage_seeds.values():
        if not (archive / relative).is_file():
            shutil.rmtree(archive)
            print(f"copied run is missing stage seed: {relative}", file=sys.stderr)
            return 1
    inference_case = report.get("inference_case")
    if isinstance(inference_case, str):
        inference_path = Path(inference_case)
        if not inference_path.is_absolute():
            inference_path = (run_dir / inference_path).resolve()
        try:
            inference_path.resolve().relative_to(run_dir)
            inference_is_local = inference_path.is_file()
        except ValueError:
            inference_is_local = False
        if not inference_is_local:
            inference_path = run_dir / "inputs" / "case.inference.json"
        inference_case = json.loads(inference_path.read_text(encoding="utf-8")) if inference_path.is_file() else {}
    if not isinstance(inference_case, dict):
        inference_case = {}
    invocation = inference_case.get("runtime_probe_invocation") or {}
    record = {
        "run_id": run_id,
        "llm_provider": args.llm_provider,
        "llm_model": args.llm_model,
        "input_fingerprint": fingerprint,
        "archive": relative_archive.as_posix(),
        "report": "end_to_end_report.json",
        "proof": "end_to_end_report.json",
        "proof_kind": "full_e2e",
        "accepted": True,
        "report_sha256": report_hash,
        "stage_seeds": stage_seeds,
        "ctpc_required": ctpc_required,
        "runtime_probe": bool(invocation),
        "runtime_probe_sink_argument_index": invocation.get("sink_argument_index"),
    }
    case.setdefault("successful_runs", []).append(record)
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    checksum_count = _write_checksums()

    print(f"stored_run={run_id}")
    print(f"case_id={args.case_id}")
    print(f"llm_provider={args.llm_provider}")
    print(f"llm_model={args.llm_model}")
    print(f"input_fingerprint={fingerprint}")
    print(f"archive={archive}")
    print(f"checksums={checksum_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
