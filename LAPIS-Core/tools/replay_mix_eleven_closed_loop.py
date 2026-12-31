#!/usr/bin/env python3
"""Replay all frozen MIX cases with saved CCEC/CTPC reviews, without LLM calls."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import shutil
import sys
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "LAPIS-Experiments/reports/mix-eleven-closed-loop-replay-2026-12-30"


def _safe_path(relative: str) -> Path:
    base = BUNDLE.resolve()
    path = (base / relative).resolve()
    if path != base and base not in path.parents:
        raise ValueError("bundle path escapes bundle: {}".format(relative))
    return path


def _artifact_hashes(path: Path) -> set[str]:
    data = path.read_bytes()
    hashes = {hashlib.sha256(data).hexdigest()}
    if path.suffix.lower() == ".http":
        return hashes
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return hashes
    if "\x00" not in text:
        normalized = text.replace("\r\n", "\n").encode("utf-8")
        hashes.add(hashlib.sha256(normalized).hexdigest())
    return hashes


def _verify_hashes() -> List[str]:
    checksum_path = BUNDLE / "SHA256SUMS"
    failures: List[str] = []
    if not checksum_path.is_file():
        return ["missing SHA256SUMS"]
    listed = set()
    for line in checksum_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            expected, relative = line.split("  ", 1)
        except ValueError:
            failures.append("invalid checksum row: {}".format(line))
            continue
        listed.add(relative)
        try:
            path = _safe_path(relative)
        except ValueError as exc:
            failures.append(str(exc))
            continue
        if not path.is_file():
            failures.append("missing artifact: {}".format(relative))
            continue
        if expected not in _artifact_hashes(path):
            failures.append("SHA-256 mismatch: {}".format(relative))
    packaged = {
        item.relative_to(BUNDLE).as_posix()
        for item in BUNDLE.rglob("*")
        if item.is_file() and item != checksum_path
    }
    for relative in sorted(packaged - listed):
        failures.append("artifact missing from SHA256SUMS: {}".format(relative))
    for relative in sorted(listed - packaged):
        failures.append("checksum lists missing artifact: {}".format(relative))
    return failures


def _dataset_relative(raw: Any) -> Optional[str]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    raw = raw.strip()
    native_path = Path(raw)
    windows_path = PureWindowsPath(raw)
    if native_path.is_absolute():
        parts = native_path.parts
    elif windows_path.is_absolute():
        parts = windows_path.parts
    else:
        return Path(raw.replace("\\", "/")).as_posix()

    markers = [
        index
        for index, part in enumerate(parts)
        if str(part).casefold() in {"dataset", "source"}
    ]
    if not markers or markers[-1] + 1 >= len(parts):
        return None
    return Path(*parts[markers[-1] + 1 :]).as_posix()


def _prepare_seed_contract(
    seed_path: Path, case_path: Path, dataset_dir: Path, output_path: Path
) -> Path:
    contract = json.loads(seed_path.read_text(encoding="utf-8"))
    if not isinstance(contract, dict):
        raise ValueError("seed contract must be an object: {}".format(seed_path))
    dataset_root = dataset_dir.resolve()
    contract["dataset_dir"] = str(dataset_root)
    if "case" in contract:
        contract["case"] = str(case_path.resolve())
    origin = contract.get("source_origin")
    if isinstance(origin, dict) and origin.get("file"):
        raw = str(origin["file"])
        origin_path = Path(raw)
        relative = None
        if origin_path.is_absolute():
            try:
                relative = origin_path.resolve().relative_to(dataset_root).as_posix()
            except (OSError, ValueError):
                relative = _dataset_relative(raw)
        elif PureWindowsPath(raw).is_absolute():
            relative = _dataset_relative(raw)
        else:
            relative = _dataset_relative(raw)
        if not relative:
            raise ValueError("source_origin is outside its dataset snapshot: {}".format(raw))
        relative_path = Path(relative)
        if relative_path.is_absolute() or PureWindowsPath(relative).is_absolute():
            raise ValueError("source_origin must resolve inside its dataset snapshot: {}".format(raw))
        resolved_origin = (dataset_root / relative_path).resolve()
        try:
            resolved_origin.relative_to(dataset_root)
        except ValueError as exc:
            raise ValueError("source_origin escapes its dataset snapshot: {}".format(raw)) from exc
        if not resolved_origin.is_file():
            raise ValueError(
                "source_origin is missing from its dataset snapshot: {}".format(resolved_origin)
            )
        origin["file"] = str(resolved_origin)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return output_path

def _load_json(path: Path) -> Dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("expected JSON object: {}".format(path))
    return value


def _prepare_static_dataflow_proof(
    case_input: Dict[str, Any], case_root: Path, prepared_root: Path
) -> Optional[Path]:
    """Copy a case's reviewed static path proof beside its prepared case JSON."""
    raw = case_input.get("static_dataflow_proof")
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("static_dataflow_proof must be a nonempty relative path")
    raw = raw.strip().replace("\\", "/")
    relative = Path(raw)
    if relative.is_absolute() or PureWindowsPath(raw).is_absolute():
        raise ValueError("static_dataflow_proof must be a relative bundle path")
    source = (case_root / relative).resolve()
    target_root = case_root.resolve()
    prepared_root = prepared_root.resolve()
    try:
        source.relative_to(target_root)
    except ValueError as exc:
        raise ValueError("static_dataflow_proof escapes its case bundle") from exc
    if not source.is_file():
        raise ValueError("static_dataflow_proof is missing: {}".format(source))
    destination = (prepared_root / relative).resolve()
    try:
        destination.relative_to(prepared_root)
    except ValueError as exc:
        raise ValueError("prepared static_dataflow_proof escapes its seed directory") from exc
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(str(source), str(destination))
    case_input["static_dataflow_proof"] = relative.as_posix()
    return destination



def _dataset_content(path: Path) -> bytes:
    data = path.read_bytes()
    if path.suffix.lower() == ".http":
        return data
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    if "\x00" in text:
        return data
    return text.replace("\r\n", "\n").encode("utf-8")


def _dataset_fingerprint(dataset_dir: Path) -> str:
    digest = hashlib.sha256()
    files = sorted(
        (path for path in dataset_dir.rglob("*") if path.is_file()),
        key=lambda path: path.relative_to(dataset_dir).as_posix(),
    )
    for path in files:
        relative = path.relative_to(dataset_dir).as_posix().encode("utf-8")
        content = _dataset_content(path)
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def _materialize_dataset(
    case: Dict[str, Any], case_root: Path, out_root: Path
) -> Path:
    case_id = str(case.get("case_id") or "")
    relative = case.get("benchmark_case_dir")
    if not isinstance(relative, str) or not relative:
        raise ValueError("{} missing benchmark_case_dir".format(case_id))
    benchmark_root = (ROOT / "LAPIS-Experiments/benchmarks/mixed_case").resolve()
    benchmark_case = (ROOT / relative).resolve()
    if benchmark_case.parent != benchmark_root or benchmark_case.name != case_id:
        raise ValueError("{} has an unsafe benchmark_case_dir".format(case_id))
    manifest_path = benchmark_case / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("{} benchmark manifest is missing".format(case_id))
    benchmark_manifest = _load_json(manifest_path)
    source_name = benchmark_manifest.get("source_dir")
    if not isinstance(source_name, str) or not source_name:
        raise ValueError("{} benchmark manifest has no source_dir".format(case_id))
    source_dir = (benchmark_case / source_name).resolve()
    if benchmark_case not in source_dir.parents or not source_dir.is_dir():
        raise ValueError("{} benchmark source_dir is missing or unsafe".format(case_id))

    dataset_dir = out_root / "_datasets" / case_id
    dataset_dir.parent.mkdir(parents=True, exist_ok=True)
    snapshot_relative = case.get("dataset_snapshot_dir")
    if snapshot_relative is not None:
        if not isinstance(snapshot_relative, str) or not snapshot_relative:
            raise ValueError("{} dataset snapshot is missing or unsafe".format(case_id))
        snapshot_root = (case_root / snapshot_relative).resolve()
        resolved_case_root = case_root.resolve()
        if (snapshot_root == resolved_case_root or resolved_case_root not in snapshot_root.parents
                or not snapshot_root.is_dir()):
            raise ValueError("{} dataset snapshot is missing or unsafe".format(case_id))
        shutil.copytree(snapshot_root, dataset_dir)
    else:
        shutil.copytree(source_dir, dataset_dir)
        poc_name = benchmark_manifest.get("poc_dir")
        if isinstance(poc_name, str) and poc_name:
            poc_dir = (benchmark_case / poc_name).resolve()
            if benchmark_case not in poc_dir.parents:
                raise ValueError("{} benchmark poc_dir is unsafe".format(case_id))
            if poc_dir.is_dir():
                shutil.copytree(poc_dir, dataset_dir / "poc", dirs_exist_ok=True)

    overlay_relative = case.get("dataset_overlay")
    if overlay_relative:
        overlay_root = (case_root / str(overlay_relative)).resolve()
        if case_root not in overlay_root.parents or not overlay_root.is_dir():
            raise ValueError("{} dataset overlay is missing or unsafe".format(case_id))
        for source in sorted(overlay_root.rglob("*")):
            if source.is_file():
                relative_path = source.relative_to(overlay_root)
                destination = dataset_dir / relative_path
                if dataset_dir.resolve() not in destination.resolve().parents:
                    raise ValueError("{} dataset overlay escapes materialized dataset".format(case_id))
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists():
                    destination.unlink()
                shutil.copy2(str(source), str(destination))

    excludes = case.get("dataset_excluded_files") or []
    if not isinstance(excludes, list):
        raise ValueError("{} dataset_excluded_files must be a list".format(case_id))
    for raw in excludes:
        if not isinstance(raw, str) or not raw or Path(raw).is_absolute():
            raise ValueError("{} has an invalid dataset exclusion".format(case_id))
        target = (dataset_dir / raw).resolve()
        if dataset_dir.resolve() not in target.parents:
            raise ValueError("{} dataset exclusion escapes materialized dataset".format(case_id))
        if target.exists():
            if not target.is_file():
                raise ValueError("{} dataset exclusion is not a file".format(case_id))
            target.unlink()

    expected = case.get("dataset_fingerprint_sha256")
    if not isinstance(expected, str) or not expected:
        raise ValueError("{} missing dataset fingerprint".format(case_id))
    actual = _dataset_fingerprint(dataset_dir)
    if actual != expected:
        raise ValueError(
            "{} reconstructed dataset fingerprint mismatch: expected {}, got {}".format(
                case_id, expected, actual
            )
        )
    return dataset_dir

def _run_case(
    case: Dict[str, Any], out_root: Path, tool_dir: Path, sdk_path: Path, timeout: int
) -> Dict[str, Any]:
    case_id = str(case.get("case_id") or "")
    if not case_id:
        raise ValueError("manifest case has no case_id")
    case_path = _safe_path(str(case["portable_case"]))
    case_root = _safe_path(str(case["archive_root"]))
    case_input = _load_json(case_path)
    dataset_value = case_input.get("dataset_dir")
    if not isinstance(dataset_value, str) or Path(dataset_value).is_absolute():
        raise ValueError("{} has a nonportable dataset_dir".format(case_id))
    dataset_dir = _materialize_dataset(case, case_root, out_root)
    for field in ("rule_file", "baseline_summary"):
        value = case_input.get(field)
        if not isinstance(value, str) or Path(value).is_absolute():
            raise ValueError("{} has a nonportable {}".format(case_id, field))
        if not (case_path.parent / value).resolve().is_file():
            raise ValueError("{} is missing {}".format(case_id, field))

    seeds = case.get("stage_seeds") or {}
    required = (
        "ccec_contract", "ccec_review", "ccec_evidence",
        "ctpc_contract", "ctpc_review", "ctpc_evidence",
    )
    seed_paths = {}
    for key in required:
        relative = seeds.get(key)
        if not isinstance(relative, str):
            raise ValueError("{} missing seed {}".format(case_id, key))
        seed_path = (case_root / relative).resolve()
        if case_root not in seed_path.parents or not seed_path.is_file():
            raise ValueError("{} missing or unsafe seed {}".format(case_id, key))
        seed_paths[key] = seed_path

    out_dir = out_root / case_id
    if out_dir.exists():
        raise ValueError("output already exists; choose a new --out-root: {}".format(out_dir))
    prepared_root = out_root / "_seed_inputs" / case_id
    prepared_case = dict(case_input)
    prepared_case["dataset_dir"] = str(dataset_dir.resolve())
    _prepare_static_dataflow_proof(prepared_case, case_root, prepared_root)
    for field in ("rule_file", "baseline_summary", "callgraph"):
        value = prepared_case.get(field)
        if isinstance(value, str) and value and not Path(value).is_absolute():
            prepared_case[field] = str((case_path.parent / value).resolve())
    runtime_invocation = prepared_case.get("runtime_probe_invocation")
    if isinstance(runtime_invocation, dict):
        runtime_invocation["dataset_dir"] = str(dataset_dir.resolve())
    prepared_case_path = prepared_root / "case.inference.json"
    prepared_case_path.parent.mkdir(parents=True, exist_ok=True)
    prepared_case_path.write_text(
        json.dumps(prepared_case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    ccec_contract = _prepare_seed_contract(
        seed_paths["ccec_contract"], prepared_case_path, dataset_dir,
        prepared_root / "ccec.contract.json",
    )
    ctpc_contract = _prepare_seed_contract(
        seed_paths["ctpc_contract"], prepared_case_path, dataset_dir,
        prepared_root / "ctpc.contract.json",
    )
    command = [
        sys.executable, "-m", "lapis", "run-end-to-end-case",
        "--tool-dir", str(tool_dir), "--case", str(prepared_case_path),
        "--out-dir", str(out_dir), "--uast-sdk-path", str(sdk_path),
        "--timeout-seconds", str(timeout),
        "--ccec-seed-contract", str(ccec_contract),
        "--ccec-review-seed", str(seed_paths["ccec_review"]),
        "--ccec-review-seed-evidence", str(seed_paths["ccec_evidence"]),
        "--ctpc-seed-contract", str(ctpc_contract),
        "--ctpc-review-seed", str(seed_paths["ctpc_review"]),
        "--ctpc-review-seed-evidence", str(seed_paths["ctpc_evidence"]),
        "--replay-prepared-ctpc", "--frozen-review-replay",
    ]
    probe_seed = case.get("runtime_probe_seed")
    if isinstance(probe_seed, str) and probe_seed:
        probe_path = (case_root / probe_seed).resolve()
        if case_root not in probe_path.parents or not probe_path.is_file():
            raise ValueError("{} runtime probe seed is missing or unsafe".format(case_id))
        command.extend(["--runtime-probe-seed", str(probe_path)])
    if case.get("runtime_probe_sink_argument_index") is not None:
        command.extend([
            "--runtime-probe-sink-argument-index",
            str(case["runtime_probe_sink_argument_index"]),
        ])

    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "LAPIS-Core/src") + os.pathsep + env.get("PYTHONPATH", "")
    print("\n=== {} ===".format(case_id), flush=True)
    completed = subprocess.run(command, cwd=str(ROOT), env=env, check=False)
    report_path = out_dir / "end_to_end_report.json"
    result: Dict[str, Any] = {
        "case_id": case_id, "exit_code": completed.returncode,
        "report": str(report_path), "accepted": False,
    }
    if not report_path.is_file():
        result["error"] = "end_to_end_report.json was not written"
        return result
    report = _load_json(report_path)
    closure = report.get("closure_validation") or {}
    trace = closure.get("trace_validation") or {}
    findings = trace.get("findings") or []
    strict_values = [
        flow.get("strict_actual_trace_accepted")
        for finding in findings
        for flow in (finding.get("thread_flows") or [])
        if isinstance(flow, dict) and "strict_actual_trace_accepted" in flow
    ]
    result.update({
        "final_result": (report.get("inference_result") or {}).get("final_result"),
        "closure_accepted": closure.get("accepted") is True and closure.get("failures") == [],
        "trace_validation_accepted": trace.get("accepted") is True,
        "strict_actual_trace_accepted": bool(strict_values) and all(strict_values),
        "ccec_materialized": closure.get("ccec_materializedMatched"),
        "ccec_verified": closure.get("ccec_verifiedMaterializedEdgeCount"),
        "ctpc_forced": closure.get("ctpc_forcedFindings"),
        "closure_failures": closure.get("failures") or [],
    })
    result["accepted"] = (
        completed.returncode == 0 and result["closure_accepted"]
        and result["trace_validation_accepted"] and result["final_result"] == "finding"
    )
    print(
        "REPLAY_RESULT {} accepted={} final={} closure={} trace={} strict_trace={}".format(
            case_id, str(result["accepted"]).lower(), result["final_result"],
            str(result["closure_accepted"]).lower(),
            str(result["trace_validation_accepted"]).lower(),
            str(result["strict_actual_trace_accepted"]).lower(),
        ), flush=True,
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool-dir", type=Path, default=ROOT / "LAPIS-Tool")
    parser.add_argument("--uast-sdk-path", type=Path, required=True)
    parser.add_argument("--out-root", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=300)
    parser.add_argument("--case-id", action="append", help="Select one or more cases")
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    tool_dir = args.tool_dir.resolve()
    sdk_path = args.uast_sdk_path.resolve()
    out_root = args.out_root.resolve()
    if not tool_dir.is_dir():
        parser.error("YASA tool directory does not exist: {}".format(tool_dir))
    if not sdk_path.is_file():
        parser.error("UAST SDK does not exist: {}".format(sdk_path))
    if not BUNDLE.is_dir():
        parser.error("replay bundle is missing: {}".format(BUNDLE))
    if out_root.exists() and any(out_root.iterdir()):
        parser.error("output directory must be new or empty: {}".format(out_root))
    out_root.mkdir(parents=True, exist_ok=True)

    failures = _verify_hashes()
    if failures:
        print("BUNDLE_CHECK_FAILED", file=sys.stderr)
        for failure in failures:
            print("  " + failure, file=sys.stderr)
        return 2
    manifest = _load_json(BUNDLE / "manifest.json")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        parser.error("manifest has no cases")
    available = {str(case.get("case_id")) for case in cases}
    requested = set(args.case_id or [])
    unknown = requested - available
    if unknown:
        parser.error("unknown case id(s): {}".format(", ".join(sorted(unknown))))
    selected = [case for case in cases if not requested or str(case.get("case_id")) in requested]
    results = []
    for case in selected:
        try:
            results.append(_run_case(case, out_root, tool_dir, sdk_path, args.timeout_seconds))
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            print("REPLAY_ERROR {} {}".format(case.get("case_id"), exc), file=sys.stderr, flush=True)
            results.append({"case_id": case.get("case_id"), "accepted": False, "error": str(exc)})
    summary = {
        "schema_version": "lapis.mix_eleven_replay_run.v1", "python": sys.version,
        "cases": results, "accepted": sum(item.get("accepted") is True for item in results),
        "total": len(results),
    }
    (out_root / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print("\nFresh MIX replays accepted: {}/{}".format(summary["accepted"], summary["total"]), flush=True)
    print("Reports: {}".format(out_root), flush=True)
    return 0 if summary["accepted"] == summary["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
