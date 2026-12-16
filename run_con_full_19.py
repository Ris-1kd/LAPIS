"""Run all 19 connectivity-gap cases from fresh, manifest-driven inputs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BENCH = ROOT / "LAPIS-Experiments" / "benchmarks" / "connectivity_gap"
OUT = Path(
    os.environ.get(
        "LAPIS_FULL19_OUT",
        str(ROOT / "LAPIS-Experiments" / "reports" / "con-full-19-20261216"),
    )
).resolve()
TOOL = ROOT / "LAPIS-Tool"
UAST = TOOL / "deps" / "uast4py" / "uast4py"
MAX_ATTEMPTS = max(1, min(int(os.environ.get("LAPIS_MAX_ATTEMPTS", "3")), 3))


def stage_dataset(benchmark: Path, manifest: dict, out: Path) -> Path:
    source = (benchmark / str(manifest.get("source_dir") or "source")).resolve()
    poc = (benchmark / str(manifest.get("poc_dir") or "poc")).resolve()
    if not poc.is_dir():
        poc = (source / Path(str(manifest.get("poc_dir") or "poc")).name).resolve()
    staged = out / "dataset-input"
    if staged.exists():
        shutil.rmtree(staged)
    shutil.copytree(source, staged, symlinks=False)
    if poc.is_dir():
        target = staged / "poc"
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(poc, target, symlinks=False)
    return staged.resolve()


def relative_anchor(anchor: dict, source_dir: str) -> dict:
    result = dict(anchor or {})
    file_name = str(result.get("file") or "")
    source_name = source_dir.rstrip("/")
    prefixes = (source_name + "/", Path(source_name).name + "/")
    for prefix in prefixes:
        if file_name.startswith(prefix):
            result["file"] = file_name[len(prefix) :]
            break
    return result


def make_case(case_id: str, benchmark: Path, manifest: dict, staged: Path, out: Path) -> tuple[Path, str]:
    source_dir = str(manifest.get("source_dir") or "source")
    case = {
        "case_id": case_id,
        "project": manifest.get("project"),
        "cve": manifest.get("cve"),
        "affected_version": manifest.get("affected_version") or "manifest_unspecified",
        "vulnerability": manifest.get("vulnerability") or manifest.get("cve"),
        "gap_type": manifest.get("gap_type"),
        "repair_branch": manifest.get("repair_branch"),
        "category": "fresh_manifest_driven_connectivity_gap",
        "source": relative_anchor(manifest.get("source") or {}, source_dir),
        "sink": relative_anchor(manifest.get("sink") or {}, source_dir),
        "dataset_dir": str(staged),
        "rule_file": str((benchmark / manifest["rule_file"]).resolve()),
    }
    case_path = out / "case.json"
    case_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    rules = json.loads(Path(case["rule_file"]).read_text(encoding="utf-8"))
    checker = (rules[0].get("checkerIds") or ["taint_flow_python_input_inner"])[0]
    return case_path, checker


def run_case(case_id: str) -> dict:
    benchmark = BENCH / case_id
    manifest = json.loads((benchmark / "manifest.json").read_text(encoding="utf-8"))
    out = OUT / case_id
    out.mkdir(parents=True, exist_ok=True)
    staged = stage_dataset(benchmark, manifest, out)
    case_path, checker = make_case(case_id, benchmark, manifest, staged, out)
    report_path = out / "e2e" / "end_to_end_report.json"
    command = [
        "python3",
        "-m",
        "lapis",
        "run-end-to-end-case",
        "--tool-dir",
        str(TOOL),
        "--case",
        str(case_path),
        "--out-dir",
        str(out / "e2e"),
        "--uast-sdk-path",
        str(UAST),
        "--timeout-seconds",
        "180",
        "--checker-ids",
        checker,
        "--llm-auto",
        "--model",
        os.environ.get("LAPIS_LLM_MODEL", "deepseek-chat"),
        "--max-attempts",
        str(MAX_ATTEMPTS),
    ]
    with (out / "console.log").open("w", encoding="utf-8") as log:
        process = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=False)
    if report_path.exists():
        report = json.loads(report_path.read_text(encoding="utf-8"))
        result = report.get("inference_result") or {}
        return {
            "case_id": case_id,
            "returncode": process.returncode,
            "final_result": result.get("final_result"),
            "raw_final_result": result.get("raw_final_result"),
            "closure_accepted": result.get("closure_accepted"),
            "closure_failures": result.get("closure_failures") or [],
            "attempt_count": result.get("attempt_count"),
            "pass_at": result.get("pass_at"),
            "report": str(report_path),
        }
    return {
        "case_id": case_id,
        "returncode": process.returncode,
        "final_result": "runner_error",
        "closure_accepted": False,
        "closure_failures": ["missing_end_to_end_report"],
        "report": str(report_path),
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    case_ids = sorted(
        item.name
        for item in BENCH.iterdir()
        if item.is_dir() and item.name.startswith("cve-") and (item / "manifest.json").exists()
    )
    rows = []
    for case_id in case_ids:
        print(f"START {case_id}", flush=True)
        try:
            row = run_case(case_id)
        except Exception as exc:
            row = {
                "case_id": case_id,
                "returncode": 1,
                "final_result": "runner_error",
                "closure_accepted": False,
                "closure_failures": [repr(exc)],
            }
        rows.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    summary = OUT / "summary.json"
    summary.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    passed = sum(1 for row in rows if row.get("closure_accepted") is True and row.get("final_result") == "finding")
    print(f"FINISHED total={len(rows)} closure_passed={passed}", flush=True)


if __name__ == "__main__":
    main()
