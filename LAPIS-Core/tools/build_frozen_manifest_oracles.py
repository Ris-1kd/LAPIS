"""Materialize post-freeze benchmark references for independent evaluation.

This script refuses to emit references until every reported inference artifact
has a valid freeze digest. Its endpoint check uses manifest source/sink anchors,
which must be reported as inference-visible hints rather than independent
source-discovery ground truth.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    root = Path("LAPIS-Experiments/reports/deepseek-propagation-32-v6-2026-12-15")
    suite = load(root / "benchmark_suite_report.json")
    cases = suite.get("cases", [])
    if len(cases) != 32:
        raise SystemExit(f"Expected 32 suite rows, got {len(cases)}")
    for item in cases:
        path = Path(item.get("report") or "")
        if not path.is_file():
            continue
        digest = path.with_suffix(".sha256")
        if not digest.is_file() or digest.read_text().split()[0] != hashlib.sha256(path.read_bytes()).hexdigest():
            raise SystemExit(f"Inference is not frozen or digest mismatched: {item['case_id']}")
        report = load(path)
        if report.get("oracle_accessed") is not False:
            raise SystemExit(f"Inference report is not marked oracle-blind: {item['case_id']}")

    out = root / "evaluation" / "manifest-endpoint-oracles"
    out.mkdir(parents=True, exist_ok=True)
    benchmark_root = Path("LAPIS-Experiments/benchmarks/propagation_gap")
    written = 0
    for manifest_path in sorted(benchmark_root.glob("*/manifest.json")):
        manifest = load(manifest_path)
        if manifest_path.parent.name == "_TEMPLATE_CASE":
            continue
        endpoints = []
        for key in ("source", "sink"):
            endpoint = manifest.get(key) or {}
            file_name = str(endpoint.get("file") or "").replace("\\", "/")
            if file_name.startswith("source/"):
                file_name = file_name[len("source/"):]
            if file_name and endpoint.get("line") is not None:
                endpoints.append({"file": file_name, "line": int(endpoint["line"])})
        oracle = {
            "case_id": manifest["case_id"],
            "expected_gap_type": manifest.get("gap_type"),
            "expected_result": "finding",
            "source_to_sink_chain": endpoints,
            "reference_scope": "Manifest labels and declared endpoints. Source/sink endpoints were supplied as inference hints, so endpoint matching does not measure independent source discovery or intermediate path correctness.",
        }
        (out / f"{manifest['case_id']}.json").write_text(
            json.dumps(oracle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        written += 1
    print(f"oracles={written}")
    print(f"oracle_root={out}")


if __name__ == "__main__":
    main()
