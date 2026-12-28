#!/usr/bin/env python3
"""Replay one accepted MIX result from the immutable evidence archive.

This command selects by CVE and model identity, verifies the whole bundle and
the portable input fingerprint, and optionally copies the archived run into a
new output directory. It never calls YASA or an LLM.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from verify_closed_loop_replay import BUNDLE, _case_input_fingerprint, main as verify_bundle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--llm-model", required=True)
    parser.add_argument("--llm-provider", default=None,
                        help="Defaults to the provider identity stored for this frozen case")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args()

    if verify_bundle() != 0:
        return 1
    manifest = json.loads((BUNDLE / "manifest.json").read_text(encoding="utf-8"))
    case = next((item for item in manifest["cases"] if item.get("case_id") == args.case_id), None)
    if case is None:
        print(f"no frozen MIX case: {args.case_id}", file=sys.stderr)
        return 2
    fingerprint = _case_input_fingerprint(case)
    if fingerprint != case.get("input_fingerprint"):
        print("portable case input fingerprint changed; refusing frozen replay", file=sys.stderr)
        return 2

    provider = args.llm_provider or case.get("llm_provider")
    records = [
        item for item in case.get("successful_runs", [])
        if item.get("accepted") is True
        and item.get("llm_provider") == provider
        and item.get("llm_model") == args.llm_model
        and item.get("input_fingerprint") == fingerprint
    ]
    if not records:
        print(
            f"no accepted frozen record for {args.case_id} with model {args.llm_model}; "
            "fresh inference is a separate experiment",
            file=sys.stderr,
        )
        return 2

    record = records[-1]
    archive = (BUNDLE / str(record["archive"])).resolve()
    report = (archive / str(record["report"])).resolve()
    proof = (archive / str(record["proof"])).resolve()
    print(f"case_id={args.case_id}")
    print(f"llm_provider={record['llm_provider']}")
    print(f"llm_model={record['llm_model']}")
    print(f"run_id={record['run_id']}")
    print(f"closure_accepted=true")
    print(f"report={report}")
    print(f"proof={proof}")
    print("mode=frozen artifact replay; no LLM or YASA call")

    if args.out_dir is not None:
        target = args.out_dir.resolve()
        if target.exists():
            print(f"output already exists: {target}", file=sys.stderr)
            return 2
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(archive, target)
        print(f"copied_archive={target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
