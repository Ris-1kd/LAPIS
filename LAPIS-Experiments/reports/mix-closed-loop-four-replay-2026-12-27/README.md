# Six frozen mixed-category closed-loop results

This bundle keeps the existing Pyload record and adds five LAPIS-12.28 migration records: Litestar, Python-SQL, Skops, python-multipart, and pygeoapi. Each new run is stored under `archives/records/<case-id>/<run-id>/` in the same layout as Pyload, with the complete E2E report, CCEC and CTPC contracts/reviews, stage evidence, scan outputs, and trace validation.

Run the offline evidence check from the repository root:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

The check verifies all six case entries, portable case snapshots, saved CCEC/CTPC materials, accepted closure proofs, final findings, and SHA-256 checksums. It does not call an LLM or YASA. A frozen record replay only locates or copies archived evidence; it does not rerun analysis.

Select a saved run by CVE and model:

```bash
python3 LAPIS-Core/tools/replay_mix_closed_loop_record.py \
  --case-id cve-2024-32982-litestar --llm-model deepseek-chat
```

Add `--out-dir /path/to/replay-copy` to copy that record's complete phase files. For real YASA replay, use `replay_mix_closed_loop_with_llm.py --frozen-review-replay` as described in `HOW_TO_REPLAY_ZH.md`.
