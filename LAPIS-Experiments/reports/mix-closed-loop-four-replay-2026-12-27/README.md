# Four frozen closed-loop results

This bundle records the three accepted cases from the six-case saved-contract retest and the accepted Python-SQL case from the later `mix` retest. It includes portable case inputs, dataset and rule snapshots, archived full-loop outputs, closure proofs, runtime probes, and supporting CCEC/CTPC evidence.

Run the offline evidence check from the repository root:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

The check confirms each source summary, portable case snapshot, saved CCEC/CTPC contracts and reviews, archived scan results, accepted closure proof, final finding, and every tracked evidence-file hash. It ignores local Python bytecode caches, which are not repository evidence. It does not call an LLM or YASA; it deterministically verifies the archived closure evidence.

The Python-SQL acceptance is backed by `closure-attempt-7.json` and its matching final scan, contracts, reviews, runtime probe, and trace proof. Its earlier `end_to_end_report.json` is retained as history and records a failed attempt; it is not the accepted proof.

Select an accepted record by CVE and LLM model without generating a new response:

```bash
python3 LAPIS-Core/tools/replay_mix_closed_loop_record.py \
  --case-id cve-2025-55156-pyload --llm-model deepseek-chat
```

The tool verifies the bundle and case input fingerprint, then points to the frozen accepted report/proof. Add `--out-dir /path/to/replay-copy` to copy the archived phase artifacts into a new directory. If a CVE/model pair has no accepted record for the current input fingerprint, replay is refused instead of calling an LLM.

The fresh replay command is `LAPIS-Core/tools/replay_mix_closed_loop_with_llm.py`. In `--frozen-review-replay` mode it reuses stored accepted reviews and contracts, reruns YASA, and makes no LLM call. In normal mode it asks the configured LLM to review a seed again when current evidence differs. It needs LAPIS-Tool dependencies, the UAST SDK, the pinned runtime dependencies, and a local LLM configuration for normal mode. Every run gets a new output directory.

In normal mode, a newly accepted run is appended automatically as an immutable version. A direct E2E CLI run can be stored with:

```bash
python3 LAPIS-Core/tools/freeze_mix_closed_loop_run.py \
  --case-id cve-2025-55156-pyload \
  --llm-provider deepseek --llm-model deepseek-chat \
  --run-dir /tmp/lapis-mix-llm-replay/cve-2025-55156-pyload
```

The freezer accepts only an oracle-blind E2E report with an accepted closure gate. It copies the complete phase outputs, records the model identity and portable input fingerprint, and updates evidence checksums. Existing success records stay in place. A changed case/dataset/rule fingerprint does not reuse old records.

See [HOW_TO_REPLAY_ZH.md](HOW_TO_REPLAY_ZH.md) for the exact distinction and steps.
