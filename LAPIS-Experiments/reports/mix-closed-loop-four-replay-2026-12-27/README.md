# Four frozen closed-loop results

This bundle records the three accepted cases from the six-case saved-contract retest and the accepted Python-SQL case from the later `mix` retest. It includes portable case inputs, dataset and rule snapshots, archived full-loop outputs, closure proofs, runtime probes, and supporting CCEC/CTPC evidence.

Run the offline evidence check from the repository root:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

The check confirms each source summary, portable case snapshot, archived full-loop report, closure proof, final finding, and every tracked evidence-file hash. It ignores local Python bytecode caches, which are not repository evidence. It does not call an LLM or YASA; it deterministically replays the archived closure evidence.

The offline replay validates the complete archived closed-loop evidence. A fresh analysis run is separate and still depends on the YASA toolchain and case dependencies. If the workflow regenerates contracts with an LLM, output can vary between runs.

See [HOW_TO_REPLAY_ZH.md](HOW_TO_REPLAY_ZH.md) for the exact distinction and steps.
