# Four frozen closed-loop results

This bundle records the three accepted cases from the six-case saved-contract retest and the accepted Python-SQL case from the later `mix` retest. It includes portable case inputs, dataset and rule snapshots, archived full-loop outputs, closure proofs, runtime probes, and supporting CCEC/CTPC evidence.

Run the offline evidence check from the repository root:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

The check confirms each source summary, portable case snapshot, saved CCEC/CTPC contracts and reviews, archived scan results, accepted closure proof, final finding, and every tracked evidence-file hash. It ignores local Python bytecode caches, which are not repository evidence. It does not call an LLM or YASA; it deterministically verifies the archived closure evidence.

The Python-SQL acceptance is backed by `closure-attempt-7.json` and its matching final scan, contracts, reviews, runtime probe, and trace proof. Its earlier `end_to_end_report.json` is retained as history and records a failed attempt; it is not the accepted proof.

The fresh LLM replay command is `LAPIS-Core/tools/replay_mix_closed_loop_with_llm.py`. It uses each case's saved CCEC/CTPC seed contracts and reviews, reruns the analysis stages, and asks the configured LLM to review a seed again when current evidence differs. It needs LAPIS-Tool dependencies, the UAST SDK, the Skops runtime dependency, and a local LLM configuration. Fresh model responses can differ, so each run is independent and must pass its own closure gate.

See [HOW_TO_REPLAY_ZH.md](HOW_TO_REPLAY_ZH.md) for the exact distinction and steps.
