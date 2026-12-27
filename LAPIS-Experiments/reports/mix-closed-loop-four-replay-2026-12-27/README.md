# Four frozen closed-loop results

This bundle records the three accepted cases from the six-case saved-contract retest and the accepted Python-SQL case from the later `mix` retest.

Run the offline evidence check from the repository root:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

The check confirms that each source summary records the case as accepted, that the archived closure proof passes, and that every saved evidence file matches `SHA256SUMS`. It does not call an LLM or YASA.

The bundle preserves the accepted outcomes for repeatable inspection. Re-running analysis from scratch is a separate operation and still depends on the YASA toolchain, case dependencies, and model service. LLM output can vary between runs.
