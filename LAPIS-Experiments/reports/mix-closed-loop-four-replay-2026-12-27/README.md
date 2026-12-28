# Six frozen MIX closed-loop records

This bundle keeps one accepted replay record for each case. Every record contains the E2E closure report, trace validation, the saved CCEC and CTPC contracts/reviews/evidence, baseline and post-CCEC scan summaries, and the final scan summary/SARIF. Pygeoapi also keeps its accepted runtime-probe seed, which is revalidated against the source and sink files before replay.

Cases: Pyload (CVE-2025-55156), python-multipart (CVE-2026-24486), Skops (CVE-2025-54412), python-sql (CVE-2024-9774), Litestar (CVE-2024-32982), and pygeoapi (CVE-2026-42352). Target source snapshots and replay inputs are retained because they define the tested input. Duplicate historical archives and diagnostic logs were removed.

Verify archived evidence offline from the repository root:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

To rerun YASA with the saved contracts and reviews, follow [HOW_TO_REPLAY_ZH.md](HOW_TO_REPLAY_ZH.md). Frozen review replay does not call an LLM API.
