# PR package: Intake, Pyload, Bugsink

Base repository: Ris-1kd/LAPIS, origin/main at 3b84241ad19f4c2ed59d8fc2f327bc2d41a618ee.
This archive is a repository-relative overlay. Extract it at the repository root.

Included:
- LAPIS-Core shared logic used by Intake, Pyload and Bugsink, including the exact CCEC-to-static-sink trace bridge.
- Generic Snappea task-queue dispatch logic and its focused test.
- Bugsink benchmark manifest update and its version-matched worker/consumer source supplement.
- Saved CCEC/CTPC contracts, reviews, review evidence, original reports, and three post-fix replay reports per case.
- Case repair notes and stable replay summary.

No other benchmark case, Litestar reclassification, old five-case evidence, or YASA logs are included. YASA itself was not modified.

| Case | CCEC materialized / verified | CTPC forced | Replays |
| --- | ---: | ---: | --- |
| CVE-2026-33310 / Intake | 6 / 6 | 4 | 3/3 accepted |
| CVE-2026-33509 / Pyload | 4 / 1 | 4 | 3/3 accepted |
| CVE-2026-40162 / Bugsink | 2 / 1 | 8 | 3/3 accepted |

The saved reports preserve provenance paths from the original replay machine. Check dataset fingerprints in the saved-evidence manifest before replaying from another checkout. The full unit-test suite was not run; the three-case end-to-end frozen evidence replays were run three times.
