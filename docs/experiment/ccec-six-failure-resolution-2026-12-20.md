# Six CCEC failure retest (2026-12-20)

The six previously failing `connectivity_gap` cases were rerun with a clean output directory and the repaired CCEC workflow. All six now report a finding and pass the closed-loop gate. The machine-readable aggregate is [benchmark_suite_report.json](../../LAPIS-Experiments/reports/connectivity-six-ccec-retest-2026-12-20/benchmark_suite_report.json).

| Case | Final result | Closure | Attempts |
|---|---|---:|---:|
| `cve-2025-3108-llama-index` | finding | passed | 1 |
| `cve-2025-47273-setuptools` | finding | passed | 2 |
| `cve-2025-62373-pipecat` | finding | passed | 1 |
| `cve-2026-24123-bentoml` | finding | passed | 1 |
| `cve-2026-27794-langgraph` | finding | passed | 2 |
| `cve-2026-44520-docling-graph` | finding | passed | 2 |

## Changes that resolved the failures

- **LlamaIndex and Pipecat:** canonicalized abbreviated `file:line` callsites from staged AST and accepted owner-qualified method definitions such as `JsonPickleSerializer.deserialize` and `LivekitFrameSerializer.deserialize`. The YASA materializer needs the concrete leaf function name to find the target fclos.
- **setuptools:** fed validator-required helper bridges back from scoped evidence, added the missing source-side `PackageIndex()._download_url` edge, and kept accepted feedback bridges in later LLM revisions.
- **BentoML:** limited same-name sink candidates to definitions whose owner matches an explicit class receiver, removing unrelated `create` functions from path-completeness obligations.
- **LangGraph:** extracted inherited default serializer bindings (`RedisCache.serde` defaults to `JsonPlusSerializer`), scoped them to the observed callsite, and removed the contradicted encrypted-target edge while retaining the LLM-B-supported edge.
- **Docling Graph:** excluded stdlib `json.load` from project CCEC candidates, resolved relative import aliases to the orchestrator target, and fed runtime-reported unmaterialized source-path bridges into revision.

The result is oracle-blind: these runs validated YASA consumption and manifest source/sink traces, not an independent comparison against hidden official-chain oracles. The classification/CCEC targeted unit suite passed 22 tests. Full unittest discovery still has one unrelated import failure because `test_backward_slice_and_contract_samples` imports `_contract_sample_flow`, which `lapis.validator` does not export.
