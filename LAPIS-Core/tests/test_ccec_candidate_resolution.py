import json
import tempfile
import unittest
from pathlib import Path

from lapis.ccec import _evidence_pack_candidates, normalize_ccec_callsites, validate_ccec_candidates
from lapis.e2e import (
    _add_evidence_backed_ccec_bridges,
    _preserve_reviewed_ccec_bridges,
    _supported_ccec_subset,
)
from lapis.e2e import _add_evidence_backed_ccec_bridges


class CcecCandidateResolutionTests(unittest.TestCase):
    def test_imported_class_constructor_resolves_to_exact_init_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            (dataset / "pkg").mkdir(parents=True)
            caller = dataset / "pkg" / "caller.py"
            target = dataset / "pkg" / "response.py"
            caller.write_text(
                "from pkg.response import ASGIFileResponse\n"
                "def handle(path):\n"
                "    return ASGIFileResponse(path)\n",
                encoding="utf-8",
            )
            target.write_text(
                "class ASGIFileResponse:\n"
                "    def __init__(self, path):\n"
                "        self.path = path\n",
                encoding="utf-8",
            )
            candidate = {
                "edge_id": "class-constructor-edge",
                "caller": "handle",
                "callsite": "ASGIFileResponse(path)",
                "boundary_callsite": "pkg/caller.py:3:handle:ASGIFileResponse(path)",
                "callee": "pkg.response.ASGIFileResponse.__init__#line_2",
                "callee_kind": "real_function",
                "target": {
                    "file": "pkg/response.py",
                    "line": 2,
                    "function": "__init__",
                    "args": ["self", "path"],
                },
                "confidence": 0.9,
                "guards": ["the call invokes the imported class constructor"],
                "guard_evidence": [{
                    "condition": "the imported class resolves to the exact constructor owner",
                    "evidence": {"file": "pkg/caller.py", "line": 1, "code": "from pkg.response import ASGIFileResponse"},
                }],
                "evidence": ["the imported class call resolves to ASGIFileResponse.__init__"],
                "contract": {"effects": [{
                    "kind": "add_call_edge",
                    "from": "handle",
                    "to": "pkg.response.ASGIFileResponse.__init__#line_2",
                    "at": "ASGIFileResponse(path)",
                }]},
            }
            candidates = {"dataset_dir": str(dataset), "candidate_edges": [candidate]}
            candidates_path = root / "candidates.json"
            candidates_path.write_text(json.dumps(candidates), encoding="utf-8")

            report = validate_ccec_candidates(candidates_path, root / "validation.json")

        self.assertEqual(report["status"], "accepted")
        checks = report["edge_results"][0]["checks"]
        self.assertTrue(checks["imported_callee_target_consistent"])
        self.assertEqual(checks["resolved_call_identity"], "pkg.response.ASGIFileResponse")

    def test_relative_import_alias_resolves_to_concrete_ccec_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            source = dataset / "docling_graph" / "pipeline.py"
            target = dataset / "docling_graph" / "pipeline" / "orchestrator.py"
            source.parent.mkdir(parents=True)
            target.parent.mkdir(parents=True)
            source.write_text(
                "from .pipeline.orchestrator import run_pipeline as _run_pipeline\n"
                "def run_pipeline(config):\n"
                "    return _run_pipeline(config, mode='api')\n",
                encoding="utf-8",
            )
            target.write_text(
                "def run_pipeline(config, mode='api'):\n"
                "    return config\n",
                encoding="utf-8",
            )
            candidate = {
                "edge_id": "relative-import-edge",
                "caller": "docling_graph.pipeline.run_pipeline",
                "callsite": "_run_pipeline(config, mode='api')",
                "boundary_callsite": "docling_graph/pipeline.py:3:run_pipeline:_run_pipeline(config, mode='api')",
                "callee": "docling_graph.pipeline.orchestrator.run_pipeline#line_1",
                "callee_kind": "real_function",
                "target": {"file": "docling_graph/pipeline/orchestrator.py", "line": 1, "function": "run_pipeline", "args": ["config", "mode"]},
                "confidence": 0.8,
                "guards": ["the relative import binds _run_pipeline to the orchestrator definition"],
                "guard_evidence": [{"condition": "relative import alias resolves to target module", "evidence": {"file": "docling_graph/pipeline.py", "line": 1, "code": "from .pipeline.orchestrator import run_pipeline as _run_pipeline"}}],
                "evidence": ["relative import and concrete target agree"],
                "contract": {"effects": [{"kind": "add_call_edge", "from": "caller", "to": "docling_graph.pipeline.orchestrator.run_pipeline#line_1", "at": "_run_pipeline(config, mode='api')"}]},
            }
            candidates = {"dataset_dir": str(dataset), "candidate_edges": [candidate]}
            evidence = {
                "source": {"path": str(source), "file": "docling_graph/pipeline.py", "line": 3},
                "sink": {"path": str(target), "file": "docling_graph/pipeline/orchestrator.py", "line": 1},
                "local_structure_evidence": {"connectivity_candidates": []},
            }
            normalized = normalize_ccec_callsites(candidates, evidence)
            path = root / "candidates.json"
            path.write_text(json.dumps(normalized), encoding="utf-8")
            report = validate_ccec_candidates(path, root / "validation.json")

        self.assertFalse(normalized.get("normalization_rejections"))
        self.assertEqual(report["status"], "accepted")

    def test_rebound_class_method_gets_canonical_callsite_and_concrete_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            (dataset / "poc").mkdir(parents=True)
            (dataset / "pkg").mkdir()
            driver = dataset / "poc" / "driver.py"
            driver.write_text(
                "def driver(value):\n"
                "    wrapper = Wrapper()\n"
                "    return wrapper.deserialize(value)\n",
                encoding="utf-8",
            )
            target = dataset / "pkg" / "serializer.py"
            target.write_text(
                "class JsonPickleSerializer:\n"
                "    def deserialize(self, value):\n"
                "        return pickle.loads(value)\n",
                encoding="utf-8",
            )
            candidates = {
                "case_id": "test-rebound-method",
                "dataset_dir": str(dataset),
                "candidate_edges": [{
                    "edge_id": "edge-1",
                    "caller": "driver",
                    "callsite": "poc/driver.py:3",
                    "boundary_callsite": "poc/driver.py:3",
                    "callee": "pkg.serializer.JsonPickleSerializer.deserialize#line_2",
                    "callee_kind": "rebound_function",
                    "target": {
                        "file": "pkg/serializer.py",
                        "line": 2,
                        "function": "JsonPickleSerializer.deserialize",
                        "args": ["self", "value"],
                    },
                    "confidence": 0.8,
                    "guards": ["wrapper.deserialize is the rebound serializer method"],
                    "guard_evidence": [{
                        "condition": "wrapper uses JsonPickleSerializer.deserialize",
                        "derived_from": "test",
                        "evidence": {"file": "poc/driver.py", "line": 3, "code": "wrapper.deserialize(value)"},
                    }],
                    "evidence": ["observed rebound callsite and concrete class method"],
                    "contract": {"effects": [{
                        "kind": "add_call_edge",
                        "from": "driver",
                        "to": "pkg.serializer.JsonPickleSerializer.deserialize#line_2",
                        "at": "wrapper.deserialize(value)",
                    }]},
                }],
            }
            evidence = {
                "source": {"path": str(driver), "file": "poc/driver.py", "line": 3},
                "sink": {"path": str(target), "file": "pkg/serializer.py", "line": 3},
                "local_structure_evidence": {"connectivity_candidates": []},
            }

            normalized = normalize_ccec_callsites(candidates, evidence)
            candidate_path = root / "candidates.json"
            candidate_path.write_text(json.dumps(normalized), encoding="utf-8")
            validation = validate_ccec_candidates(candidate_path, root / "validation.json")

        self.assertEqual(
            normalized["candidate_edges"][0]["boundary_callsite"],
            "poc/driver.py:3:driver:wrapper.deserialize(value)",
        )
        self.assertEqual(validation["status"], "accepted")
        self.assertTrue(validation["edge_results"][0]["checks"]["concrete_target"])

    def test_feedback_injects_only_exact_static_bridge(self):
        contract = {"candidate_edges": [{"edge_id": "first", "callsite": "start()"}]}
        evidence = {"local_structure_evidence": {"connectivity_candidates": [{
            "reason": "source-path helper",
            "boundary_callsite": {
                "file": "pkg/index.py", "line": 35, "function": "download",
                "expr": "self._download_other(url, filename)",
            },
            "suggested_materialized_edges": [{
                "from": "download.self._download_other",
                "to": "pkg.index._download_other#line_40",
                "at": "self._download_other(url, filename)",
                "callee_kind": "real_function",
                "target": {"file": "pkg/index.py", "line": 40, "function": "_download_other", "args": ["self", "url", "filename"]},
            }],
        }]}}
        feedback = {"missing_bridges": [{
            "callsite": {"file": "pkg/index.py", "line": 35},
            "targets": [{"file": "pkg/index.py", "line": 40}],
        }]}

        revised = _add_evidence_backed_ccec_bridges(contract, evidence, feedback)

        self.assertEqual(len(revised["candidate_edges"]), 2)
        self.assertEqual(revised["candidate_edges"][1]["target"]["line"], 40)
        self.assertEqual(
            revised["candidate_edges"][1]["boundary_callsite"],
            "pkg/index.py:35:download:self._download_other(url, filename)",
        )

    def test_feedback_restores_source_callsite_bridge_before_sink_helpers(self):
        contract = {"candidate_edges": [{"edge_id": "downstream", "boundary_callsite": "pkg/mod.py:35:download:helper()"}]}
        evidence = {
            "source": {"file": "app.py", "line": 13, "symbol": "get_user_url", "expr": "url = get_user_url()"},
            "source_forward_slice": {"reached": ["get_user_url"]},
            "local_structure_evidence": {"connectivity_candidates": [{
                "reason": "source value enters a sink-reaching helper",
                "boundary_callsite": {"file": "app.py", "line": 14, "function": "trigger_download", "expr": "PackageIndex()._download_url(url, tmpdir)"},
                "suggested_materialized_edges": [{
                    "from": "trigger_download.PackageIndex._download_url",
                    "to": "setuptools.package_index._download_url#line_20",
                    "at": "PackageIndex()._download_url(url, tmpdir)",
                    "callee_kind": "real_function",
                    "target": {"file": "setuptools/package_index.py", "line": 20, "function": "_download_url", "args": ["self", "url", "filename"]},
                }],
                "sink_reaching_definitions": [{"sink_path": ["self._download_other(url, filename)", "open(filename, \"wb\")"]}],
            }]},
        }
        feedback = {"missing_bridges": [{"callsite": {"file": "pkg/mod.py", "line": 35}, "targets": []}]}
        self.assertEqual(len(_evidence_pack_candidates(evidence)), 1)

        revised = _add_evidence_backed_ccec_bridges(contract, evidence, feedback)

        self.assertEqual(len(revised["candidate_edges"]), 2)
        source_bridge = revised["candidate_edges"][1]
        self.assertEqual(source_bridge["boundary_callsite"], "app.py:14:trigger_download:PackageIndex()._download_url(url, tmpdir)")

    def test_runtime_unmaterialized_bridge_is_added_from_static_evidence(self):
        callsite = {"file": "pkg/stage.py", "line": 19, "function": "run", "expr": "stage.execute(context)"}
        target = {"file": "pkg/stages.py", "line": 44, "function": "execute", "args": ["self", "context"]}
        evidence = {"local_structure_evidence": {"connectivity_candidates": [{
            "boundary_callsite": callsite,
            "reason": "source corridor stage dispatch",
            "sink_reaching_definitions": [{"sink_path": ["handler.load(source)", "requests.get(source)"]}],
            "suggested_materialized_edges": [{
                "from": "run.stage.execute", "to": "pkg.stages.execute#line_44", "at": callsite["expr"],
                "callee_kind": "real_function", "target": target,
            }],
        }]}}
        feedback = {"unmaterialized_bridge_candidates": [{
            "boundary_callsite": callsite,
            "suggested_materialized_edges": [{"to": "pkg.stages.execute#line_44", "target": target}],
        }]}

        revised = _add_evidence_backed_ccec_bridges({"candidate_edges": []}, evidence, feedback)

        self.assertEqual(len(revised["candidate_edges"]), 1)
        self.assertEqual(revised["candidate_edges"][0]["target"]["file"], "pkg/stages.py")

    def test_reviewed_bridge_survives_a_later_llm_revision(self):
        bridge = {"edge_id": "feedback_bridge_pkg_index_py_35_0", "callsite": "self._download_other(url, filename)"}
        previous = {"candidate_edges": [bridge]}
        current = {"candidate_edges": [{"edge_id": "other"}]}

        revised = _preserve_reviewed_ccec_bridges(
            current,
            previous,
            {"status": "accepted"},
            {"status": "accepted"},
        )

        self.assertEqual([edge["edge_id"] for edge in revised["candidate_edges"]], ["other", bridge["edge_id"]])

    def test_mixed_review_keeps_only_supported_edges(self):
        contract = {"candidate_edges": [{"edge_id": "good"}, {"edge_id": "bad"}]}
        review = {"status": "rejected", "reviews": [
            {"edge_id": "good", "verdict": "supported"},
            {"edge_id": "bad", "verdict": "contradicted"},
        ]}

        subset = _supported_ccec_subset(contract, review)

        self.assertEqual([edge["edge_id"] for edge in subset["candidate_edges"]], ["good"])
        self.assertEqual(subset["review_pruned_edge_ids"], ["bad"])

    def test_validation_feedback_adds_only_the_matching_evidence_bridge(self):
        contract = {"candidate_edges": [{"edge_id": "existing", "callsite": "existing()"}]}
        evidence = {
            "local_structure_evidence": {"connectivity_candidates": [{
                "reason": "sink-reaching helper boundary",
                "boundary_callsite": {
                    "file": "pkg/index.py", "line": 35, "function": "download",
                    "expr": "self._download_other(url, filename)",
                },
                "suggested_materialized_edges": [{
                    "from": "download.self._download_other",
                    "to": "pkg.index._download_other#line_40",
                    "at": "self._download_other(url, filename)",
                    "callee_kind": "real_function",
                    "target": {"file": "pkg/index.py", "line": 40, "function": "_download_other", "args": ["self", "url", "filename"]},
                }],
            }]},
        }
        feedback = {"missing_bridges": [{
            "callsite": {"file": "pkg/index.py", "line": 35},
            "targets": [{"file": "pkg/index.py", "line": 40}],
        }]}

        result = _add_evidence_backed_ccec_bridges(contract, evidence, feedback)

        self.assertEqual(len(result["candidate_edges"]), 2)
        bridge = result["candidate_edges"][1]
        self.assertEqual(bridge["target"]["line"], 40)
        self.assertEqual(bridge["boundary_callsite"], "pkg/index.py:35:download:self._download_other(url, filename)")
