import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lapis.contract_review import _parse_reviews, review_contract
from lapis.e2e import (
    _deduplicate_ctpc_edges,
    _ensure_ctpc_from_static_candidates,
    _runtime_requires_ctpc,
    _static_candidate_matches_kind,
    _validate_closed_loop,
)


def ccec_edge(edge_id, file="pkg/a.py", line=4, function="dispatch"):
    return {
        "edge_id": edge_id,
        "target": {"file": file, "line": line, "function": function},
    }


def ccec_review(edge_id, verdict="supported", file="pkg/a.py", line=4, function="dispatch"):
    return {
        "edge_id": edge_id,
        "positive_example": {"scenario": "exact receiver dispatch", "expected": "link_or_flow"},
        "negative_example": {"scenario": "different receiver", "expected": "no_link_or_flow"},
        "evidence_refs": [f"{file}:{line}"],
        "reviewed_target": {"file": file, "line": line, "function": function},
        "verdict": verdict,
        "reason": "the cited target matches the candidate edge",
    }


class ContractReviewTests(unittest.TestCase):
    def test_runtime_proven_source_assignment_does_not_require_static_path_edge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_text = "payload = source()\nSink(payload)\n"
            source_path = root / "case.py"
            source_path.write_text(source_text, encoding="utf-8")
            probe = {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "accepted",
                "accepted": True,
                "source": {
                    "kind": "assignment_call",
                    "file": "case.py",
                    "line": 1,
                    "symbol": "payload",
                    "call": "source",
                    "assignment_observed": True,
                    "call_return_identity_matches_assignment": True,
                    "selected_identity_observed": True,
                    "sha256": hashlib.sha256(source_text.encode("utf-8")).hexdigest(),
                },
                "sink": {
                    "source_identity_at_argument": True,
                    "invocation_count": 1,
                },
            }
            edge = {
                "edge_id": "runtime-source-assignment",
                "event": "assignment",
                "pattern": {
                    "kind": "static_evidence_transfer",
                    "operator": "call_result_to_assignment",
                    "source_symbol": "source()",
                    "target_access_path": "payload",
                },
                "from": {"fact": "generic_fact", "expr": "source()"},
                "to": {
                    "fact": "generic_fact",
                    "expr": "payload",
                    "access_path": "payload",
                },
                "evidence": {
                    "file": "case.py",
                    "line": 1,
                    "code": "payload = source()",
                },
            }
            review = {
                "status": "accepted",
                "reviews": [{
                    "edge_id": edge["edge_id"],
                    "positive_example": {
                        "scenario": "the configured source call result is assigned to payload",
                        "expected": "link_or_flow",
                    },
                    "negative_example": {
                        "scenario": "payload is assigned an unrelated value",
                        "expected": "no_link_or_flow",
                    },
                    "evidence_refs": ["case.py:1"],
                    "verdict": "supported",
                    "reason": "the accepted runtime probe observes this exact assignment and source identity at the sink",
                }],
            }

            checked, missing = _parse_reviews(
                review,
                [edge],
                kind="ctpc",
                evidence={"runtime_probe": probe},
                dataset_root=root,
            )

        self.assertEqual(missing, [])
        self.assertEqual(checked[0]["verdict"], "supported")
        self.assertEqual(
            checked[0]["core_runtime_source_assignment_witness"]["file"],
            "case.py",
        )

    def test_call_result_assignment_without_runtime_or_static_witness_stays_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_text = "payload = source()\nSink(payload)\n"
            (root / "case.py").write_text(source_text, encoding="utf-8")
            edge = {
                "edge_id": "unwitnessed-source-assignment",
                "event": "assignment",
                "pattern": {
                    "kind": "static_evidence_transfer",
                    "operator": "call_result_to_assignment",
                    "source_symbol": "source()",
                    "target_access_path": "payload",
                },
                "from": {"fact": "generic_fact", "expr": "source()"},
                "to": {
                    "fact": "generic_fact",
                    "expr": "payload",
                    "access_path": "payload",
                },
                "evidence": {
                    "file": "case.py",
                    "line": 1,
                    "code": "payload = source()",
                },
            }
            review = {
                "status": "accepted",
                "reviews": [{
                    "edge_id": edge["edge_id"],
                    "positive_example": {
                        "scenario": "the configured source call result is assigned to payload",
                        "expected": "link_or_flow",
                    },
                    "negative_example": {
                        "scenario": "payload is assigned an unrelated value",
                        "expected": "no_link_or_flow",
                    },
                    "evidence_refs": ["case.py:1"],
                    "verdict": "supported",
                    "reason": "the source assignment must have an independent witness",
                }],
            }

            checked, missing = _parse_reviews(
                review,
                [edge],
                kind="ctpc",
                evidence={"static_dataflow_graph": {"path_found": False}},
                dataset_root=root,
            )

        self.assertEqual(missing, [])
        self.assertEqual(checked[0]["verdict"], "unknown")

    def test_static_candidate_kind_must_match_cited_syntax(self):
        self.assertFalse(_static_candidate_matches_kind({
            "kind": "percent_mapping_key",
            "evidence": "sequence = (sequence + 1) % 256",
        }))
        self.assertFalse(_static_candidate_matches_kind({
            "kind": "percent_mapping_key",
            "evidence": "query = query % escaped_args",
        }))
        self.assertFalse(_static_candidate_matches_kind({
            "kind": "percent_mapping_key",
            "evidence": "title = '%s %s' % (prefix, value)",
        }))

    def test_ctpc_edge_deduplication_uses_relation_and_edge_id(self):
        edge = {
            "edge_id": "edge-1",
            "pattern": {"kind": "direct_assignment"},
            "from": {"expr": "source"},
            "to": {"access_path": "target"},
            "evidence": {"file": "pkg/a.py", "line": 7},
        }
        duplicate = {**edge, "edge_id": "edge-2"}
        self.assertEqual(_deduplicate_ctpc_edges([edge, duplicate, edge]), [edge])

    def test_unrelated_open_in_backward_slice_does_not_create_filesystem_edges(self):
        contract = {"propagation_edges": [], "applies_to": {"risk_kind": "ssrf"}}
        evidence = {
            "sink": {"callee": "urllib.request.urlopen", "expr": "request.urlopen(url)"},
            "sink_backward_slice": {"observations": [{"expr": "with open(cache) as handle"}]},
        }

        completed = _ensure_ctpc_from_static_candidates(contract, evidence)

        self.assertFalse(any(
            str(edge.get("edge_id") or "").startswith("static-filesystem-")
            for edge in completed.get("propagation_edges") or []
        ))

    def test_static_source_anchor_is_emitted_for_traceable_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "url = source()\nitems = [url]\nsink(items)\n", encoding="utf-8")
            evidence = {
                "source": {"path": "case.py", "file": "case.py", "line": 1,
                           "symbol": "url", "expr": "url = source()"},
                "sink": {"file": "case.py", "line": 3, "callee": "sink", "expr": "sink(items)"},
                "static_dataflow_graph": {
                    "path_found": True,
                    "source_node": "case.py::source:url",
                    "path_edges": [
                        {"edge_id": "source", "kind": "source_anchor", "evidence": {
                            "file": "case.py", "line": 1, "code": "url = source()"}},
                        {"edge_id": "sink", "kind": "sink_argument", "evidence": {
                            "file": "case.py", "line": 3, "code": "sink(items)"}},
                    ],
                },
            }
            contract = {"propagation_edges": [{
                "edge_id": "sink-edge", "event": "sink",
                "pattern": {"kind": "sink_argument", "callee": "sink", "argument_index": 0},
                "from": {"fact": "tainted_symbol", "expr": "items"},
                "to": {"fact": "sink_reached_value", "expr": "items"},
                "evidence": {"file": "case.py", "line": 3, "code": "sink(items)"},
            }]}
            completed = _ensure_ctpc_from_static_candidates(contract, evidence, case_dir=root)
        source_edges = [edge for edge in completed["propagation_edges"] if edge["event"] == "source"]
        self.assertEqual(len(source_edges), 1)
        self.assertEqual(source_edges[0]["evidence"]["file"], "case.py")
        self.assertEqual(source_edges[0]["evidence"]["line"], 1)

    def test_consumed_ccec_with_propagation_feedback_advances_to_ctpc(self):
        run = {"contract_consumption": {"ccec": {"status": "materialized_call_edge_consumed"}}}
        attempts = [{"feedback": {"failure_kind": "propagation_gap_after_ccec"}}]
        self.assertTrue(_runtime_requires_ctpc(run, attempts))
        self.assertFalse(_runtime_requires_ctpc(run, [{"feedback": {"failure_kind": "no_graph_progress"}}]))

    def test_closed_loop_requires_independent_reviews(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "lapis.e2e.validate_finding_trace", return_value={"accepted": True}
        ):
            root = Path(tmp)
            case = root / "case.json"
            case.write_text("{}", encoding="utf-8")
            report_dir = root / "scan"
            report_dir.mkdir()
            (report_dir / "report.sarif").write_text("{}", encoding="utf-8")
            final_run = {
                "result": "finding", "returncode": 0,
                "report_dir": str(report_dir),
                "contract_consumption": {
                    "ccec": {"materializedMatched": 1, "verifiedMaterializedEdgeCount": 1,
                             "applicationReliable": True},
                    "ctpc": {"forcedFindings": 1},
                },
            }
            accepted = _validate_closed_loop(
                case_path=case,
                inference_case={},
                final_run=final_run,
                ccec_required=True,
                ctpc_required=True,
                oracle_accessed=False,
                out_dir=root,
                ccec_review={"status": "accepted"},
                ctpc_review={"status": "accepted"},
                runtime_path_proven=True,
            )
            rejected = _validate_closed_loop(
                case_path=case,
                inference_case={},
                final_run=final_run,
                ccec_required=True,
                ctpc_required=True,
                oracle_accessed=False,
                out_dir=root,
                ccec_review={"status": "accepted"},
                ctpc_review={"status": "unknown"},
                runtime_path_proven=True,
            )

        self.assertTrue(accepted["accepted"])
        self.assertNotIn("ctpc_three_way_when_required", accepted["checks"])
        self.assertFalse(rejected["accepted"])
        self.assertIn("ctpc_llm_b_review_when_required", rejected["failures"])

    def test_accepts_only_complete_supported_edge_reviews(self):
        contract = {"propagation_edges": [
            {"edge_id": "edge-1", "from": "value", "to": "result"},
            {"edge_id": "edge-2", "from": "result", "to": "sink.arg0"},
        ]}
        response = {
            "reviews": [
                {
                    "edge_id": edge_id,
                    "positive_example": {"scenario": "input reaches output", "expected": "link_or_flow"},
                    "negative_example": {"scenario": "unrelated input is used", "expected": "no_link_or_flow"},
                    "evidence_refs": ["pkg/module.py:10"],
                    "verdict": "supported",
                    "reason": "the supplied assignment supports this edge",
                }
                for edge_id in ("edge-1", "edge-2")
            ],
            "summary": "both edges are supported",
        }
        with tempfile.TemporaryDirectory() as tmp, patch(
            "lapis.contract_review.chat_text", return_value=json.dumps(response)
        ) as model:
            dataset = Path(tmp) / "dataset"
            dataset.mkdir()
            (dataset / "module.py").write_text(
                "class Receiver(Base):\n    pass\n\nreceiver.run(value)\n", encoding="utf-8")
            contract["dataset_dir"] = str(dataset)
            contract["propagation_edges"][0]["callsite"] = "module.py:4"
            report = review_contract(
                kind="ctpc",
                contract=contract,
                evidence={"case_id": "hidden-case", "cve": "CVE-2099-1234", "source": {"expr": "value"}},
                config=SimpleNamespace(model="reviewer"),
                out_path=Path(tmp) / "review.json",
            )
            prompt = model.call_args.args[0]

        self.assertEqual(report["status"], "accepted")
        self.assertNotIn("hidden-case", prompt)
        self.assertNotIn("CVE-2099-1234", prompt)
        self.assertIn("class Receiver(Base)", prompt)

    def test_unknown_or_missing_edge_review_is_not_accepted(self):
        contract = {"candidate_edges": [ccec_edge("edge-1"), ccec_edge("edge-2")]}
        response = {
            "reviews": [ccec_review("edge-1", verdict="unknown")],
            "summary": "insufficient evidence",
        }
        with tempfile.TemporaryDirectory() as tmp, patch(
            "lapis.contract_review.chat_text", return_value=json.dumps(response)
        ):
            report = review_contract(
                kind="ccec", contract=contract, evidence={},
                config=SimpleNamespace(model="reviewer"),
                out_path=Path(tmp) / "review.json",
            )

        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["missing_edge_ids"], ["edge-2"])

    def test_malformed_batch_retries_each_edge_independently(self):
        contract = {"candidate_edges": [ccec_edge("edge-1"), ccec_edge("edge-2")]}
        def review(edge_id):
            return json.dumps({"reviews": [ccec_review(edge_id)]})
        with tempfile.TemporaryDirectory() as tmp, patch(
                "lapis.contract_review.chat_text",
            side_effect=["not json", review("edge-1"), review("edge-2")],
        ):
            report = review_contract(
                kind="ccec", contract=contract,
                evidence={}, config=SimpleNamespace(model="reviewer"), out_path=Path(tmp) / "review.json",
            )
        self.assertEqual(report["status"], "accepted")
        self.assertEqual(report["review_mode"], "single_edge_retry")

    def test_contradicted_edge_rejects_contract(self):
        response = {
            "reviews": [ccec_review("edge-1", verdict="contradicted")],
            "summary": "edge is contradicted",
        }
        with tempfile.TemporaryDirectory() as tmp, patch(
            "lapis.contract_review.chat_text", return_value=json.dumps(response)
        ):
            report = review_contract(
                kind="ccec", contract={"candidate_edges": [ccec_edge("edge-1")]},
                evidence={}, config=SimpleNamespace(model="reviewer"),
                out_path=Path(tmp) / "review.json",
            )

        self.assertEqual(report["status"], "rejected")


if __name__ == "__main__":
    unittest.main()
