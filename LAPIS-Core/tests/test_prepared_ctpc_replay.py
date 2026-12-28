import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from lapis.e2e import (
    _load_runtime_probe_seed,
    _prepared_ctpc_replay_admission,
    _runtime_probe_ccec_admissible,
    _reuse_review_if_inputs_match,
)


class PreparedCtpcReplayTests(unittest.TestCase):
    def test_accepted_saved_probe_can_route_when_baseline_sink_is_missing(self):
        case = {
            "runtime_probe_invocation": {"entrypoint": "driver"},
            "source": {"file": "poc.py"},
            "sink": {"file": "lib.py"},
        }
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {"source_hit": True, "sink_hit": False},
        }
        diagnosis = {
            "diagnosis": {
                "next_step": "defer",
                "predicted_gap_type": "connectivity_gap",
                "evidence_features": {
                    "source_hit": True,
                    "sink_hit": False,
                    "explicit_corridor_open": True,
                    "complete_taint_path_found": False,
                    "static_dataflow_path_proven": False,
                    "callgraph_path_proven": False,
                },
            }
        }

        self.assertTrue(_runtime_probe_ccec_admissible(True, case, gate, diagnosis, True))
        self.assertFalse(_runtime_probe_ccec_admissible(True, case, gate, diagnosis, False))

    def test_frozen_review_matches_object_and_string_boundary_callsite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pkg").mkdir()
            (root / "pkg" / "caller.py").write_text("\n" * 9 + "self._construct()\n", encoding="utf-8")
            seed_contract_path = root / "CCEC-seed.json"
            review_path = root / "CCEC-review.json"
            evidence_path = root / "evidence.json"
            seed_contract_path.write_text(json.dumps({
                "dataset_dir": str(root),
                "candidate_edges": [{
                    "edge_id": "edge-1",
                    "caller": "Caller.run",
                    "callsite": "pkg/caller.py:10",
                    "boundary_callsite": {
                        "file": "pkg/caller.py", "line": 10,
                        "function": "run", "expr": "self._construct()",
                    },
                    "ccec_location_source": "runtime_observed_source_bridge",
                    "target": {"file": "pkg/target.py", "line": 20, "function": "_construct"},
                }],
            }), encoding="utf-8")
            review_path.write_text(json.dumps({
                "kind": "ccec", "status": "accepted",
                "reviews": [{
                    "edge_id": "edge-1",
                    "positive_example": {"scenario": "the exact constructor call is reached", "expected": "link_or_flow"},
                    "negative_example": {"scenario": "a different receiver is used", "expected": "no_link_or_flow"},
                    "evidence_refs": ["pkg/target.py:20"],
                    "verdict": "supported",
                    "reason": "The exact target is cited.",
                }],
            }), encoding="utf-8")
            evidence_path.write_text(json.dumps({"evidence": "seed"}), encoding="utf-8")
            current_contract = {
                "dataset_dir": str(root),
                "candidate_edges": [{
                    "edge_id": "edge-1",
                    "caller": "Caller.run",
                    "callsite": "self._construct()",
                    "boundary_callsite": "pkg/caller.py:10:run:self._construct()",
                    "ccec_location_source": "unique_source_ast",
                    "target": {"file": "pkg/target.py", "line": 20, "function": "_construct"},
                }],
            }

            review = _reuse_review_if_inputs_match(
                kind="ccec",
                review_path=review_path,
                seed_contract_path=seed_contract_path,
                seed_evidence_path=evidence_path,
                contract=current_contract,
                evidence={"evidence": "fresh"},
                allow_frozen_source_match=True,
            )

        self.assertIsNotNone(review)
        self.assertEqual(review["status"], "accepted")

    def test_runtime_probe_seed_checks_endpoints_and_file_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "app.py"
            sink = root / "storage.py"
            source.write_text("def entry(value):\n    return value\n", encoding="utf-8")
            sink.write_text("def open_file(path):\n    return path\n", encoding="utf-8")
            probe = {
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "accepted",
                "accepted": True,
                "source": {
                    "kind": "entrypoint_parameter",
                    "file": "app.py",
                    "line": 1,
                    "symbol": "value",
                    "parameter_binding_observed": True,
                    "parameter_binding_matches_entrypoint_argument": True,
                    "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                },
                "sink": {
                    "file": "storage.py",
                    "line": 1,
                    "callee": "open_file",
                    "argument": "path",
                    "invocation_count": 1,
                    "source_identity_at_argument": True,
                    "sha256": hashlib.sha256(sink.read_bytes()).hexdigest(),
                },
            }
            probe_path = root / "probe.json"
            probe_path.write_text(json.dumps(probe), encoding="utf-8")
            case = {
                "source": {"file": "app.py", "line": 1, "symbol": "value"},
                "sink": {"file": "storage.py", "line": 1, "callee": "open_file", "argument": "path"},
            }

            loaded = _load_runtime_probe_seed(probe_path, case, root)

        self.assertTrue(loaded["accepted"])

    def test_runtime_probe_seed_rejects_stale_source_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def entry(value):\n    return value\n", encoding="utf-8")
            (root / "storage.py").write_text("def open_file(path):\n    return path\n", encoding="utf-8")
            probe_path = root / "probe.json"
            probe_path.write_text(json.dumps({
                "schema_version": "lapis.runtime_identity_probe.v1",
                "status": "accepted",
                "accepted": True,
                "source": {
                    "kind": "entrypoint_parameter", "file": "app.py", "line": 1,
                    "parameter_binding_observed": True,
                    "parameter_binding_matches_entrypoint_argument": True,
                    "sha256": "0" * 64,
                },
                "sink": {
                    "file": "storage.py", "line": 1, "callee": "open_file", "argument": "path",
                    "invocation_count": 1, "source_identity_at_argument": True,
                    "sha256": hashlib.sha256((root / "storage.py").read_bytes()).hexdigest(),
                },
            }), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "source file hash"):
                _load_runtime_probe_seed(
                    probe_path,
                    {
                        "source": {"file": "app.py", "line": 1, "symbol": "value"},
                        "sink": {"file": "storage.py", "line": 1, "callee": "open_file", "argument": "path"},
                    },
                    root,
                )

    def test_explicit_replay_requires_reliable_consumed_ccec(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "CTPC.json"
            contract.write_text("{}", encoding="utf-8")
            run = {
                "contract_consumption": {
                    "ccec": {
                        "applicationReliable": True,
                        "materializedMatched": 1,
                    }
                }
            }

            admitted, reason = _prepared_ctpc_replay_admission(
                enabled=True,
                prepared_contract=contract,
                post_ccec_run=run,
            )

        self.assertTrue(admitted)
        self.assertEqual(reason, "explicit_replay_after_reliable_consumed_ccec")

    def test_replay_is_blocked_when_ccec_was_not_consumed_reliably(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "CTPC.json"
            contract.write_text("{}", encoding="utf-8")
            run = {
                "contract_consumption": {
                    "ccec": {
                        "applicationReliable": False,
                        "materializedMatched": 1,
                    }
                }
            }

            admitted, reason = _prepared_ctpc_replay_admission(
                enabled=True,
                prepared_contract=contract,
                post_ccec_run=run,
            )

        self.assertFalse(admitted)
        self.assertEqual(reason, "ccec_application_not_verified_at_actual_callsite")

    def test_replay_is_opt_in(self):
        admitted, reason = _prepared_ctpc_replay_admission(
            enabled=False,
            prepared_contract=Path("CTPC.json"),
            post_ccec_run={
                "contract_consumption": {
                    "ccec": {
                        "applicationReliable": True,
                        "materializedMatched": 1,
                    }
                }
            },
        )
        self.assertFalse(admitted)
        self.assertEqual(reason, "explicit_prepared_ctpc_replay_not_requested")


if __name__ == "__main__":
    unittest.main()
