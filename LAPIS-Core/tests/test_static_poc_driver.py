import json
import tempfile
import unittest
from pathlib import Path

from lapis.e2e import (
    _add_static_path_missing_call_edges,
    _detect_static_poc_lifecycle_driver,
    _prepare_static_poc_driver_rule,
    _ctpc_gate_early_stop_reason,
    _static_poc_ctpc_admissible,
)
from lapis.ccec_execution import _uast_call_expression_from_source


class StaticPocLifecycleDriverTests(unittest.TestCase):
    def _make_case(self, root: Path, sink_receiver: str = "response") -> dict:
        dataset = root / "dataset"
        package = dataset / "pkg"
        poc_dir = dataset / "poc"
        package.mkdir(parents=True)
        poc_dir.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        source_text = (
            "from pkg.responses import Response\n"
            "\n"
            "class Source:\n"
            "    async def handle(self, path: str) -> Response:\n"
            "        return Response(file_path=path)\n"
        )
        sink_text = (
            "class Response:\n"
            "    def __init__(self, file_path: str):\n"
            "        self.file_path = file_path\n"
            "        self.adapter = Adapter()\n"
            "\n"
            "    async def send_body(self, send, receive):\n"
            "        async with await self.adapter.open(self.file_path) as file:\n"
            "            return await file.read()\n"
        )
        poc_text = (
            "from pkg.handlers import Source\n"
            "from pkg.responses import Response\n"
            "\n"
            "async def driver(path):\n"
            "    source = Source()\n"
            "    response: Response = await Source.handle(source, path=path)\n"
            "    await Response.send_body(" + sink_receiver + ", send=None, receive=None)\n"
        )
        source_path = package / "handlers.py"
        sink_path = package / "responses.py"
        poc_path = poc_dir / "driver.py"
        source_path.write_text(source_text, encoding="utf-8")
        sink_path.write_text(sink_text, encoding="utf-8")
        poc_path.write_text(poc_text, encoding="utf-8")
        source_line = source_text.splitlines().index("    async def handle(self, path: str) -> Response:") + 1
        sink_line = sink_text.splitlines().index("        async with await self.adapter.open(self.file_path) as file:") + 1
        rule_path = root / "rule.json"
        original_rule = [{
            "checkerIds": ["taint_flow_python_input"],
            "entrypoints": [
                {"filePath": "/pkg/handlers.py", "functionName": "handle"},
                {"filePath": "/pkg/responses.py", "functionName": "send_body"},
                {"filePath": "/pkg/other.py", "functionName": "other"},
            ],
            "sources": {"TaintSource": [{"path": "path"}]},
            "sinks": {"FuncCallTaintSink": [{"fsig": "self.adapter.open"}]},
        }]
        rule_path.write_text(json.dumps(original_rule), encoding="utf-8")
        return {
            "dataset_dir": str(dataset),
            "rule_file": str(rule_path),
            "source": {"file": "pkg/handlers.py", "line": source_line, "symbol": "path"},
            "sink": {"file": "pkg/responses.py", "line": sink_line, "callee": "self.adapter.open"},
            "analysis_scope": {"manifest_entrypoint": "handle"},
        }

    def test_detects_exact_source_return_and_sink_receiver_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = self._make_case(Path(tmp))

            driver = _detect_static_poc_lifecycle_driver(case)

        self.assertIsNotNone(driver)
        self.assertEqual(driver["status"], "accepted_static_driver")
        self.assertFalse(driver["runtime_execution_claimed"])
        self.assertEqual(driver["source"]["function"], "handle")
        self.assertEqual(driver["returned_object"]["variable"], "response")
        self.assertEqual(driver["sink_dispatch"]["function"], "send_body")
        self.assertEqual(driver["entrypoint"]["file"], "poc/driver.py")

    def test_rejects_sink_call_on_a_different_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = self._make_case(Path(tmp), sink_receiver="other_response")

            driver = _detect_static_poc_lifecycle_driver(case)

        self.assertIsNone(driver)

    def test_prepares_run_local_rule_without_overwriting_manifest_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = self._make_case(root)
            inference_case_path = root / "run" / "inputs" / "case.inference.json"
            inference_case_path.parent.mkdir(parents=True)
            inference_case_path.write_text(json.dumps(case), encoding="utf-8")
            original_rule_path = Path(case["rule_file"])

            driver = _prepare_static_poc_driver_rule(case, inference_case_path, root / "run")

            self.assertIsNotNone(driver)
            run_rule_path = Path(case["rule_file"])
            self.assertNotEqual(run_rule_path, original_rule_path)
            self.assertTrue(run_rule_path.is_file())
            self.assertEqual(
                json.loads(original_rule_path.read_text(encoding="utf-8"))[0]["entrypoints"][1]["functionName"],
                "send_body",
            )
            run_rule = json.loads(run_rule_path.read_text(encoding="utf-8"))[0]
            entries = run_rule["entrypoints"]
            self.assertFalse(any(entry.get("functionName") == "send_body" for entry in entries))
            self.assertTrue(any(entry.get("filePath") == "/poc/driver.py" for entry in entries))
            self.assertTrue(any(entry.get("filePath") == "/pkg/other.py" for entry in entries))
            saved_case = json.loads(inference_case_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved_case["analysis_scope"]["static_poc_lifecycle_driver"]["evidence_kind"],
                "explicit_poc_source_return_to_sink_receiver",
            )

    def _ctpc_fixture(self, root: Path):
        evidence_path = root / "evidence.json"
        evidence_path.write_text(
            json.dumps({"static_dataflow_graph": {"path_found": True}}), encoding="utf-8"
        )
        report_dir = root / "post-ccec"
        report_dir.mkdir()
        (report_dir / "scan_summary.json").write_text(
            json.dumps({
                "ruleConfig": [{
                    "entrypoints": [{
                        "filePath": "/poc/driver.py",
                        "functionName": "driver",
                    }]
                }],
                "markedSourceCount": 1,
                "matchedSinkCount": 1,
            }), encoding="utf-8"
        )
        inference_case = {
            "analysis_scope": {
                "static_poc_lifecycle_driver": {
                    "status": "accepted_static_driver",
                    "runtime_execution_claimed": False,
                    "entrypoint": {"file": "poc/driver.py", "function": "driver"},
                }
            }
        }
        post_ccec_run = {
            "report_dir": str(report_dir),
            "contract_consumption": {
                "ccec": {
                    "applicationReliable": True,
                    "verifiedMaterializedEdgeCount": 1,
                    "postCcecSinkReached": True,
                }
            },
        }
        return inference_case, evidence_path, post_ccec_run, {"status": "accepted"}

    def test_admits_ctpc_only_after_reviewed_consumed_ccec_and_post_sink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inference_case, evidence_path, post_ccec_run, review = self._ctpc_fixture(Path(tmp))

            admitted = _static_poc_ctpc_admissible(
                inference_case, evidence_path, post_ccec_run, review
            )

        self.assertTrue(admitted)

    def test_blocks_ctpc_when_ccec_was_not_reliably_consumed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inference_case, evidence_path, post_ccec_run, review = self._ctpc_fixture(Path(tmp))
            post_ccec_run["contract_consumption"]["ccec"]["applicationReliable"] = False

            admitted = _static_poc_ctpc_admissible(
                inference_case, evidence_path, post_ccec_run, review
            )

        self.assertFalse(admitted)

    def test_stops_after_reviewed_ccec_finding_with_accepted_trace(self) -> None:
        post_ccec_run = {
            "returncode": 0,
            "result": "finding",
            "trace_quality": {"endpointValidation": {"accepted": True}},
            "contract_consumption": {
                "ccec": {
                    "applicationReliable": True,
                    "verifiedMaterializedEdgeCount": 1,
                }
            },
        }

        reason = _ctpc_gate_early_stop_reason(post_ccec_run, {"status": "accepted"})

        self.assertEqual(reason, "ccec_finding_and_trace_accepted")

    def test_does_not_stop_after_unaccepted_ccec_trace(self) -> None:
        post_ccec_run = {
            "returncode": 0,
            "result": "finding",
            "trace_quality": {"endpointValidation": {"accepted": False}},
            "contract_consumption": {
                "ccec": {
                    "applicationReliable": True,
                    "verifiedMaterializedEdgeCount": 1,
                }
            },
        }

        reason = _ctpc_gate_early_stop_reason(post_ccec_run, {"status": "accepted"})

        self.assertIsNone(reason)

    def test_explicit_prepared_ctpc_replay_overrides_ccec_early_stop(self) -> None:
        post_ccec_run = {
            "returncode": 0,
            "result": "finding",
            "trace_quality": {"endpointValidation": {"accepted": True}},
            "contract_consumption": {
                "ccec": {
                    "applicationReliable": True,
                    "verifiedMaterializedEdgeCount": 1,
                }
            },
        }

        reason = _ctpc_gate_early_stop_reason(
            post_ccec_run, {"status": "accepted"}, replay_prepared_ctpc=True
        )

        self.assertIsNone(reason)

    def _static_path_fixture(self, root: Path):
        source_dir = root / "pkg"
        source_dir.mkdir(parents=True)
        source_text = (
            "from pkg.response import Response\n"
            "\n"
            "def handle(path):\n"
            "    derived_path = path\n"
            "    return Response(file_path=derived_path)\n"
        )
        response_text = (
            "class Response:\n"
            "    def __init__(self, file_path):\n"
            "        self.file_path = file_path\n"
        )
        source_path = source_dir / "source.py"
        (source_dir / "response.py").write_text(response_text, encoding="utf-8")
        source_path.write_text(source_text, encoding="utf-8")
        line = source_text.splitlines().index("    return Response(file_path=derived_path)") + 1
        evidence = {
            "static_dataflow_graph": {
                "nodes": [{"id": "derived", "access_path": "derived_path"}],
                "path_edges": [{
                    "edge_id": "dfg-1-keyword_argument_to_parameter",
                    "kind": "keyword_argument_to_parameter",
                    "resolution": "unique",
                    "callee": "Response",
                    "formal_parameter": "file_path",
                    "keyword": "file_path",
                    "from": "derived",
                    "evidence": {"file": "pkg/source.py", "line": line},
                }],
            },
            "call_boundary_diagnostics": {"boundaries": [{
                "file": "pkg/source.py",
                "line": line,
                "expr": "Response(file_path=derived_path)",
                "status": "missing_graph_edge",
                "caller_graph_reachable_from_source": True,
            }]},
            "local_structure_evidence": {"scoped_function_evidence": {"functions": [{
                "file": "pkg/response.py",
                "line": 2,
                "name": "__init__",
                "owner_class": "Response",
                "definition_identity": "pkg.response.Response.__init__",
                "args": ["self", "file_path"],
            }]}},
        }
        return source_path, evidence

    def test_materializes_exact_constructor_edge_from_static_path_and_missing_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, evidence = self._static_path_fixture(root)

            contract = _add_static_path_missing_call_edges(
                {"candidate_edges": []}, evidence, dataset_dir=root
            )

        self.assertEqual(len(contract["candidate_edges"]), 1)
        edge = contract["candidate_edges"][0]
        self.assertEqual(edge["edge_id"], "static-path-call-5-Response")
        self.assertEqual(edge["callee"], "pkg.response.Response.__init__#line_2")
        self.assertEqual(edge["target"]["function"], "__init__")
        self.assertEqual(edge["engine_callsite_expr"], "Response(var file_path:any=derived_path)")
        self.assertEqual(edge["ccec_location_source"], "static_path_missing_callgraph_boundary")

    def test_does_not_materialize_constructor_without_source_reachable_missing_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, evidence = self._static_path_fixture(root)
            evidence["call_boundary_diagnostics"]["boundaries"][0]["caller_graph_reachable_from_source"] = False

            contract = _add_static_path_missing_call_edges(
                {"candidate_edges": []}, evidence, dataset_dir=root
            )

        self.assertEqual(contract["candidate_edges"], [])

    def test_renders_exact_uast_constructor_callsite(self) -> None:
        rendered = _uast_call_expression_from_source("Response(file_path=derived_path)")

        self.assertEqual(rendered, "Response(var file_path:any=derived_path)")


if __name__ == "__main__":
    unittest.main()
