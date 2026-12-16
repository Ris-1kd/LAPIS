import tempfile
import unittest
from pathlib import Path

from lapis.cli import _extract_sink_backward, _extract_source_forward, _extract_structure, _generate_candidate_edges
from lapis.e2e import _contains_open_sink, _enforce_strict_contract
from lapis.feedback import derive_pattern_obligations
from lapis.validator import _contract_sample_flow


class BackwardSliceAndContractSampleTests(unittest.TestCase):
    def test_urlopen_is_not_mistaken_for_filesystem_open_sink(self):
        self.assertFalse(_contains_open_sink(["req = urllib.request.urlopen(url)"]))
        self.assertTrue(_contains_open_sink(["open(path, 'wb')"]))

    def test_strict_filter_keeps_source_rooted_edges_and_removes_unrelated_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = {"propagation_edges": [
                {"edge_id":"call", "event":"function_call", "pattern":{"kind":"method_argument_propagation"}, "from":{"expr":"req"}, "to":{"expr":"tarfile.open"}},
                {"edge_id":"bind", "event":"assignment", "pattern":{"kind":"direct_assignment"}, "from":{"expr":"tarfile.open"}, "to":{"expr":"tf"}},
                {"edge_id":"noise", "event":"assignment", "pattern":{"kind":"filesystem_path_assignment"}, "from":{"expr":"url"}, "to":{"expr":"target_dir"}},
            ]}
            evidence = {"source":{"symbol":"req"}, "source_forward_slice":{"reached":["req","tf"]}}
            result = _enforce_strict_contract(contract, Path(tmp)/"ctpc.json", evidence)
            self.assertEqual([e["edge_id"] for e in result["propagation_edges"]], ["call", "bind"])
            self.assertEqual(result["strict_inference_policy"]["removed_unsupported_edges"][0]["edge_id"], "noise")

    def test_joins_forward_and_backward_keyword_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "sample.py"
            source.write_text(
                "def tarball(url, target_dir):\n"
                "    req = source()\n"
                "    with tarfile.open(fileobj=req, mode='r|*') as tf:\n"
                "        tf.extractall(path=target_dir)\n",
                encoding="utf-8",
            )
            fwd = _extract_source_forward(root, root, {"file":"sample.py", "line":2, "symbol":"req"})
            back = _extract_sink_backward(root, root, {"file":"sample.py", "line":4,
                "callee":"tf.extractall", "argument":"tf", "expr":"tf.extractall(path=target_dir)"})
            self.assertIn("req", {name for obs in back["observations"] for name in obs.get("rhs_names", [])})
            structure = _extract_structure(fwd, back)
            edges = _generate_candidate_edges(structure)
            method = next(edge for edge in edges if edge["kind"] == "method_argument_propagation")
            self.assertEqual(method["callee"], "tarfile.open")
            self.assertEqual(method["keyword"], "fileobj")
            self.assertTrue(any(edge["kind"] == "direct_assignment" and edge["to"] == "tf" for edge in edges))
            evidence = {"top_k_edges": edges[:3]}
            obligation = derive_pattern_obligations(evidence, "ctpc")[0]
            self.assertEqual(obligation["keyword"], "fileobj")

    def test_three_way_flow_simulator_checks_keyword_edge_and_receiver_sink(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = Path(tmp) / "case.py"
            code.write_text(
                "def tarball():\n"
                "    req = urllib.request.urlopen(url)\n"
                "    tf = tarfile.open(fileobj=req)\n"
                "    tf.extractall(path=target_dir)\n", encoding="utf-8")
            ctpc = {"propagation_edges": [
                {"edge_id":"call", "event":"function_call", "pattern":{"kind":"method_argument_propagation", "callee":"tarfile.open", "keyword":"fileobj"}, "from":{"expr":"req"}, "to":{"expr":"tarfile.open"}},
                {"edge_id":"assign", "event":"assignment", "pattern":{"kind":"direct_assignment"}, "from":{"expr":"tarfile.open"}, "to":{"expr":"tf"}},
            ]}
            evidence = {"source":{"symbol":"req"}, "sink":{"callee":"tf.extractall", "argument":"tf"}}
            result = _contract_sample_flow(code, ctpc, evidence)
            self.assertTrue(result["finding"])
            self.assertEqual(result["covered_edges"], ["assign", "call"])


if __name__ == "__main__":
    unittest.main()
