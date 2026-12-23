"""Coverage evidence may change a prediction without authorizing repair."""

import json
import tempfile
import unittest
from pathlib import Path

from lapis.diagnosis import build_gap_diagnosis_report
from lapis.gate import build_evidence_gate_report


class LocalEndpointClassificationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dataset = self.root / "dataset"
        self.dataset.mkdir()
        (self.dataset / "example.py").write_text(
            "def start(value):\n    return value\n\n"
            "async def show(text):\n    print(text)\n\nprint('done')\n"
        )
        self.source = dict(file="example.py", line=1, symbol="value", matches_anchor=True)
        self.sink = dict(file="example.py", line=5, callee="print", matches_anchor=True)

    def run_case(self, *, source=True, sink=False, connected=False, graph=True,
                 dangling=False, outer=False, source_count=1):
        def write(name, data):
            path = self.root / name
            path.write_text(json.dumps(data))
            return path

        def node(start, end):
            loc = dict(sourcefile=str(self.dataset / "example.py"),
                       start=dict(line=start), end=dict(line=end))
            return dict(funcDef=dict(loc=loc))

        nodes, edges = {}, {}
        if source:
            nodes["a"] = node(1, 2)
        if sink:
            nodes["b"] = node(4, 5)
        if outer:
            nodes["factory"] = node(3, 6)
            edges["af"] = dict(sourceNodeId="a", targetNodeId="factory")
        if connected:
            edges["ab"] = dict(sourceNodeId="a", targetNodeId="b")
        if dangling:
            nodes["unknown"] = {}
            edges["au"] = dict(sourceNodeId="a", targetNodeId="unknown")
        cg = write("graph.json", dict(nodes=nodes, edges=edges)) if graph else None
        case = write("case.json", dict(dataset_dir="dataset", source=self.source, sink=self.sink))
        evidence = write("evidence.json", dict(
            source=self.source, sink=self.sink, local_structure_evidence={"assignments": [{}]},
        ))
        baseline = write("baseline.json", dict(
            markedSourceCount=source_count, matchedSinkCount=1, entryPointCount=1, findingCount=0,
        ))
        gate = self.root / "gate.json"
        build_evidence_gate_report(case, gate, evidence, cg, baseline)
        return build_gap_diagnosis_report(gate, self.root / "diagnosis.json")

    def test_missing_local_function_changes_only_the_hypothesis(self):
        for side in ("source", "sink"):
            with self.subTest(side=side):
                report = self.run_case(source=side != "source", sink=side != "sink")
                d = report["diagnosis"]
                self.assertEqual(d["evidence_features"]["unmapped_local_endpoint"], side)
                self.assertEqual(d["predicted_gap_type"], "connectivity_gap")
                self.assertEqual(d["evidence_scores"], {"connectivity": 0, "propagation": 4})
                self.assertEqual(d["confidence"], "low")
                self.assertIsNone(d["confirmed_gap_type"])
                self.assertEqual(d["next_step"], "defer")
                self.assertEqual(report["selected_repair_order"], [])

    def test_unverified_anchors_never_prove_an_internal_coverage_gap(self):
        for change in (dict(file="missing.py"), dict(file="../example.py"),
                       dict(line=7), dict(line=200), dict(matches_anchor=False),
                       dict(function="other"), dict(callee="other")):
            with self.subTest(change=change):
                original = self.sink
                self.sink = dict(original, **change)
                d = self.run_case()["diagnosis"]
                self.sink = original
                self.assertIsNone(d["evidence_features"]["unmapped_local_endpoint"])
                self.assertEqual(d["predicted_gap_type"], "propagation_gap")
                self.assertEqual(d["next_step"], "defer")

    def test_global_hits_alone_do_not_prove_reachability(self):
        for args in (dict(graph=False), dict(source=False, sink=False)):
            with self.subTest(args=args):
                d = self.run_case(**args)["diagnosis"]
                f = d["evidence_features"]
                self.assertIsNone(f["unmapped_local_endpoint"])
                self.assertFalse(f["call_context_reachable"])
                self.assertFalse(f["callgraph_complete_for_taint_path"])
                self.assertEqual(d["next_step"], "defer")

    def test_disconnected_nodes_keep_existing_deferred_prediction(self):
        d = self.run_case(sink=True)["diagnosis"]
        self.assertIsNone(d["evidence_features"]["unmapped_local_endpoint"])
        self.assertEqual(d["predicted_gap_type"], "connectivity_gap")
        self.assertEqual(d["next_step"], "defer")

    def test_external_callee_and_unrelated_dangling_edge_do_not_override_a_path(self):
        d = self.run_case(sink=True, connected=True, dangling=True)["diagnosis"]
        self.assertIsNone(d["evidence_features"]["unmapped_local_endpoint"])
        self.assertEqual(d["predicted_gap_type"], "propagation_gap")
        self.assertEqual(d["next_step"], "run_ctpc")

    def test_factory_alone_does_not_prove_callback_coverage(self):
        (self.dataset / "example.py").write_text(
            "def start(value):\n    return value\n"
            "def factory():\n    def show(text):\n        print(text)\n    return show\n"
        )
        d = self.run_case(outer=True)["diagnosis"]
        self.assertEqual(d["evidence_features"]["unmapped_local_endpoint"], "sink")
        self.assertFalse(d["evidence_features"]["callgraph_complete_for_taint_path"])
        self.assertEqual(d["predicted_gap_type"], "connectivity_gap")
        self.assertEqual(d["next_step"], "defer")
        self.assertIsNone(d["confirmed_gap_type"])
        pack = json.loads((self.root / "evidence.json").read_text())
        self.assertTrue(pack["callgraph_corridor"]["path_exists"])
        d = self.run_case(outer=True, sink=True, connected=True)["diagnosis"]
        self.assertIsNone(d["evidence_features"]["unmapped_local_endpoint"])
        self.assertEqual(d["next_step"], "run_ctpc")

    def test_verified_staged_copy_only_supports_weak_prediction(self):
        nested = self.dataset / self.dataset.name
        nested.mkdir()
        copy = nested / "example.py"
        copy.write_bytes((self.dataset / "example.py").read_bytes())
        self.source["file"] = "dataset/example.py"
        d = self.run_case()["diagnosis"]
        self.assertEqual(d["predicted_gap_type"], "connectivity_gap")
        self.assertEqual(d["evidence_features"]["unmapped_local_endpoint"], "sink")
        self.assertEqual(d["next_step"], "defer")
        self.assertIsNone(d["confirmed_gap_type"])
        d = self.run_case(sink=True, connected=True)["diagnosis"]
        self.assertFalse(d["evidence_features"]["callgraph_path_proven"])
        self.assertEqual(d["next_step"], "defer")
        copy.write_text(copy.read_text() + "# different file\n")
        d = self.run_case()["diagnosis"]
        self.assertIsNone(d["evidence_features"]["unmapped_local_endpoint"])
        self.assertEqual(d["predicted_gap_type"], "propagation_gap")

    def test_zero_source_still_requires_configuration_check(self):
        d = self.run_case(source_count=0)["diagnosis"]
        self.assertEqual(d["predicted_gap_type"], "insufficient_baseline_evidence")
        self.assertEqual(d["next_step"], "repair_analysis_configuration")
