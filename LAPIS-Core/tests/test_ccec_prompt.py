import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.prompt import _static_ccec_evidence, build_ccec_prompt, build_ctpc_prompt


class CcecPromptEvidenceTests(TestCase):
    def test_synthesis_prompts_exclude_reference_labels_and_identity(self) -> None:
        case = {
            "case_id": "CVE-known",
            "project": "known-project",
            "gap_type": "connectivity_gap",
            "repair_branch": "ccec",
        }
        ccec_prompt = build_ccec_prompt(case, None, None)
        evidence = {
            "case_id": "CVE-known",
            "project": "known-project",
            "vulnerability": "known-answer",
            "baseline_status": {},
            "source": {},
            "sink": {},
            "source_forward_slice": {},
            "sink_backward_slice": {},
            "local_structure_evidence": {},
            "local_convergence": {},
            "top_k_edges": [],
        }
        ctpc_prompt = build_ctpc_prompt(evidence)

        for prompt in (ccec_prompt, ctpc_prompt):
            self.assertNotIn("CVE-known", prompt)
            self.assertNotIn("known-project", prompt)
            self.assertNotIn("known-answer", prompt)
            self.assertNotIn("declared_repair_branch", prompt)

    def test_auto_discovers_dynamic_getattr_factory_sink_edges(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "poc.py").write_text(
                "\n".join(
                    [
                        "from netref import class_factory",
                        "",
                        "def coerce(obj):",
                        "    array_callback = getattr(obj, \"__array__\")",
                        "    return array_callback()",
                        "",
                        "def driver():",
                        "    cls = class_factory((\"remote.T\", 1, 0), [(\"__array__\", \"array protocol\")])",
                        "    return coerce(cls())",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (dataset / "netref.py").write_text(
                "\n".join(
                    [
                        "import pickle",
                        "",
                        "def _make_method(name, doc):",
                        "    if name == \"__array__\":",
                        "        def __array__(self):",
                        "            return pickle.loads(blob)",
                        "        return __array__",
                        "",
                        "def class_factory(id_pack, methods):",
                        "    ns = {}",
                        "    for name, doc in methods:",
                        "        ns[name] = _make_method(name, doc)",
                        "    return type(\"T\", (), ns)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            rule_file = root / "rules.json"
            rule_file.write_text(
                json.dumps(
                    [
                        {
                            "sinks": {
                                "FuncCallTaintSink": [
                                    {
                                        "fsig": "pickle.loads",
                                        "args": ["0"],
                                    }
                                ]
                            }
                        }
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            evidence = _static_ccec_evidence({"dataset_dir": str(dataset), "rule_file": str(rule_file)})

        self.assertIsNotNone(evidence)
        self.assertEqual(evidence["kind"], "dynamic_getattr_factory_method_evidence")
        self.assertEqual(evidence["observed_callsite"]["expr"], "array_callback()")
        self.assertEqual(evidence["observed_callsite"]["attribute_name"], "__array__")
        edges = evidence["suggested_virtual_edges"]
        self.assertEqual(len(edges), 2)
        self.assertEqual(edges[0]["boundary_callsite"], "array_callback()")
        self.assertEqual(edges[0]["callee_kind"], "materialized_factory_method")
        self.assertEqual(edges[1]["callee"], "pickle.loads")
        self.assertEqual(edges[1]["callee_kind"], "builtin_sink")

    def test_dynamic_getattr_scan_stays_inside_source_scope_when_declared(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "source.py").write_text("def source(value):\n    return value\n", encoding="utf-8")
            (dataset / "sink.py").write_text("def sink(value):\n    return value\n", encoding="utf-8")
            (dataset / "unrelated.py").write_text(
                "def coerce(obj):\n"
                "    array_callback = getattr(obj, '__array__')\n"
                "    return array_callback()\n",
                encoding="utf-8",
            )
            (dataset / "factory.py").write_text(
                "import pickle\n"
                "def make(name):\n"
                "    if name == '__array__':\n"
                "        def __array__(self):\n"
                "            return pickle.loads(blob)\n"
                "        return __array__\n"
                "def class_factory(methods):\n"
                "    return type('T', (), {name: make(name) for name in methods})\n",
                encoding="utf-8",
            )
            rule_file = root / "rules.json"
            rule_file.write_text(
                json.dumps([{"sinks": {"FuncCallTaintSink": [{"fsig": "pickle.loads", "args": ["0"]}]}}]),
                encoding="utf-8",
            )
            case = {
                "dataset_dir": str(dataset),
                "rule_file": str(rule_file),
                "analysis_scope": {"source_files": ["source.py"], "sink_files": ["sink.py"]},
            }

            evidence = _static_ccec_evidence(case)

        self.assertIsNone(evidence)
