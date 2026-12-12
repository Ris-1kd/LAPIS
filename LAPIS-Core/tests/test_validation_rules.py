import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.validator import _edge_coverage, analyze_validation_code, build_yasa_validation_rules
from lapis.prompt import build_validation_prompt


class ValidationRuleTests(TestCase):
    def test_structural_validation_covers_returned_dict_keys_and_sql_sink(self) -> None:
        with TemporaryDirectory() as tmp:
            case_path = Path(tmp) / "case.py"
            case_path.write_text(
                "def sample_source():\n"
                "    return 'name)s --'\n\n"
                "def escape(args):\n"
                "    return {key: value for key, value in args.items()}\n\n"
                "def driver():\n"
                "    key = sample_source()\n"
                "    args = {key: 'safe'}\n"
                "    query = 'x=%(name)s' % escape(args)\n"
                "    return self._query(query)\n",
                encoding="utf-8",
            )
            analysis = analyze_validation_code(case_path)
            coverage = _edge_coverage(
                {
                    "schema_version": "ctpc.v2",
                    "propagation_edges": [
                        {
                            "edge_id": "return-keys",
                            "pattern": {"kind": "dict_comprehension_key_preserved"},
                            "from": {"expr": "args"},
                            "to": {"access_path": "$return.keys()[*]"},
                        },
                        {
                            "edge_id": "sink",
                            "pattern": {"kind": "sink_argument"},
                            "from": {"expr": "query"},
                            "to": {"access_path": "query"},
                        },
                    ],
                },
                {"must-flow": analysis},
            )

        self.assertIn("$return", analysis["features"]["escaped_vars_preserving_keys"])
        self.assertTrue(all(item["covered"] for item in coverage))

    def test_validation_prompt_requires_observable_negative_samples(self) -> None:
        evidence = {
            "case_id": "sample",
            "project": "sample",
            "vulnerability": "injection",
            "baseline_status": {},
            "source": {},
            "sink": {},
            "source_forward_slice": {},
            "sink_backward_slice": {},
            "local_structure_evidence": {},
            "local_convergence": {},
            "top_k_edges": [],
        }

        prompt = build_validation_prompt(evidence, {"schema_version": "ctpc.v2", "kill_conditions": []})

        self.assertIn("machine-observable prerequisite", prompt)
        self.assertIn("declares no", prompt)

    def test_entrypoint_is_top_level_driver_not_last_class_method(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            validation = root / "validation"
            for sample in ("must-flow", "must-not-flow", "must-kill"):
                sample_dir = validation / sample
                sample_dir.mkdir(parents=True)
                (sample_dir / "case.py").write_text(
                    "def sample_source():\n"
                    "    return 'tainted'\n\n"
                    "def driver():\n"
                    "    return Cursor().execute(sample_source())\n\n"
                    "class Cursor:\n"
                    "    def execute(self, value):\n"
                    "        return self._query(value)\n\n"
                    "    def _query(self, value):\n"
                    "        return value\n",
                    encoding="utf-8",
                )

            written = build_yasa_validation_rules(validation, root / "rules")
            rule = json.loads(written["must-flow/must-flow"].read_text(encoding="utf-8"))

        self.assertEqual(rule[0]["entrypoints"][0]["functionName"], "driver")
        self.assertEqual(rule[0]["sinks"]["FuncCallTaintSink"][0]["fsig"], "self._query")
