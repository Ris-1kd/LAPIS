import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lapis.endpoint_rules import (
    _compile_yasa_rules,
    _prompt_candidates,
    apply_frozen_rule_to_case,
    baseline_match_feedback,
    baseline_repair_action,
    generate_endpoint_rules,
    index_endpoint_candidates,
)


class EndpointRuleTests(unittest.TestCase):
    def test_prompt_contains_only_pairs_and_referenced_endpoints(self):
        index = {
            "pairs": [{"id": "p1", "entrypoint_id": "e1", "source_id": "s1", "sink_id": "k1"}],
            "entrypoints": [{"id": "e1"}, {"id": "e2"}],
            "sources": [{"id": "s1"}, {"id": "s2"}],
            "sinks": [{"id": "k1"}, {"id": "k2"}],
            "callgraph_context": {"available": True, "symbolic_calls": []},
        }
        prompt = _prompt_candidates(index)
        self.assertEqual([item["id"] for item in prompt["entrypoints"]], ["e1"])
        self.assertEqual([item["id"] for item in prompt["sources"]], ["s1"])
        self.assertEqual([item["id"] for item in prompt["sinks"]], ["k1"])

    def test_indexes_and_freezes_reviewed_endpoint_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "api.py").write_text(
                "@app.get('/download')\n"
                "def download(filename):\n"
                "    return open(filename)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)
            entry = index["entrypoints"][0]
            source = index["sources"][0]
            sink = index["sinks"][0]
            pair = index["pairs"][0]
            generated = {
                "rules": [{
                    "rule_id": "rule-1",
                    "pair_id": pair["id"],
                    "reason": "registered external parameter reaches file open",
                    "evidence_refs": ["api.py:1", "api.py:3"],
                }]
            }
            reviewed = {
                "reviews": [{
                    "rule_id": "rule-1",
                    "verdict": "supported",
                    "issue_type": "none",
                    "evidence_refs": ["api.py:1", "api.py:3"],
                    "reason": "route parameter and open argument are grounded",
                    "revision_constraints": [],
                }]
            }
            with patch(
                "lapis.endpoint_rules.chat_text",
                side_effect=[json.dumps(generated), json.dumps(reviewed)],
            ):
                freeze_path = generate_endpoint_rules(
                    dataset,
                    root / "out",
                    SimpleNamespace(model="generator"),
                    SimpleNamespace(model="reviewer"),
                )

            freeze = json.loads(freeze_path.read_text())
            yasa = json.loads((root / "out" / "yasa-rules.json").read_text())

        self.assertEqual(freeze["status"], "accepted")
        self.assertEqual(yasa[0]["entrypoints"][0]["functionName"], "download")
        self.assertEqual(yasa[0]["sources"]["TaintSource"][0]["path"], "filename")
        self.assertEqual(yasa[0]["sinks"]["FuncCallTaintSink"][0]["args"], ["0"])

    def test_review_feedback_excludes_unknown_pair_from_next_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "api.py").write_text(
                "@app.get('/first')\n"
                "def first(path):\n"
                "    return open(path)\n\n"
                "@app.get('/second')\n"
                "def second(path):\n"
                "    return open(path)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)
            first_pair, second_pair = index["pairs"][:2]
            generated_first = {"rules": [{"rule_id": "r1", "pair_id": first_pair["id"], "reason": "first", "evidence_refs": []}]}
            unknown = {"reviews": [{"rule_id": "r1", "verdict": "unknown", "issue_type": "scope", "evidence_refs": [], "reason": "need another pair", "revision_constraints": []}]}
            generated_second = {"rules": [{"rule_id": "r2", "pair_id": second_pair["id"], "reason": "second", "evidence_refs": []}]}
            supported = {"reviews": [{"rule_id": "r2", "verdict": "supported", "issue_type": "none", "evidence_refs": [], "reason": "valid", "revision_constraints": []}]}
            with patch(
                "lapis.endpoint_rules.chat_text",
                side_effect=[json.dumps(generated_first), json.dumps(unknown), json.dumps(generated_second), json.dumps(supported)],
            ) as model:
                freeze_path = generate_endpoint_rules(
                    dataset, root / "out", SimpleNamespace(model="a"), SimpleNamespace(model="b"), max_attempts=2
                )

            freeze = json.loads(freeze_path.read_text())
            second_prompt = model.call_args_list[2].args[0]

        self.assertEqual(freeze["status"], "accepted")
        self.assertEqual(freeze["rules"][0]["pair_id"], second_pair["id"])
        self.assertIn(first_pair["id"], second_prompt)
        self.assertNotIn('"id": "' + first_pair["id"] + '"', second_prompt)

    def test_unresolved_review_freezes_without_compiled_yasa_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "api.py").write_text(
                "@app.get('/download')\n"
                "def download(path):\n"
                "    return open(path)\n",
                encoding="utf-8",
            )
            pair = index_endpoint_candidates(dataset)["pairs"][0]
            generated = {"rules": [{"rule_id": "r1", "pair_id": pair["id"], "reason": "candidate", "evidence_refs": []}]}
            unknown = {"reviews": [{"rule_id": "r1", "verdict": "unknown", "issue_type": "boundary", "evidence_refs": [], "reason": "unverified", "revision_constraints": []}]}
            with patch("lapis.endpoint_rules.chat_text", side_effect=[json.dumps(generated), json.dumps(unknown)]):
                freeze_path = generate_endpoint_rules(
                    dataset, root / "out", SimpleNamespace(model="a"), SimpleNamespace(model="b"), max_attempts=1
                )
            freeze = json.loads(freeze_path.read_text())
            yasa_rule_exists = (root / "out" / "yasa-rules.json").exists()

        self.assertEqual(freeze["status"], "unresolved")
        self.assertFalse(yasa_rule_exists)

    def test_cve_assisted_review_marks_freeze_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "api.py").write_text(
                "@app.get('/download')\n"
                "def download(path):\n"
                "    return open(path)\n",
                encoding="utf-8",
            )
            context = root / "context.json"
            context.write_text(json.dumps({"description": "path traversal through download path"}))
            pair = index_endpoint_candidates(dataset)["pairs"][0]
            generated = {"rules": [{"rule_id": "r1", "pair_id": pair["id"], "reason": "candidate", "evidence_refs": []}]}
            supported = {"reviews": [{"rule_id": "r1", "verdict": "supported", "issue_type": "none", "evidence_refs": [], "reason": "matches context", "revision_constraints": []}]}
            selection = {"pair_id": pair["id"], "reason": "matches CVE context", "evidence_refs": [pair["id"]]}
            with patch("lapis.endpoint_rules.chat_text", side_effect=[json.dumps(selection), json.dumps(generated), json.dumps(supported)]) as model:
                freeze_path = generate_endpoint_rules(
                    dataset, root / "out", SimpleNamespace(model="a"), SimpleNamespace(model="b"),
                    cve_context_path=context,
                )
            freeze = json.loads(freeze_path.read_text())
            reviewer_prompt = model.call_args_list[2].args[0]
            selection_prompt = model.call_args_list[0].args[0]

        self.assertEqual(freeze["rule_generation_mode"], "cve_assisted")
        self.assertEqual(len(freeze["cve_context_sha256"]), 64)
        self.assertIn("path traversal through download path", reviewer_prompt)
        self.assertIn("path traversal through download path", selection_prompt)

    def test_constant_sink_argument_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "@app.get('/fixed')\n"
                "def fixed(value):\n"
                "    return open('/etc/app.conf')\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        self.assertTrue(index["sinks"][0]["argument_is_constant"])

    def test_registration_call_and_receiver_sink_are_indexed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "def read_file(path):\n"
                "    return Path(path).open()\n\n"
                "app.add_url_rule('/read', view_func=read_file)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        self.assertEqual(index["entrypoints"][0]["function"], "read_file")
        self.assertTrue(index["entrypoints"][0]["registered_by_call"])
        self.assertEqual(index["sinks"][0]["position"], "receiver.constructor.arg0")
        self.assertTrue(index["sinks"][0]["include_receiver"])
        compiled = _compile_yasa_rules([{
            "rule_id": "receiver-rule", "threat_kind": "path_traversal",
            "entrypoint": index["entrypoints"][0], "source": index["sources"][0],
            "sink": index["sinks"][0],
        }])
        sink_rule = compiled[0]["sinks"]["FuncCallTaintSink"][0]
        self.assertTrue(sink_rule["includeReceiver"])
        self.assertEqual(sink_rule["args"], [])

    def test_field_receiver_sink_is_indexed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "model.py").write_text(
                "@app.get('/read')\n"
                "def read(model):\n"
                "    return model.path.open()\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        sink = index["sinks"][0]
        self.assertEqual(sink["position"], "receiver")
        self.assertEqual(sink["argument"], "model.path")
        self.assertTrue(sink["include_receiver"])

    def test_framework_and_cli_input_assignments_are_source_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "api.py").write_text(
                "@app.get('/download')\n"
                "def download():\n"
                "    filename = request.query_params.get('filename')\n"
                "    command = sys.argv[1]\n"
                "    return open(filename)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        sources = {(item["symbol"], item["kind"]) for item in index["sources"]}
        self.assertIn(("filename", "framework_request"), sources)
        self.assertIn(("command", "cli_argument"), sources)

    def test_project_wrapper_sink_is_indexed_at_the_callsite(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "def run_command(command):\n"
                "    return os.system(command)\n\n"
                "@app.post('/run')\n"
                "def run(user_command):\n"
                "    return run_command(user_command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        wrapper = next(item for item in index["sinks"] if item.get("wrapper_sink"))
        self.assertEqual(wrapper["callee"], "run_command")
        self.assertEqual(wrapper["argument"], "user_command")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")
        compiled = _compile_yasa_rules([{
            "rule_id": "wrapper-rule", "threat_kind": wrapper["threat_kind"],
            "entrypoint": index["entrypoints"][0], "source": index["sources"][0],
            "sink": wrapper,
        }])
        self.assertEqual(compiled[0]["sinks"]["FuncCallTaintSink"][0]["fsig"], "run_command")

    def test_two_layer_wrapper_sink_is_indexed_at_the_public_callsite(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "def run_command(command):\n"
                "    return os.system(command)\n\n"
                "def execute(command):\n"
                "    return run_command(command)\n\n"
                "@app.post('/run')\n"
                "def run(user_command):\n"
                "    return execute(user_command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        wrapper = next(
            item for item in index["sinks"]
            if item.get("wrapper_sink", {}).get("wrapper_depth") == 1
        )
        self.assertEqual(wrapper["callee"], "execute")
        self.assertEqual(wrapper["argument"], "user_command")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")

    def test_receiver_annotation_disambiguates_same_name_wrapper_methods(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "class CommandRunner:\n"
                "    def execute(self, command):\n"
                "        return os.system(command)\n\n"
                "class QueryRunner:\n"
                "    def execute(self, query):\n"
                "        return database.execute(query)\n\n"
                "@app.post('/run')\n"
                "def run(user_command, runner: CommandRunner):\n"
                "    return runner.execute(user_command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        wrapper = next(item for item in index["sinks"] if item.get("wrapper_sink"))
        self.assertEqual(wrapper["callee"], "execute")
        self.assertEqual(wrapper["wrapper_sink"]["receiver_type"], "CommandRunner")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")

    def test_dependency_factory_return_type_disambiguates_receiver(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "class CommandRunner:\n"
                "    def execute(self, command):\n"
                "        return os.system(command)\n\n"
                "class QueryRunner:\n"
                "    def execute(self, query):\n"
                "        return database.execute(query)\n\n"
                "def get_runner() -> CommandRunner:\n"
                "    return CommandRunner()\n\n"
                "@app.post('/run')\n"
                "def run(user_command, runner = Depends(get_runner)):\n"
                "    return runner.execute(user_command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        wrapper = next(item for item in index["sinks"] if item.get("wrapper_sink"))
        self.assertEqual(wrapper["receiver_type"], "CommandRunner")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")

    def test_cross_module_dependency_factory_return_type_disambiguates_receiver(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "deps.py").write_text(
                "from services import CommandRunner\n"
                "def get_runner() -> CommandRunner:\n"
                "    return CommandRunner()\n",
                encoding="utf-8",
            )
            (dataset / "services.py").write_text(
                "class CommandRunner:\n"
                "    def execute(self, command):\n"
                "        return os.system(command)\n\n"
                "class QueryRunner:\n"
                "    def execute(self, query):\n"
                "        return database.execute(query)\n",
                encoding="utf-8",
            )
            (dataset / "app.py").write_text(
                "from deps import get_runner\n"
                "@app.post('/run')\n"
                "def run(user_command, runner = Depends(get_runner)):\n"
                "    return runner.execute(user_command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        wrapper = next(item for item in index["sinks"] if item.get("wrapper_sink"))
        self.assertEqual(wrapper["receiver_type"], "CommandRunner")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")

    def test_inheritance_and_field_alias_resolve_dynamic_receiver(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "class BaseRunner:\n"
                "    def execute(self, command):\n"
                "        return os.system(command)\n\n"
                "class CommandRunner(BaseRunner):\n"
                "    pass\n\n"
                "class QueryRunner:\n"
                "    def execute(self, query):\n"
                "        return database.execute(query)\n\n"
                "class Handler:\n"
                "    def __init__(self):\n"
                "        self.runner = CommandRunner()\n"
                "    def run(self, command):\n"
                "        worker = self.runner\n"
                "        return worker.execute(command)\n\n"
                "@app.post('/run')\n"
                "def endpoint(command):\n"
                "    return Handler().run(command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        wrapper = next(
            item for item in index["sinks"]
            if item.get("wrapper_sink") and item["callee"] == "execute"
        )
        self.assertEqual(wrapper["receiver_type"], "CommandRunner")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")

    def test_import_aliases_resolve_direct_and_wrapper_sinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "import subprocess as sp\n"
                "from os import system as shell\n\n"
                "def wrapped(command):\n"
                "    return shell(command)\n\n"
                "@app.post('/run')\n"
                "def run(command):\n"
                "    sp.run(command)\n"
                "    return wrapped(command)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        direct = {item["callee"] for item in index["sinks"] if not item.get("wrapper_sink")}
        wrapper = next(
            item for item in index["sinks"]
            if item.get("wrapper_sink") and item["callee"] == "wrapped"
        )
        self.assertIn("subprocess.run", direct)
        self.assertEqual(wrapper["callee"], "wrapped")
        self.assertEqual(wrapper["wrapper_sink"]["inner_callee"], "os.system")

    def test_callgraph_context_is_saved_with_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            source = dataset / "app.py"
            source.write_text("def run(value):\n    return sink(value)\n", encoding="utf-8")
            graph = root / "callgraph.json"
            graph.write_text(json.dumps({
                "nodes": {"source": {"funcDef": {}}, "target": {"fullName": "dynamic.run"}},
                "edges": {"edge": {"sourceNodeId": "source", "targetNodeId": "target", "callSite": {"loc": {"sourcefile": str(source), "start": {"line": 2}}}}},
            }))
            index = index_endpoint_candidates(dataset, callgraph_path=graph)

        self.assertTrue(index["callgraph_context"]["available"])
        self.assertEqual(index["callgraph_context"]["symbolic_calls"][0]["file"], "app.py")

    def test_poc_and_test_directories_are_not_used_for_endpoint_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "@app.get('/safe')\n"
                "def safe(value):\n"
                "    return value\n",
                encoding="utf-8",
            )
            (dataset / "poc").mkdir()
            (dataset / "poc" / "exploit.py").write_text(
                "@app.post('/exploit')\n"
                "def exploit(command):\n"
                "    return os.system(command)\n",
                encoding="utf-8",
            )
            (dataset / "tests").mkdir()
            (dataset / "tests" / "test_sink.py").write_text("def test():\n    return open('x')\n")
            index = index_endpoint_candidates(dataset)

        self.assertEqual(index["files_indexed"], 1)
        self.assertFalse(index["sinks"])
        self.assertEqual(index["entrypoints"][0]["function"], "safe")

    def test_baseline_feedback_and_case_binding(self):
        feedback = baseline_match_feedback({
            "entryPointCount": 1, "markedSourceCount": 0, "matchedSinkCount": 2,
        })
        self.assertEqual(feedback["missing_roles"], ["sources"])
        self.assertIsNone(baseline_match_feedback({
            "entryPointCount": 1, "markedSourceCount": 1, "matchedSinkCount": 1,
        }))
        static_feedback = baseline_match_feedback(
            {"entryPointCount": 1, "markedSourceCount": 1, "matchedSinkCount": 0},
            {"role_states": {"entrypoints": "runtime_matched", "sources": "runtime_matched", "sinks": "rule_anchor_invalid"}},
        )
        self.assertEqual(static_feedback["status"], "rule_anchor_invalid")
        self.assertEqual(static_feedback["rule_anchor_invalid_roles"], ["sinks"])
        self.assertEqual(baseline_repair_action(static_feedback), "regenerate_endpoint_rules")
        self.assertEqual(
            baseline_repair_action({"status": "runtime_endpoint_unreached_or_unmatched"}),
            "diagnose_yasa_runtime",
        )
        self.assertEqual(baseline_repair_action(None), "continue")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rule_path = root / "rules.json"
            rule_path.write_text("[]", encoding="utf-8")
            freeze = {
                "status": "accepted",
                "rules": [{
                    "rule_id": "rule-1", "threat_kind": "path_traversal",
                    "entrypoint": {"file": "api.py", "line": 1, "function": "download"},
                    "source": {"file": "api.py", "line": 1, "function": "download", "symbol": "path", "position": "parameter.path", "evidence": "path"},
                    "sink": {"file": "api.py", "line": 2, "function": "download", "callee": "open", "argument": "path", "position": "argument.arg0", "evidence": "open(path)"},
                }],
            }
            case = apply_frozen_rule_to_case({"dataset_dir": "dataset"}, freeze, rule_path, root)

        self.assertEqual(case["source"]["symbol"], "path")
        self.assertEqual(case["sink"]["callee"], "open")
        self.assertEqual(case["analysis_scope"]["scope_source"], "oracle_blind_endpoint_generation")


if __name__ == "__main__":
    unittest.main()
