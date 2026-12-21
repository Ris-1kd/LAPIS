import json
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from lapis.entrypoint_binding import verified_entrypoint_source
from lapis.yasa_runner import run_yasa_case


CODE = """from typing import overload
@overload
async def run(x: int): ...
@overload
async def run(x: str): ...
async def run(x):
    return x
"""


def exported(*spans):
    return {"entryPoints": [
        {"filePath": "/sample.py", "functionName": "run", "location": {
            "sourcefile": "sample.py", "start": {"line": a}, "end": {"line": b}}}
        for a, b in spans
    ]}


class BindingTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.dataset = self.base / "source folder"
        self.dataset.mkdir()
        self.module = self.dataset / "sample.py"
        self.module.write_text(CODE)
        self.entry = dict(filePath="/sample.py", functionName="run", funcLocStart=6, funcLocEnd=7)
        self.rule_file = self.base / "rule.json"
        self.configure(self.entry)

    def configure(self, *entries):
        self.rule_file.write_text(json.dumps([dict(checkerIds=["py"], entrypoints=entries)]))

    def prepare(self, probe):
        return verified_entrypoint_source(self.dataset, self.rule_file, "py", probe)

    def test_verified_copy_preserves_bytes_and_disappears(self):
        raw = CODE.replace("\n", "\r\n").encode()
        self.module.write_bytes(raw)
        probe = Mock(side_effect=[exported((3, 3)), exported((6, 7))])
        with self.prepare(probe) as (root, audit):
            self.assertEqual(audit["status"], "verified_copy")
            self.assertNotEqual(root, self.dataset)
            expected = raw.splitlines(keepends=True)
            expected[1:5] = [b"\r\n"] * 4
            self.assertEqual((root / "sample.py").read_bytes(), b"".join(expected))
            self.assertEqual(self.module.read_bytes(), raw)
        self.assertFalse(root.exists())
        self.assertEqual(self.module.read_bytes(), raw)

    def test_correct_binding_does_not_stage(self):
        probe = Mock(return_value=exported((6, 7)))
        with self.prepare(probe) as (root, audit):
            self.assertEqual(root, self.dataset)
            self.assertEqual(audit["status"], "already_correct")
        self.assertEqual(probe.call_count, 1)

    def test_qualified_decorator_and_unrelated_entry_verified(self):
        self.module.write_text(CODE.replace("from typing import overload", "import typing as ty")
                               .replace("@overload", "@ty.overload"))
        extra = {"filePath": "/other.py", "functionName": "go", "location": None}
        before = exported((5, 5))
        before["entryPoints"].append(extra)
        after = exported((6, 7))
        with self.prepare(Mock(side_effect=[before, after])) as (root, audit):
            self.assertEqual(root, self.dataset)
            self.assertEqual(audit["status"], "verification_failed")
        after["entryPoints"].insert(0, extra)
        with self.prepare(Mock(side_effect=[before, after])) as (_, audit):
            self.assertEqual(audit["status"], "verified_copy")

    def test_ordinary_code_and_ambiguous_definitions_are_untouched(self):
        for text in ["def run(x): return x\n", CODE.replace("typing", "custom"),
                     CODE.replace("...", "return x"), CODE.replace("async def run(x):", "@custom\nasync def run(x):"),
                     CODE + "\nasync def run(x): return x\n",
                     CODE.replace("from typing import overload", "from typing import overload; overload = other")]:
            self.module.write_text(text)
            probe = Mock()
            with self.subTest(text=text), self.prepare(probe) as (root, audit):
                self.assertEqual(self.dataset, root)
                self.assertEqual(audit["status"], "not_applicable")
                probe.assert_not_called()

    def test_inactive_or_conflicting_rules_do_not_probe(self):
        for entries in [[self.entry, self.entry], [dict(self.entry, funcLocEnd=8)],
                        [dict(self.entry, filePath="../sample.py")],
                        [dict(self.entry, funcReceiverType="T")]]:
            self.configure(*entries)
            probe = Mock()
            with self.prepare(probe) as (root, _):
                self.assertEqual(root, self.dataset)
                probe.assert_not_called()
        self.configure(self.entry)
        probe = Mock()
        with verified_entrypoint_source(self.dataset, self.rule_file, "other", probe):
            probe.assert_not_called()

    def test_probe_failure_never_switches_to_unverified_copy(self):
        for replies, status in [
            ([exported((3, 3), (6, 7))], "ambiguous_entry"),
            ([exported((7, 9))], "unexpected_location"),
            ([exported((3, 3)), exported((3, 3))], "verification_failed"),
            ([exported((3, 3)), ValueError("failed")], "preparation_failed"),
            ([{}], "preparation_failed"),
        ]:
            with self.subTest(status=status), self.prepare(Mock(side_effect=replies)) as (root, audit):
                self.assertEqual(self.dataset, root)
                self.assertEqual(audit["status"], status)

    def test_runner_uses_verified_copy_and_restores_report_locations(self):
        case = self.base / "case.json"
        case.write_text(json.dumps(dict(dataset_dir=str(self.dataset), rule_file=str(self.rule_file))))
        seen = []
        def fake_run(command, cwd):
            src = Path(command[command.index("--sourcePath") + 1])
            report = Path(command[command.index("--report") + 1])
            module = src / "sample.py"
            seen.append(src)
            if "--dumpEntrypoint" in command:
                span = (3, 3) if "@overload" in module.read_text() else (6, 7)
                (report / "entrypoints.json").write_text(json.dumps(exported(span)))
            else:
                self.assertNotEqual(src, self.dataset)
                self.assertNotIn("@overload", module.read_text())
                (report / "scan_summary.json").write_text(json.dumps(dict(projectPath=str(src), findingCount=0)))
                (report / "callgraph.json").write_text(json.dumps(dict(sourcefile=str(module))))
                (report / "report.sarif").write_text(json.dumps(dict(uri=module.as_uri(), runs=[])))
            return {"returncode": 0, "command": command}

        with patch("lapis.yasa_runner._run_command", side_effect=fake_run):
            result = run_yasa_case(self.base, case, self.base / "out", self.base, "baseline",
                                   checker_ids="py", dump_cg=True)
        self.assertEqual(result["entrypoint_binding"]["status"], "verified_copy")
        self.assertEqual(len(seen), 3)
        self.assertEqual(seen[1], seen[2])
        self.assertFalse(seen[2].exists())
        output = Path(result["report_dir"])
        self.assertEqual(result["summary"]["projectPath"], str(self.dataset))
        self.assertEqual(json.loads((output / "callgraph.json").read_text())["sourcefile"], str(self.module))
        self.assertEqual(json.loads((output / "report.sarif").read_text())["uri"], self.module.as_uri())
        self.assertEqual(self.module.read_text(), CODE)
