import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.e2e import _materialize_contract_evidence_paths


class ContractEvidencePathTests(TestCase):
    def test_resolves_anonymized_file_from_line_and_code(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "poc" / "real_case.py"
            source.parent.mkdir()
            source.write_text("x = 1\nargs = {key: 'safe'}\n", encoding="utf-8")
            contract = {"propagation_edges": [{
                "evidence": {"file": "poc/blind_case.py", "line": 2, "code": "args = {key: 'safe'}"}
            }]}
            out = root / "contract.json"
            result = _materialize_contract_evidence_paths(contract, root, out)

        self.assertEqual(result["propagation_edges"][0]["evidence"]["file"], "poc/real_case.py")
        self.assertEqual(result["propagation_edges"][0]["evidence"]["path_resolution"], "matched_current_source_by_line_and_code")
