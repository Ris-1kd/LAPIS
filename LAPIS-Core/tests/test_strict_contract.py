import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.e2e import _enforce_strict_contract


class StrictContractTests(TestCase):
    def test_removes_direct_and_virtual_sink_shortcuts(self) -> None:
        contract = {"propagation_edges": [
            {"edge_id": "middle", "pattern": {"kind": "percent_mapping_key"}},
            {"edge_id": "sink", "pattern": {"kind": "sink_argument"}},
            {"edge_id": "virtual", "pattern": {"kind": "direct_assignment", "virtual_final_sink": "open"}},
        ]}
        with TemporaryDirectory() as tmp:
            result = _enforce_strict_contract(contract, Path(tmp) / "strict.json")

        self.assertEqual([edge["edge_id"] for edge in result["propagation_edges"]], ["middle"])
        self.assertEqual(result["strict_inference_policy"]["removed_edges"], ["sink", "virtual"])
