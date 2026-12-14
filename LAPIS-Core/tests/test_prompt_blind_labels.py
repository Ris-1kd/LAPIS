import unittest

from lapis.prompt import build_ccec_prompt


class BlindPromptLabelTests(unittest.TestCase):
    def test_ccec_prompt_does_not_prefill_gap_label(self):
        prompt = build_ccec_prompt(
            {
                "source": {"file": "poc/source.py", "line": 1, "expr": "x = source()"},
                "sink": {"file": "pkg/sink.py", "line": 2, "expr": "danger(x)"},
            }
        )
        self.assertNotIn('"candidate_gap_type": "connectivity_gap"', prompt)
        self.assertNotIn('"predicted_gap_type": "connectivity_gap"', prompt)
        self.assertIn('"predicted_gap_type": "unknown"', prompt)


if __name__ == "__main__":
    unittest.main()
