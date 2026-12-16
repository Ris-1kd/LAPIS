import unittest
from unittest.mock import patch

from lapis.e2e import _chat_json_with_repair
from lapis.llm import LLMConfig


class LlmJsonRepairRetryTests(unittest.TestCase):
    def test_malformed_response_gets_one_compact_json_retry(self):
        config = LLMConfig(api_key="test", base_url="https://example.invalid/v1", model="test")
        with patch("lapis.e2e.chat_text", side_effect=['{"edges": [', '{"edges": []}']) as chat:
            value, raw = _chat_json_with_repair("prompt", config)
        self.assertEqual(value, {"edges": []})
        self.assertEqual(raw, '{"edges": []}')
        self.assertEqual(chat.call_count, 2)
        self.assertIn("complete compact JSON", chat.call_args_list[1].args[0])


if __name__ == "__main__":
    unittest.main()
