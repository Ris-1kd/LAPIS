import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from lapis.llm import config_from_env, write_local_llm_config


class LocalLLMConfigTests(TestCase):
    def test_writes_mode_0600_config_and_loads_it(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / ".lapis-llm.env"
            write_local_llm_config(
                path,
                api_key="test-secret",
                base_url="https://example.test/v1/",
                model="gpt-5",
            )

            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with patch.dict(os.environ, {"LAPIS_LLM_ENV_FILE": str(path)}, clear=True):
                config = config_from_env()
            self.assertEqual(config.api_key, "test-secret")
            self.assertEqual(config.base_url, "https://example.test/v1")
            self.assertEqual(config.model, "gpt-5")

    def test_rejects_unsafe_endpoint_and_existing_config(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / ".lapis-llm.env"
            with self.assertRaises(ValueError):
                write_local_llm_config(
                    path,
                    api_key="test-secret",
                    base_url="http://example.test/v1",
                    model="gpt-5",
                )
            write_local_llm_config(
                path,
                api_key="test-secret",
                base_url="https://example.test/v1",
                model="gpt-5",
            )
            with self.assertRaises(FileExistsError):
                write_local_llm_config(
                    path,
                    api_key="replacement",
                    base_url="https://example.test/v1",
                    model="gpt-5",
                )
