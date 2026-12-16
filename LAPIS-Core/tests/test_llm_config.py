import os
import urllib.error
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch

from lapis.llm import LLMConfig, _post_json, config_from_env, write_local_llm_config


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

    def test_retries_directly_when_configured_proxy_times_out(self) -> None:
        direct_response = MagicMock()
        direct_response.__enter__.return_value = direct_response
        direct_response.read.return_value = b'{"choices": []}'
        direct_opener = MagicMock()
        direct_opener.open.return_value = direct_response
        config = LLMConfig(api_key="test-key", base_url="https://example.test/v1", model="gpt-5")

        with patch(
            "lapis.llm.urllib.request.urlopen",
            side_effect=urllib.error.URLError(TimeoutError("proxy timed out")),
        ), patch("lapis.llm.urllib.request.getproxies", return_value={"https": "http://stale-proxy:7897"}), patch(
            "lapis.llm.urllib.request.proxy_bypass", return_value=False
        ), patch("lapis.llm.urllib.request.build_opener", return_value=direct_opener) as build_opener:
            response = _post_json(
                "https://example.test/v1/chat/completions",
                {"model": "gpt-5"},
                config,
            )

        self.assertEqual(response, {"choices": []})
        build_opener.assert_called_once()
        direct_opener.open.assert_called_once()

    def test_retries_via_resolved_ip_when_direct_https_also_times_out(self) -> None:
        config = LLMConfig(api_key="test-key", base_url="https://example.test/v1", model="gpt-5")
        direct_opener = MagicMock()
        direct_opener.open.side_effect = urllib.error.URLError(TimeoutError("direct timed out"))

        with patch(
            "lapis.llm.urllib.request.urlopen",
            side_effect=urllib.error.URLError(TimeoutError("proxy timed out")),
        ), patch("lapis.llm.urllib.request.getproxies", return_value={"https": "http://stale-proxy:7897"}), patch(
            "lapis.llm.urllib.request.proxy_bypass", return_value=False
        ), patch("lapis.llm.urllib.request.build_opener", return_value=direct_opener), patch(
            "lapis.llm._post_json_via_resolved_ip", return_value={"choices": []}
        ) as resolved_ip:
            response = _post_json(
                "https://example.test/v1/chat/completions",
                {"model": "gpt-5"},
                config,
            )

        self.assertEqual(response, {"choices": []})
        resolved_ip.assert_called_once()
