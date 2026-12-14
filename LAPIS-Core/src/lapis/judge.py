"""Post-freeze independent LLM judge for CVE chain correctness."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .evaluation import _inferred_chain, _load, _oracle_chain
from .llm import LLMConfig, chat_text, extract_json_object


def judge_frozen_result(
    inference_path: Path,
    oracle_path: Path,
    out_path: Path,
    config: LLMConfig,
) -> dict[str, Any]:
    """Ask an independent LLM to assess a frozen chain after oracle comparison.

    This function is intentionally unreachable from the blind E2E runner.
    """

    inference = _load(inference_path)
    oracle = _load(oracle_path)
    payload = {
        "cve_reference": oracle.get("official_cve") or oracle.get("cve") or oracle.get("vulnerability"),
        "expected_gap_type": oracle.get("expected_gap_type") or (oracle.get("classification") or {}).get("expected_gap_type"),
        "expected_chain": _oracle_chain(oracle),
        "inferred_chain": _inferred_chain(inference),
        "inference_result": inference.get("inference_result"),
        "closure_validation": inference.get("closure_validation"),
    }
    prompt = """You are an independent post-freeze CVE chain judge. The inference is already frozen.
Do not propose repairs and do not change the contract. Judge whether the inferred source-to-sink
chain is complete and consistent with the CVE reference and expected chain. Return JSON only:
{"chain_complete": true, "official_cve_consistent": true, "missing_nodes": [], "extra_nodes": [], "reason": "", "confidence": 0.0}

Frozen evaluation payload:
""" + json.dumps(payload, indent=2, ensure_ascii=False)
    response = extract_json_object(chat_text(prompt, config))
    report = {
        "schema_version": "lapis.independent_chain_judgement.v1",
        "evaluation_phase": "post_freeze_only",
        "judge_model": config.model,
        "inference": str(inference_path.resolve()),
        "oracle": str(oracle_path.resolve()),
        "judgement": response,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
