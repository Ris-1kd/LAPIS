"""Post-freeze independent LLM judge for CVE chain correctness."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .evaluation import _inferred_chain, _inferred_paths, _load, _oracle_chain, _verify_freeze
from .llm import LLMConfig, chat_text, extract_json_object, write_llm_artifacts


_REQUIRED_FIELDS = {
    "finding_trace_complete": bool,
    "official_cve_consistent": bool,
    "source_matches_official_entry": bool,
    "sink_matches_official_impact": bool,
    "chain_matches_official_causal_path": bool,
    "unsupported_or_extra_edges": list,
    "missing_official_steps": list,
    "verdict": str,
    "reason": str,
    "confidence": (int, float),
}


def _validate_judgement(response: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(response, dict):
        raise ValueError("CVE judge response must be a JSON object")
    for key, expected in _REQUIRED_FIELDS.items():
        if not isinstance(response.get(key), expected):
            raise ValueError(f"CVE judge response requires {key}")
    if response["verdict"] not in {"consistent", "inconsistent", "inconclusive"}:
        raise ValueError("CVE judge verdict must be consistent, inconsistent, or inconclusive")
    if not 0.0 <= float(response["confidence"]) <= 1.0:
        raise ValueError("CVE judge confidence must be within [0, 1]")
    return response


def judge_frozen_result(
    inference_path: Path,
    oracle_path: Path,
    out_path: Path,
    config: LLMConfig,
) -> dict[str, Any]:
    """Ask an independent LLM to assess a frozen chain after oracle comparison.

    This function is intentionally unreachable from the blind E2E runner.
    """

    # This check is intentionally before opening official CVE material.  It
    # prevents a mutable inference report from being judged against the oracle
    # and makes this evaluator unusable as a repair-feedback channel.
    freeze = _verify_freeze(inference_path)
    if not freeze["verified"]:
        raise ValueError("refusing CVE judgement: inference report is not frozen")
    inference = _load(inference_path)
    oracle = _load(oracle_path)
    payload = {
        "cve_reference": oracle.get("official_cve") or oracle.get("cve") or oracle.get("vulnerability"),
        "expected_gap_type": oracle.get("expected_gap_type") or (oracle.get("classification") or {}).get("expected_gap_type"),
        "expected_chain": _oracle_chain(oracle),
        "inferred_chain": _inferred_chain(inference),
        "inferred_paths": _inferred_paths(inference),
        "inference_result": inference.get("inference_result"),
        "closure_validation": inference.get("closure_validation"),
        "official_chain_evidence": (
            oracle.get("official_chain_evidence") or oracle.get("official_description")
            or oracle.get("advisory") or oracle.get("references") or []
        ),
    }
    prompt = """You are an independent post-freeze CVE chain judge. The inference is already frozen.
Do not propose repairs and do not change the contract. Judge whether the inferred source-to-sink
chain is complete and consistent with the CVE reference and expected chain. Do not infer a
missing official step from a similarly named function. Return JSON only:
{"finding_trace_complete": true, "official_cve_consistent": true,
 "source_matches_official_entry": true, "sink_matches_official_impact": true,
 "chain_matches_official_causal_path": true, "unsupported_or_extra_edges": [],
 "missing_official_steps": [], "verdict": "consistent|inconsistent|inconclusive",
 "reason": "", "confidence": 0.0}

Frozen evaluation payload:
""" + json.dumps(payload, indent=2, ensure_ascii=False)
    raw = chat_text(prompt, config)
    response = _validate_judgement(extract_json_object(raw))
    report = {
        "schema_version": "lapis.independent_cve_chain_judgement.v2",
        "evaluation_phase": "post_freeze_only",
        "repair_feedback_permitted": False,
        "judge_model": config.model,
        "inference": str(inference_path.resolve()),
        "oracle": str(oracle_path.resolve()),
        "freeze": freeze,
        "judgement": response,
    }
    write_llm_artifacts(out_path, report, raw)
    return report
