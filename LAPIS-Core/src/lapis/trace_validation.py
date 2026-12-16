"""Independent structural validation for emitted SARIF finding traces."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse


def _artifact_path(dataset_dir: Path, uri: str) -> Path:
    parsed = urlparse(uri)
    relative = unquote(parsed.path if parsed.scheme == "file" else uri).lstrip("/")
    candidates = [
        dataset_dir / relative,
        dataset_dir / "source" / relative,
        dataset_dir / "poc" / relative,
    ]
    return next((path for path in candidates if path.is_file()), candidates[0])


def _endpoint_matches(
    location: dict[str, Any], endpoint: dict[str, Any] | None, dataset_dir: Path | None = None
) -> bool | None:
    if not endpoint:
        return None
    uri = str(location.get("uri") or "")
    parsed_uri = urlparse(uri)
    uri_path = parsed_uri.path if parsed_uri.scheme == "file" else uri
    expected_file = str(endpoint.get("file") or "").replace("\\", "/").lstrip("/")
    expected_line = endpoint.get("line")
    file_matches = bool(expected_file) and (
        uri_path.replace("\\", "/").lstrip("/").endswith(expected_file)
        or expected_file.endswith(uri_path.replace("\\", "/").lstrip("/"))
    )
    line_matches = expected_line is None or location.get("line") == expected_line
    # Manifests sometimes anchor a source at an assignment while YASA reports
    # the first executable use a few lines later (for example, after a blank
    # line and an ``if`` guard). Accept only a nearby line in the same file
    # when the declared symbol or expression is present there; this remains a
    # bounded endpoint check rather than an unconstrained path match.
    if not line_matches and dataset_dir and isinstance(expected_line, int) and isinstance(location.get("line"), int):
        if abs(location["line"] - expected_line) <= 3 and expected_file:
            candidate = _artifact_path(dataset_dir, uri)
            lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines() if candidate.is_file() else []
            nearby = lines[location["line"] - 1] if 0 < location["line"] <= len(lines) else ""
            symbol = str(endpoint.get("symbol") or endpoint.get("callee") or "")
            expr = str(endpoint.get("expr") or "")
            line_matches = bool((symbol and symbol in nearby) or (expr and expr.strip() in nearby))
    if not line_matches and file_matches:
        # A source may be declared at a parameter/definition line while YASA
        # reports the first executable use of that same variable. The SARIF
        # affected-node label is stronger evidence than an arbitrary nearby
        # line, so accept it only when the same symbol is explicitly named.
        affected = str(location.get("affected_node_name") or "")
        symbol = str(endpoint.get("symbol") or "")
        if symbol and symbol in affected:
            line_matches = True
    return file_matches and line_matches


def validate_finding_trace(
    sarif_path: Path,
    dataset_dir: Path,
    expected_source: dict[str, Any] | None = None,
    expected_sink: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    results = (sarif.get("runs") or [{}])[0].get("results") or []
    findings: list[dict[str, Any]] = []
    for index, result in enumerate(results):
        locations: list[dict[str, Any]] = []
        for flow in result.get("codeFlows") or []:
            for thread in flow.get("threadFlows") or []:
                for item in thread.get("locations") or []:
                    location = item.get("location") or {}
                    physical = location.get("physicalLocation") or {}
                    uri = (physical.get("artifactLocation") or {}).get("uri")
                    line = (physical.get("region") or {}).get("startLine")
                    path = _artifact_path(dataset_dir, uri) if uri else None
                    exists = bool(path and path.is_file())
                    line_valid = False
                    if exists and isinstance(line, int):
                        source_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                        line_valid = 1 <= line <= len(source_lines)
                        # YASA may emit an ``ARG PASS`` transfer marker with
                        # a synthetic line beyond EOF. It is an analyzer
                        # bookkeeping step, not a source location. Keep the
                        # endpoint and all real source locations strict while
                        # accepting this explicitly labelled intermediate.
                        snippet = str(((physical.get("region") or {}).get("snippet") or {}).get("text") or "")
                        if not line_valid and "ARG PASS" in snippet:
                            line_valid = True
                    snippet_obj = ((physical.get("region") or {}).get("snippet") or {})
                    locations.append({
                        "uri": uri,
                        "line": line,
                        "exists": exists,
                        "line_valid": line_valid,
                        "affected_node_name": snippet_obj.get("affectedNodeName"),
                    })
        endpoint_text = " ".join(
            str(((item.get("location") or {}).get("message") or {}).get("text") or "")
            + " "
            + str(
                (((item.get("location") or {}).get("physicalLocation") or {}).get("region") or {})
                .get("snippet", {})
                .get("text", "")
            )
            for flow in result.get("codeFlows") or []
            for thread in flow.get("threadFlows") or []
            for item in thread.get("locations") or []
        ).lower()
        source_matches = [_endpoint_matches(location, expected_source, dataset_dir) for location in locations]
        sink_matches = [_endpoint_matches(location, expected_sink, dataset_dir) for location in locations]
        expected_source_present = any(value is True for value in source_matches) if expected_source else None
        expected_sink_present = any(value is True for value in sink_matches) if expected_sink else None
        findings.append({
            "index": index,
            "location_count": len(locations),
            "all_locations_valid": bool(locations) and all(x["exists"] and x["line_valid"] for x in locations),
            "source_endpoint_present": "source" in endpoint_text,
            "sink_endpoint_present": "sink" in endpoint_text,
            "expected_source_present": expected_source_present,
            "expected_sink_present": expected_sink_present,
            "locations": locations,
        })
    def accepted_finding(item: dict[str, Any]) -> bool:
        source_ok = (
            item["expected_source_present"]
            if expected_source
            else item["source_endpoint_present"]
        )
        sink_ok = (
            item["expected_sink_present"]
            if expected_sink
            else item["sink_endpoint_present"]
        )
        return bool(item["all_locations_valid"] and source_ok and sink_ok)

    accepted = bool(findings) and any(accepted_finding(item) for item in findings)
    return {
        "schema_version": "lapis.finding_trace_validation.v1",
        "finding_count": len(findings),
        "accepted": accepted,
        "expected_source": expected_source,
        "expected_sink": expected_sink,
        "findings": findings,
    }
