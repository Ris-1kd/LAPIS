"""Attribute existing analyzer records to exact submitted contracts."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .ccec_execution import actual_callsite_check


def ccec_observations(report_dir: Path, contract: dict[str, Any]) -> dict[str, Any]:
    rows = []
    for name in ("lapis-ccec-diagnostics.jsonl", "lapis-ccec-materialized-diagnostics.jsonl"):
        path = report_dir / name
        if not path.is_file():
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                rows.append((name, number, row))
    dataset = Path(contract["dataset_dir"]).resolve() if contract.get("dataset_dir") else None

    def filename(value):
        path = Path(str(value or ""))
        if dataset and path.is_absolute():
            try:
                return path.resolve().relative_to(dataset).as_posix()
            except ValueError:
                return path.as_posix()
        return path.as_posix()

    def identity(edge):
        target = edge.get("target") or {}
        return (edge.get("edge_id"), edge.get("callee"), edge.get("boundary_callsite"),
                filename(target.get("file")), target.get("line"),
                str(target.get("function") or "").rsplit(".", 1)[-1],
                tuple(target.get("args") or []), tuple(edge.get("guards") or []))

    def boundary_location(edge):
        """Return a candidate's exact file/line location when it is encoded."""
        boundary = str(edge.get("boundary_callsite") or "")
        match = re.match(r"^(.*):(\d+):[^:]*:", boundary)
        if not match:
            return None
        return filename(match.group(1)), int(match.group(2))

    observations, failures, attributed = [], [], set()
    materialized_edges = set()
    for edge in contract.get("candidate_edges") or []:
        matching, rejected, mismatched, unverified, contextual = [], [], [], [], []
        expected_location = boundary_location(edge)
        for name, number, row in rows:
            submitted = row.get("edge")
            # An ID or global match counter cannot disambiguate a revised
            # target/guard. Missing identity remains unknown.
            if not isinstance(submitted, dict) or identity(submitted) != identity(edge):
                continue
            attributed.add((name, number))
            record = {"diagnostic_file": name, "record_line": number,
                      "file": row.get("file"), "line": row.get("line"), "callsite": row.get("callsite"),
                      "reason": row.get("reason")}
            if row.get("matched") is True:
                check = actual_callsite_check(row, edge, dataset)
                record["callsite_check"] = check
                if check == "exact":
                    matching.append(record)
                elif check == "mismatch":
                    mismatched.append(record)
                elif expected_location:
                    try:
                        observed_location = (filename(row.get("file")), int(row.get("line") or 0))
                    except (TypeError, ValueError):
                        observed_location = None
                    if observed_location and observed_location != expected_location:
                        # The analyzer can repeat an edge identity in an outer
                        # execution context. A record from another file/line
                        # cannot verify or contradict this candidate's callsite;
                        # retain it as context and require an exact record for
                        # application evidence.
                        record["callsite_check"] = check
                        contextual.append(record)
                    else:
                        unverified.append(record)
                else:
                    unverified.append(record)
            elif row.get("action") in {"reject", "error"}:
                rejected.append(record)
        status = ("unreliable" if mismatched or unverified else "observed" if matching
                  else "rejected" if rejected else "not_observed")
        materialized_count = sum(r["diagnostic_file"] == "lapis-ccec-materialized-diagnostics.jsonl"
                                 for r in matching)
        if materialized_count:
            target = edge.get("target") or {}
            materialized_edges.add(json.dumps([
                edge.get("boundary_callsite"), filename(target.get("file")),
                target.get("line"), target.get("function"),
            ], sort_keys=True))
        observations.append({
            "edge_id": edge.get("edge_id"), "callsite": edge.get("boundary_callsite"),
            "target": edge.get("target"), "application_status": status,
            "match_record_count": len(matching), "records": matching[:8],
            "materialized_match_record_count": materialized_count,
            "rejections": rejected[:8],
            "mismatched_callsite_count": len(mismatched), "mismatched_callsites": mismatched[:8],
            "unverified_callsite_count": len(unverified), "unverified_callsites": unverified[:8],
            "contextual_record_count": len(contextual), "contextual_records": contextual[:8],
            "target_entry_status": "unknown", "taint_propagation_status": "unknown",
            "limitation": "target matching is not target-body execution or source-to-sink propagation; absence of a record is not proof of failure",
        })
        failures.extend({"edge_id": edge.get("edge_id"), **r} for r in rejected + mismatched)
    unattributed_matches = sum(row.get("matched") is True and (name, number) not in attributed
                               for name, number, row in rows)
    verified_count = sum(item["match_record_count"] for item in observations)
    reliable = (verified_count > 0 and not unattributed_matches
                and all(item["application_status"] != "unreliable" for item in observations))
    return {"per_edge_application": observations, "failed_boundaries": failures[:20],
            "application_reliable": reliable, "verified_match_count": verified_count,
            "verified_materialized_edge_count": len(materialized_edges),
            "unattributed_matched_count": unattributed_matches,
            "unattributed_diagnostic_count": len(rows) - len(attributed)}
