import unittest

from lapis.runtime_diagnostics import diagnose_runtime_endpoints


class RuntimeDiagnosticsTests(unittest.TestCase):
    def test_routes_static_invalid_rule_to_regeneration(self):
        report = diagnose_runtime_endpoints({
            "role_states": {"entrypoints": "runtime_matched", "sources": "runtime_matched", "sinks": "rule_anchor_invalid"},
            "baseline_counts": {"entrypoints": 1, "sources": 1, "sinks": 0},
        })
        self.assertEqual(report["next_step"], "regenerate_endpoint_rules")

    def test_routes_stable_runtime_misses_by_role(self):
        probe = {"role_states": {"entrypoints": "runtime_unreached_or_unmatched", "sources": "runtime_unreached_or_unmatched", "sinks": "runtime_unreached_or_unmatched"}}
        entry = diagnose_runtime_endpoints({**probe, "baseline_counts": {"entrypoints": 0, "sources": 0, "sinks": 0}})
        source = diagnose_runtime_endpoints({**probe, "baseline_counts": {"entrypoints": 1, "sources": 0, "sinks": 0}})
        sink = diagnose_runtime_endpoints({**probe, "baseline_counts": {"entrypoints": 1, "sources": 1, "sinks": 0}})
        self.assertEqual(entry["status"], "entrypoint_runtime_missing")
        self.assertEqual(source["status"], "source_runtime_missing")
        self.assertEqual(sink["next_step"], "diagnose_source_to_sink_corridor")

    def test_instability_overrides_role_specific_diagnosis(self):
        report = diagnose_runtime_endpoints(
            {"role_states": {"entrypoints": "runtime_unreached_or_unmatched"}, "baseline_counts": {"entrypoints": 0}},
            {"diagnosis": "endpoint_matching_or_symbol_interpretation_instability"},
        )
        self.assertEqual(report["status"], "baseline_instability")
