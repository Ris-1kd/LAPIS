import sys
import tempfile
import unittest
from pathlib import Path

from lapis.cli import _build_static_dataflow_graph, _extract_scoped_function_evidence
from lapis.contract_review import _matching_static_path_transfer
from lapis.e2e import _ctpc_static_graph_coverage


class StaticDataflowCollectionTests(unittest.TestCase):
    def test_python_container_and_tuple_return_edges_are_native_static_transfers(self):
        graph = {
            "path_found": True,
            "path_edges": [
                {"kind": "tuple_return_mapping_to_assignment"},
                {"kind": "mapping_value_lookup_argument_to_parameter"},
                {"kind": "sequence_append_element"},
                {"kind": "tuple_return_collection_to_assignment"},
            ],
        }
        coverage = _ctpc_static_graph_coverage(graph, None)
        self.assertTrue(coverage["covered"], coverage["missing"])

    def test_nested_enumerate_append_and_zip_path_reaches_sink(self):
        source_text = '''class SearchOp:
    def __init__(self, filter):
        self.filter = filter

def search(filter):
    return batch([SearchOp(filter)])

def batch(ops):
    grouped_ops, count = _group_ops(ops)
    if SearchOp in grouped_ops:
        return _batch_search_ops(grouped_ops[SearchOp])
    return []

def _group_ops(ops):
    grouped_ops = defaultdict(list)
    for idx, op in enumerate(ops):
        grouped_ops[type(op)].append((idx, op))
    return grouped_ops, len(ops)

def _prepare(search_ops):
    queries = []
    for idx, (_, op) in enumerate(search_ops):
        conditions = []
        for key, value in op.filter.items():
            conditions.append("path " + key)
        query = "SELECT " + " AND ".join(conditions)
        queries.append((query, []))
    return queries, []

def _batch_search_ops(search_ops):
    queries, extras = _prepare(search_ops)
    cur = Cursor()
    for (_, _), (query, params) in zip(search_ops, queries):
        cur.execute(query, params)
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dataset_dir = root / "dataset"
            package_dir = dataset_dir / "pkg"
            package_dir.mkdir(parents=True)
            source_path = package_dir / "sample.py"
            source_path.write_text(source_text, encoding="utf-8")
            sink_line = next(
                index for index, line in enumerate(source_text.splitlines(), 1)
                if line.strip() == "cur.execute(query, params)"
            )
            case = {
                "analysis_scope": {
                    "source_files": ["pkg/sample.py"],
                    "sink_files": ["pkg/sample.py"],
                    "functions_of_interest": [
                        "search", "batch", "_group_ops", "_prepare", "_batch_search_ops"
                    ],
                },
                "source": {"file": "pkg/sample.py", "line": 5, "symbol": "filter"},
                "sink": {"file": "pkg/sample.py", "line": sink_line, "callee": "cur.execute"},
            }
            scoped = _extract_scoped_function_evidence(root, dataset_dir, case)
            graph = _build_static_dataflow_graph(
                case,
                scoped,
                {
                    "argument": "query",
                    "observations": [{
                        "kind": "sink_callsite_anchor",
                        "file": "pkg/sample.py",
                        "function": "_batch_search_ops",
                        "line": sink_line,
                    }],
                },
            )
            mapping_line = next(
                index for index, line in enumerate(source_text.splitlines(), 1)
                if line.strip() == "for key, value in op.filter.items():"
            )
            mapping_edge = {
                "event": "assignment",
                "pattern": {"kind": "static_evidence_transfer", "operator": "mapping_container_to_keys"},
                "from": {"fact": "tainted_symbol", "expr": "op.filter"},
                "to": {"fact": "mapping_key", "access_path": "op.filter.keys()[*]"},
                "evidence": {
                    "file": "pkg/sample.py", "line": mapping_line,
                    "code": "for key, value in op.filter.items():",
                },
            }
            self.assertTrue(graph["path_found"], graph.get("source_frontier_nodes"))
            self.assertEqual(graph["path_edges"][0]["kind"], "source_anchor")
            self.assertEqual(graph["path_edges"][-1]["kind"], "sink_argument")
            self.assertIsNotNone(
                _matching_static_path_transfer(mapping_edge, {"static_dataflow_graph": graph}, dataset_dir)
            )


if __name__ == "__main__":
    unittest.main()
