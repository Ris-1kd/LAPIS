"""Independent benign binding probes; never executes a benchmark program."""
import contextlib
import io
import json
from pathlib import Path

from lapis.yasa_runner import run_yasa_case
from lapis.ccec import validate_ccec_candidates
from lapis.call_boundary import inspect_call_boundaries


FIXTURES = {
    "direct_nested": """def make(prefix):
    class Receiver:
        @classmethod
        def deliver(cls, value):
            print(prefix + value)
    return Receiver

def entry(data):
    receiver = make("tag:")
    receiver.deliver(data)
""",
    "aliased_nested": """def make(prefix):
    class Receiver:
        @classmethod
        def deliver(cls, value):
            print(prefix + value)
    return Receiver

def entry(data):
    receiver = make("tag:")
    callback = receiver.deliver
    callback(data)
""",
    "explicit_callback": """def registered(fn):
    return classmethod(fn)

class Base:
    def __init__(self, values):
        self.check(values)

def make(prefix):
    class Receiver(Base):
        @registered
        def check(cls, values):
            print(prefix + values)
    return Receiver

def entry(data):
    receiver = make("tag:")
    receiver(data)
""",
    # An unavailable framework is deliberately a separate negative capability
    # probe. It is not a substitute implementation of any real framework.
    "external_callback": """from unavailable_framework import Base, registered

def make(prefix):
    class Receiver(Base):
        @registered
        def check(cls, values):
            print(prefix + values)
    return Receiver

def entry(data):
    receiver = make("tag:")
    receiver(data)
""",
}

def trace_endpoints(sarif_path: Path, source_line: int, sink_line: int) -> bool:
    """Check exact ordered physical endpoints, not variable names in prose."""
    if not sarif_path.is_file():
        return False
    document = json.loads(sarif_path.read_text(encoding="utf-8"))
    for run in document.get("runs", []):
        for finding in run.get("results", []):
            for flow in finding.get("codeFlows", []):
                for thread in flow.get("threadFlows", []):
                    locations = thread.get("locations", [])
                    if len(locations) < 2:
                        continue
                    first = (locations[0].get("location") or {}).get("physicalLocation") or {}
                    last = (locations[-1].get("location") or {}).get("physicalLocation") or {}
                    def matches(location, line):
                        uri = str((location.get("artifactLocation") or {}).get("uri") or "").replace("\\", "/")
                        return uri.rsplit("/", 1)[-1] == "sample.py" and (location.get("region") or {}).get("startLine") == line
                    if matches(first, source_line) and matches(last, sink_line):
                        return True
    return False


def probe_binding_capabilities(tool_dir: Path, uast_sdk_path: Path, out_dir: Path,
                               checker_ids: str = "taint_flow_python_input") -> dict:
    """Report observed behaviors, without generalizing to all framework callbacks."""
    if out_dir.exists() and any(out_dir.iterdir()):
        raise ValueError("binding probe output directory must be new or empty")
    out_dir.mkdir(parents=True, exist_ok=True)
    reports = {}
    for name, code in FIXTURES.items():
        root = out_dir / "probes" / name
        dataset = root / "dataset"
        dataset.mkdir(parents=True, exist_ok=True)
        (dataset / "sample.py").write_text(code)
        lines = code.splitlines()
        entry_line = next(i for i,s in enumerate(lines,1) if s.startswith("def entry"))
        sink_line = next(i for i,s in enumerate(lines,1) if "print(" in s)
        sink_function = "check" if "callback" in name and name != "aliased_nested" else "deliver"
        case = {
            "case_id": "benign-binding-" + name, "dataset_dir": "dataset", "rule_file": "rules.json",
            "source": {"file": "sample.py", "line": entry_line, "symbol": "data"},
            "sink": {"file": "sample.py", "line": sink_line, "callee": "print"},
        }
        rules = [{
            "checkerIds": [checker_ids],
            "entrypoints": [{"filePath": "/sample.py", "functionName": "entry",
                            "funcLocStart": entry_line, "funcLocEnd": len(lines)}],
            "sources": {"TaintSource": [{"path": "data", "kind": "PYTHON_INPUT",
                         "scopeFile": "/sample.py", "scopeFunc": "entry",
                         "locStart": entry_line, "locEnd": entry_line}]},
            "sinks": {"FuncCallTaintSink": [{"fsig": "print", "args": ["0"],
                       "scopeFile": "/sample.py", "scopeFunc": sink_function,
                       "locStart": sink_line, "locEnd": sink_line}]},
            "sanitizers": [], "outputAtTaint": {"traceStrategy": "full"},
        }]
        (root / "case.json").write_text(json.dumps(case, indent=2))
        (root / "rules.json").write_text(json.dumps(rules, indent=2))
        runtime = {"status": "not_run_missing_framework"}
        if name != "external_callback":
            namespace = {}
            capture = io.StringIO()
            with contextlib.redirect_stdout(capture):
                exec(compile(code, "benign_sample.py", "exec"), namespace)
                namespace["entry"]("payload")
            runtime = {"status": "executed_benign_fixture", "output": capture.getvalue(),
                       "expected_output_matched": capture.getvalue() == "tag:payload\n"}
        run = run_yasa_case(tool_dir, root / "case.json", root / "runs", uast_sdk_path, "baseline",
                           checker_ids=checker_ids, dump_cg=True)
        graph = root / "runs/baseline/callgraph.json"
        diagnostic = inspect_call_boundaries(dataset, graph, case["source"], case["sink"])
        (root / "boundaries.json").write_text(json.dumps(diagnostic, indent=2))
        reports[name] = {
            "fixture_only": True, "runtime": runtime,
            "baseline_trace_endpoints_observed": trace_endpoints(root / "runs/baseline/report.sarif", entry_line, sink_line),
            "baseline_counts": {k: (run.get("summary") or {}).get(k)
                                for k in ("markedSourceCount", "matchedSinkCount", "findingCount")},
            "boundary_counts": diagnostic.get("counts"), "callback_replacement_attempted": False,
        }
        if name == "aliased_nested":
            target_line = next(i for i,s in enumerate(lines,1) if "def deliver(" in s)
            call_line = next(i for i,s in enumerate(lines,1) if s.strip() == "callback(data)")
            target = f"sample.make.Receiver.deliver#line_{target_line}"
            contract = {"dataset_dir": str(dataset), "candidate_edges": [{
                "edge_id": "observed-method-alias", "caller": "entry", "callsite": "callback(data)",
                "boundary_callsite": f"sample.py:{call_line}:entry:callback(data)",
                "callee_kind": "real_function", "callee": target,
                "target": {"file": "sample.py", "line": target_line, "function": "deliver", "args": ["cls", "value"]},
                "confidence": 1, "guards": ["callback is assigned receiver.deliver at the preceding source statement"],
                "guard_evidence": [{"evidence": {"file": "sample.py", "line": call_line-1,
                                               "code": "callback = receiver.deliver"}}],
                "evidence": ["make returns Receiver; callback is the explicit method alias"],
                "contract": {"effects": [{"kind": "add_call_edge", "to": target, "at": "callback(data)"}]},
            }]}
            path = root / "ccec.json"
            path.write_text(json.dumps(contract, indent=2))
            validation = validate_ccec_candidates(path, root / "validation.json")
            reports[name]["ccec_validation"] = validation["status"]
            if validation["status"] == "accepted":
                rerun = run_yasa_case(tool_dir, root / "case.json", root / "runs", uast_sdk_path, "with-ccec",
                                     ccec_file=path, checker_ids=checker_ids, dump_cg=True)
                reports[name]["ccec_counts"] = {k: (rerun.get("summary") or {}).get(k)
                                               for k in ("markedSourceCount", "matchedSinkCount", "findingCount")}
                reports[name]["contract_consumption"] = rerun.get("contract_consumption")
                reports[name]["ccec_trace_endpoints_observed"] = trace_endpoints(root / "runs/with-ccec/report.sarif", entry_line, sink_line)
                matched = ((rerun.get("contract_consumption") or {}).get("ccec") or {}).get("materializedMatched", 0)
                reports[name]["ccec_binding_result"] = (
                    "native_flow_endpoints_observed" if reports[name]["ccec_trace_endpoints_observed"] else
                    "consumed_without_proven_flow" if matched else "contract_not_consumed")
    (out_dir / "probe-summary.json").write_text(json.dumps(reports, indent=2))
    return reports



def add_parser(subparsers):
    parser = subparsers.add_parser("probe-ccec-bindings", help="Run isolated benign nested-class and callback binding probes")
    parser.add_argument("--tool-dir", required=True, type=Path)
    parser.add_argument("--uast-sdk-path", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--checker-ids", default="taint_flow_python_input")


def run_command(args):
    reports = probe_binding_capabilities(args.tool_dir, args.uast_sdk_path, args.out_dir, args.checker_ids)
    print(json.dumps(reports, indent=2))

