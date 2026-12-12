"""Opt-in YASA integration: same generic program, positive / guard-negative / kill.

LAPIS_RUN_RUNTIME_TESTS=1 enables this suite. No model API or benchmark oracle.
"""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from unittest import TestCase, skipUnless

from lapis.yasa_runner import run_yasa_case


@skipUnless(os.environ.get('LAPIS_RUN_RUNTIME_TESTS') == '1', 'opt-in full YASA runtime test')
class CcecRuntimeTests(TestCase):
    def test_positive_negative_and_kill_use_actual_consumer(self):
        project = Path(__file__).resolve().parents[2]
        saved = os.environ.get('LAPIS_RUNTIME_REPORT_DIR')
        temporary = TemporaryDirectory() if not saved else None
        if saved:
            Path(saved).mkdir(parents=True, exist_ok=True)
        root = Path(mkdtemp(prefix='runtime-', dir=saved)) if saved else Path(temporary.name)
        try:
            dataset = root/'dataset'
            dataset.mkdir()
            (dataset/'sample.py').write_text(
                'def source():\n    return "input"\n\n'
                'def wrapper(value):\n    return factory().workbooks.unknown_dispatch(value)\n\n'
                'def driver():\n    value = source()\n    wrapper(value)\n')
            (dataset/'workbooks.py').write_text(
                'import os\n\n'
                'def target(value):\n    os.system(value)\n')
            rules = root/'rules.json'
            rules.write_text(json.dumps([{
                'checkerIds': ['taint_flow_python_input'],
                'sources': {'FuncCallReturnValueTaintSource': [
                    {'fsig': 'source', 'values': ['0'], 'scopeFile': 'sample.py', 'scopeFunc': 'driver'}]},
                'sinks': {'FuncCallTaintSink': [{'fsig': 'os.system', 'args': ['0']}]},
                'entrypoints': [{'filePath': '/sample.py', 'functionName': 'driver'}],
            }]))
            case = root/'case.json'
            case.write_text(json.dumps({'case_id': 'generic-runtime', 'dataset_dir': 'dataset', 'rule_file': 'rules.json'}))
            edge = {
                'edge_id': 'dispatch', 'caller': 'wrapper', 'callee': 'sample.target',
                'callee_kind': 'real_function', 'callsite': 'factory().workbooks.unknown_dispatch(value)',
                'boundary_callsite': {'file': 'sample.py', 'line': 5, 'expr': 'factory().workbooks.unknown_dispatch( value )'},
                'target': {'file': 'workbooks.py', 'line': 3, 'function': 'target'},
                'confidence': .9, 'guards': ['one argument'], 'guard_evidence': [{'evidence': {'file': 'sample.py', 'line': 10}}],
                'evidence': ['sample.py:6'], 'guard_predicates': [
                    {'fact': 'receiver_member', 'op': 'eq', 'value': 'workbooks'},
                    {'fact': 'argument_count', 'op': 'eq', 'value': 1},
                ],
            }
            reports = {}
            for label in ['baseline', 'must-link', 'must-not-link', 'must-kill', 'virtual-without-taint']:
                candidate = json.loads(json.dumps(edge))
                ccec = None
                if label != 'baseline':
                    if label == 'must-not-link':
                        candidate['guard_predicates'][1]['value'] = 2
                    if label == 'must-kill':
                        candidate['kill_predicates'] = [{'fact': 'receiver_member', 'op': 'eq', 'value': 'workbooks'}]
                    if label == 'virtual-without-taint':
                        source_path = dataset/'sample.py'
                        source_path.write_text(source_path.read_text().replace('    wrapper(value)\n', '    wrapper("constant")\n'))
                        candidate.update(callee_kind='builtin_sink', callee='os.system', virtual_sink=True,
                                         source_to_boundary_trace_complete=True)
                    ccec = root/f'{label}.json'
                    ccec.write_text(json.dumps({
                        'schema_version': 'lapis.ccec_candidates.v1',
                        'validation_mode': 'strict',
                        'contract_purpose': 'validation_sample',
                        'candidate_edges': [candidate],
                    }))
                report = run_yasa_case(tool_dir=project/'LAPIS-Tool', case_path=case,
                    out_dir=root/'runs', uast_sdk_path=Path(os.environ.get('LAPIS_UAST_SDK', '/root/YASA-Engine/dist/uast4py')),
                    label=label, timeout_seconds=60, ccec_file=ccec, checker_ids='taint_flow_python_input', dump_cg=True,
                    allow_validation_contract=True)
                reports[label] = report
                self.assertEqual(report['returncode'], 0, f'{label}: {root}')
                self.assertEqual(report['result'], 'finding' if label == 'must-link' else 'no_finding', f'{label}: {root}')
                if ccec:
                    matches = report['contract_consumption']['ccec']['materializedMatched']
                    self.assertEqual(matches > 0, label == 'must-link', f'{label}: {root}')
            print(f'CCEC runtime reports: {root}')
        finally:
            if temporary:
                temporary.cleanup()

    def test_two_materialized_edges_form_one_real_taint_chain(self):
        project = Path(__file__).resolve().parents[2]
        saved = os.environ.get('LAPIS_RUNTIME_REPORT_DIR')
        temporary = TemporaryDirectory() if not saved else None
        if saved:
            Path(saved).mkdir(parents=True, exist_ok=True)
        root = Path(mkdtemp(prefix='runtime-multiedge-', dir=saved)) if saved else Path(temporary.name)
        try:
            dataset = root/'dataset'
            dataset.mkdir()
            (dataset/'sample.py').write_text(
                'import os\n\n'
                'def source():\n    return "input"\n\n'
                'def first_target(value):\n    return second_dispatch(value)\n\n'
                'def second_target(value):\n    os.system(value)\n\n'
                'def wrapper(value):\n    return first_dispatch(value)\n\n'
                'def driver():\n    value = source()\n    wrapper(value)\n')
            rules = root/'rules.json'
            rules.write_text(json.dumps([{
                'checkerIds': ['taint_flow_python_input'],
                'sources': {'FuncCallReturnValueTaintSource': [
                    {'fsig': 'source', 'values': ['0'], 'scopeFile': 'sample.py', 'scopeFunc': 'driver'}]},
                'sinks': {'FuncCallTaintSink': [{'fsig': 'os.system', 'args': ['0']}]},
                'entrypoints': [{'filePath': '/sample.py', 'functionName': 'driver'}],
            }]))
            case = root/'case.json'
            case.write_text(json.dumps({'case_id': 'generic-multiedge', 'dataset_dir': 'dataset', 'rule_file': 'rules.json'}))
            def edge(edge_id, caller, callee, callsite, call_line, target, target_line):
                return {
                    'edge_id': edge_id, 'caller': caller, 'callee': f'sample.{callee}',
                    'callee_kind': 'real_function', 'callsite': callsite,
                    'boundary_callsite': {'file': 'sample.py', 'line': call_line, 'expr': callsite},
                    'target': {'file': 'sample.py', 'line': target_line, 'function': target},
                    'confidence': .9, 'guards': ['exact location and one argument'],
                    'guard_evidence': [{'evidence': {'file': 'sample.py', 'line': call_line}}],
                    'evidence': [f'sample.py:{target_line}'],
                    'guard_predicates': [
                        {'fact': 'source_line', 'op': 'eq', 'value': call_line},
                        {'fact': 'argument_count', 'op': 'eq', 'value': 1},
                    ],
                    'kill_predicates': [],
                }
            ccec = root/'two-edges.json'
            ccec.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [
                    edge('first', 'wrapper', 'first_target', 'first_dispatch(value)', 13, 'first_target', 6),
                    edge('second', 'first_target', 'second_target', 'second_dispatch(value)', 7, 'second_target', 9),
                ],
            }))
            report = run_yasa_case(
                tool_dir=project/'LAPIS-Tool', case_path=case, out_dir=root/'runs',
                uast_sdk_path=Path(os.environ.get('LAPIS_UAST_SDK', '/root/YASA-Engine/dist/uast4py')),
                label='multi-edge', timeout_seconds=60, ccec_file=ccec,
                checker_ids='taint_flow_python_input', dump_cg=True)
            self.assertEqual(report['returncode'], 0, root)
            self.assertEqual(report['result'], 'finding', root)
            consumption = report['contract_consumption']['ccec']
            self.assertEqual(consumption['coverageStatus'], 'fully_consumed', root)
            self.assertEqual(consumption['observedEdgeIds'], ['first', 'second'], root)
        finally:
            if temporary:
                temporary.cleanup()
