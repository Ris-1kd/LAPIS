import ast
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from types import SimpleNamespace

from lapis.ccec import validate_ccec_candidates
from lapis.cli import _find_function, _extract_scoped_function_evidence
from lapis.e2e import _classify_runtime_edges, run_end_to_end_case
from lapis.gate import summarize_callgraph
from lapis.prompt import _oracle_safe_structure
from lapis.diagnosis import diagnose_gap
from lapis.yasa_runner import _infer_checker_ids, _run_command, summarize_contract_consumption


class CcecImprovementTests(TestCase):
    def test_checker_ids_are_inferred_from_case_rules_without_silent_default(self):
        with TemporaryDirectory() as tmp:
            rules = Path(tmp)/'rules.json'
            rules.write_text(json.dumps([
                {'checkerIds': ['first', 'second']},
                {'checkerIds': 'second'},
                {'checkerIds': ['third']},
            ]))
            self.assertEqual(_infer_checker_ids(rules), 'first,second,third')

    def test_validation_rejects_unconsumable_targets_duplicate_ids_and_unknown_guards(self):
        edge = dict(edge_id='edge', caller='a', callee='b', callsite='b()', guards=['evidence'],
                    guard_evidence=[{}], evidence=['source'], confidence=.8, callee_kind='real_function',
                    target=dict(file='module.py', line=2, function='b'))
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp) / 'edges.json', Path(tmp) / 'validation.json'
            def validate(edges):
                path.write_text(json.dumps(dict(candidate_edges=edges)))
                return validate_ccec_candidates(path, out)['status']
            self.assertEqual(validate([edge]), 'accepted')
            self.assertEqual(validate([{**edge, 'target': None}]), 'rejected')
            self.assertEqual(validate([edge, edge]), 'rejected')
            self.assertEqual(validate([{**edge, 'confidence': 'not a number'}]), 'rejected')
            self.assertEqual(validate([{**edge, 'guard_predicates': [{'fact': 'unsupported', 'op': 'eq', 'value': 1}]}]), 'rejected')
            materialized = {**edge, 'callee_kind': 'materialized_factory_method', 'target': None}
            self.assertEqual(validate([materialized]), 'rejected')

    def test_v1_protocol_requires_location_identity_and_rejects_unknown_version(self):
        edge = dict(edge_id='edge', caller='a', callee='b', callsite='b()', guards=['evidence'],
                    guard_evidence=[{}], evidence=['source'], confidence=.8, callee_kind='real_function',
                    boundary_callsite={'file': 'module.py', 'line': 3, 'expr': 'b()'},
                    target={'file': 'module.py', 'line': 2, 'function': 'b'})
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            strict_edge = {**edge, 'guard_predicates': [
                {'fact': 'callee_symbol', 'op': 'eq', 'value': 'b'}]}
            path.write_text(json.dumps({'schema_version': 'lapis.ccec_candidates.v1',
                                        'validation_mode': 'strict', 'candidate_edges': [strict_edge]}))
            report = validate_ccec_candidates(path, out)
            self.assertEqual(report['status'], 'accepted')
            self.assertEqual(report['protocol']['mode'], 'strict')
            path.write_text(json.dumps({'schema_version': 'lapis.ccec_candidates.v1',
                                        'validation_mode': 'strict',
                                        'candidate_edges': [{**strict_edge, 'boundary_callsite': 'b()'}]}))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'rejected')
            path.write_text(json.dumps({'schema_version': 'lapis.ccec_candidates.v99',
                                        'validation_mode': 'strict', 'candidate_edges': [strict_edge]}))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'rejected')
            path.write_text(json.dumps({'schema_version': 'lapis.ccec_candidates.v1',
                                        'validation_mode': 'strict', 'candidate_edges': [edge]}))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'rejected')

    def test_validation_sample_allows_intentional_negative_guard_but_repair_does_not(self):
        edge = dict(
            edge_id='edge', caller='a', callee='b', callsite='obj.run(x)', guards=['evidence'],
            guard_evidence=[{}], evidence=['source'], confidence=.8, callee_kind='real_function',
            boundary_callsite={'file': 'module.py', 'line': 3, 'expr': 'obj.run(x)'},
            target={'file': 'module.py', 'line': 2, 'function': 'b'},
            guard_predicates=[{'fact': 'callee_member', 'op': 'eq', 'value': 'other'}],
        )
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            base = {'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                    'candidate_edges': [edge]}
            path.write_text(json.dumps(base))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'rejected')
            path.write_text(json.dumps({**base, 'contract_purpose': 'validation_sample'}))
            report = validate_ccec_candidates(path, out)
            self.assertEqual(report['status'], 'accepted')
            self.assertEqual(report['protocol']['contract_purpose'], 'validation_sample')

    def test_strict_guards_reject_placeholders_and_unobservable_receiver_symbols(self):
        edge = dict(
            edge_id='edge', caller='a', callee='b', callsite='factory(x).validate(value)',
            guards=['evidence'], guard_evidence=[{}], evidence=['source'], confidence=.8,
            callee_kind='real_function',
            boundary_callsite={'file': 'module.py', 'line': 3, 'expr': 'factory(x).validate(value)'},
            target={'file': 'module.py', 'line': 2, 'function': 'b'},
        )
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            def status(predicate):
                path.write_text(json.dumps({
                    'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                    'candidate_edges': [{**edge, 'guard_predicates': [predicate]}]}))
                return validate_ccec_candidates(path, out)
            placeholder = status({'fact': 'callee_symbol', 'op': 'eq', 'value': 'factory(...).validate'})
            self.assertEqual(placeholder['status'], 'rejected')
            unobservable = status({'fact': 'receiver_symbol', 'op': 'eq', 'value': 'factory'})
            self.assertEqual(unobservable['status'], 'rejected')
            executable = status({'fact': 'callee_member', 'op': 'eq', 'value': 'validate'})
            self.assertEqual(executable['status'], 'accepted')
            false_at_boundary = status({'fact': 'callee_member', 'op': 'eq', 'value': 'other'})
            self.assertEqual(false_at_boundary['status'], 'rejected')
            receiver_member = status({'fact': 'receiver_member', 'op': 'eq', 'value': 'validate'})
            self.assertEqual(receiver_member['status'], 'rejected')

    def test_receiver_member_observes_nested_call_receiver_without_guessing_its_type(self):
        edge = dict(
            edge_id='edge', caller='a', callee='b', callsite='factory(x).workbooks.validate(value)',
            guards=['evidence'], guard_evidence=[{}], evidence=['source'], confidence=.8,
            callee_kind='real_function',
            boundary_callsite={
                'file': 'module.py', 'line': 3,
                'expr': 'factory(x).workbooks.validate(value)',
            },
            target={'file': 'workbooks.py', 'line': 2, 'function': 'validate'},
            guard_predicates=[
                {'fact': 'receiver_member', 'op': 'eq', 'value': 'workbooks'},
                {'fact': 'callee_member', 'op': 'eq', 'value': 'validate'},
            ],
        )
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [edge],
            }))
            report = validate_ccec_candidates(path, out)
            self.assertEqual(report['status'], 'accepted')
            facts = {item['predicate']['fact']: item['observable_value']
                     for item in report['edge_results'][0]['predicate_diagnostics']}
            self.assertEqual(facts['receiver_member'], 'workbooks')
            wrong = dict(edge)
            wrong['target'] = {'file': 'actions.py', 'line': 2, 'function': 'validate'}
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [wrong],
            }))
            rejected = validate_ccec_candidates(path, out)
            self.assertEqual(rejected['status'], 'rejected')
            self.assertFalse(rejected['edge_results'][0]['checks']['receiver_member_target_consistent'])

    def test_receiver_member_observes_simple_receiver_and_rebound_alias_is_allowed(self):
        edge = dict(
            edge_id='edge', caller='a', callee='filesystem.get_data_path', callsite='p.get_data_path(x)',
            guards=['evidence'], guard_evidence=[{}], evidence=['source'], confidence=.8,
            callee_kind='rebound_function',
            boundary_callsite={'file': 'module.py', 'line': 3, 'expr': 'p.get_data_path(x)'},
            target={'file': 'filesystem.py', 'line': 2, 'function': 'get_data_path'},
            guard_predicates=[
                {'fact': 'receiver_member', 'op': 'eq', 'value': 'p'},
                {'fact': 'callee_member', 'op': 'eq', 'value': 'get_data_path'},
            ],
        )
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [edge],
            }))
            report = validate_ccec_candidates(path, out)
            self.assertEqual(report['status'], 'accepted')
            facts = {item['predicate']['fact']: item['observable_value']
                     for item in report['edge_results'][0]['predicate_diagnostics']}
            self.assertEqual(facts['receiver_member'], 'p')

            real_edge = {**edge, 'callee_kind': 'real_function'}
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [real_edge],
            }))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'accepted')

    def test_self_rooted_injected_field_does_not_require_field_name_to_match_target_owner(self):
        edge = dict(
            edge_id='edge', caller='_receive_messages', callee='LivekitFrameSerializer.deserialize',
            callsite='self._params.serializer.deserialize(message)', guards=['evidence'],
            guard_evidence=[{}], evidence=['source'], confidence=.8, callee_kind='real_function',
            boundary_callsite={
                'file': 'transports/websocket/fastapi.py', 'line': 286,
                'function': '_receive_messages',
                'expr': 'self._params.serializer.deserialize(message)',
            },
            target={'file': 'serializers/livekit.py', 'line': 83, 'function': 'deserialize'},
            guard_predicates=[
                {'fact': 'receiver_member', 'op': 'eq', 'value': 'serializer'},
                {'fact': 'callee_member', 'op': 'eq', 'value': 'deserialize'},
                {'fact': 'source_line', 'op': 'eq', 'value': 286},
            ],
        )
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [edge],
            }))
            report = validate_ccec_candidates(path, out)
            self.assertEqual(report['status'], 'accepted')
            result = report['edge_results'][0]
            self.assertTrue(result['checks']['receiver_member_target_consistent'])
            self.assertIn('injected field role', result['receiver_member_target_reason'])

    def test_explicit_stdlib_callee_cannot_target_unrelated_project_method(self):
        edge = dict(
            edge_id='edge', caller='a', callee='URLInputHandler.load', callsite='json.load(f)',
            guards=['evidence'], guard_evidence=[{}], evidence=['source'], confidence=.8,
            callee_kind='real_function',
            boundary_callsite={'file': 'handlers.py', 'line': 10, 'expr': 'json.load(f)'},
            target={'file': 'project/handlers.py', 'line': 20, 'function': 'load'},
            guard_predicates=[
                {'fact': 'callee_member', 'op': 'eq', 'value': 'load'},
                {'fact': 'source_line', 'op': 'eq', 'value': 10},
            ],
        )
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [edge],
            }))
            report = validate_ccec_candidates(path, out)
            self.assertEqual(report['status'], 'rejected')
            result = report['edge_results'][0]
            self.assertFalse(result['checks']['stdlib_callee_target_consistent'])

    def test_runner_marks_checker_exceptions_as_engine_errors_even_with_zero_exit(self):
        run = _run_command(
            ['python3', '-c', 'print("Error occured in:checker.trigger! Stack detail has been logged")'],
            Path.cwd(),
        )
        self.assertEqual(run['returncode'], 0)
        self.assertTrue(run['engine_error_detected'])

    def test_preflight_rejects_ambiguous_targets_and_guards_false_at_declared_boundary(self):
        def edge(edge_id, target, predicates=None):
            value = dict(
                edge_id=edge_id, caller='a', callee=target, callsite='obj.run(x)',
                guards=['evidence'], guard_evidence=[{}], evidence=['source'], confidence=.8,
                callee_kind='real_function',
                boundary_callsite={'file': 'module.py', 'line': 3, 'expr': 'obj.run(x)'},
                target={'file': 'module.py', 'line': 10 if target == 'one' else 20, 'function': target},
            )
            if predicates is not None:
                value['guard_predicates'] = predicates
            return value
        with TemporaryDirectory() as tmp:
            path, out = Path(tmp)/'edges.json', Path(tmp)/'validation.json'
            path.write_text(json.dumps({'candidate_edges': [edge('a', 'one'), edge('b', 'two')]}))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'rejected')
            path.write_text(json.dumps({
                'schema_version': 'lapis.ccec_candidates.v1', 'validation_mode': 'strict',
                'candidate_edges': [
                    edge('a', 'one', [{'fact': 'callee_member', 'op': 'eq', 'value': 'run'}]),
                    edge('b', 'two', [{'fact': 'callee_member', 'op': 'neq', 'value': 'run'}]),
                ],
            }))
            self.assertEqual(validate_ccec_candidates(path, out)['status'], 'rejected')

    def test_iteration_retains_pending_edges_and_drops_only_explicit_rejections(self):
        previous = {'candidate_edges': [
            {'edge_id': 'consumed'}, {'edge_id': 'pending'}, {'edge_id': 'rejected'}]}
        with TemporaryDirectory() as tmp:
            diagnostics = Path(tmp)/'diagnostics.jsonl'
            diagnostics.write_text('\n'.join([
                json.dumps({'matched': True, 'edge': {'edge_id': 'consumed'}}),
                json.dumps({'matched': False, 'reason': 'guard false: argument_count',
                            'edge': {'edge_id': 'rejected'}}),
            ]))
            retained, states, reasons = _classify_runtime_edges(previous, diagnostics)
        self.assertEqual([edge['edge_id'] for edge in retained], ['consumed', 'pending'])
        self.assertEqual(states, {'consumed': 'consumed', 'pending': 'pending', 'rejected': 'guard_failed'})
        self.assertEqual(reasons, ['rejected: guard false: argument_count'])

    def test_async_function_lookup(self):
        module = ast.parse('async def receive(x):\n    return await handle(x)\n')
        self.assertIsInstance(_find_function(module, 'receive'), ast.AsyncFunctionDef)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'worker.py').write_text('async def receive(x):\n    return await handle(x)\n')
            evidence = _extract_scoped_function_evidence(root, root, {
                'analysis_scope': {'source_files': ['worker.py'], 'functions_of_interest': ['receive']}})
            self.assertEqual(evidence['functions'][0]['name'], 'receive')
            self.assertTrue(any('handle' in c['expr'] for c in evidence['calls']))

    def test_prompt_budget_and_ranking_do_not_prioritize_api_names(self):
        def candidate(name, paths):
            return dict(boundary_callsite=dict(file='a.py', line=1, callee_symbol=name),
                        sink_reaching_definitions=[dict(sink_path=paths, file='a.py', line=2)])
        structure = dict(items=dict(connectivity_candidates=[candidate('conn.fake', []), candidate('other.real', ['sink'])],
                                    scoped_function_evidence=dict(calls=list(range(30)), functions=list(range(40)))))
        compact = _oracle_safe_structure(structure, {'calls': 25, 'functions': 35, 'candidates': 1})
        self.assertEqual(len(compact['scoped_calls']), 25)
        self.assertEqual(compact['connectivity_candidates'][0]['boundary_callsite']['callee_symbol'], 'other.real')
        self.assertEqual(compact['evidence_counts']['calls_available'], 30)

    def test_declared_edges_are_not_observed_connectivity_evidence(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/'callgraph.json'
            path.write_text(json.dumps({'nodes': {'real': {'funcDef': 'body'}, 'declared': {'lapisCcec': True}},
                                        'edges': {'edge': {'targetNodeId': 'declared', 'lapisCcec': True}}}))
            summary = summarize_callgraph(path)
            self.assertEqual(summary['node_count'], 1)
            self.assertEqual(summary['dangling_edge_count'], 0)

    def test_rejected_ccec_never_reaches_rerun(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / 'case.json'
            case.write_text(json.dumps({'case_id': 'generic', 'gap_type': 'connectivity_gap'}))
            baseline = {'status': 'not_reported', 'result': 'no_finding'}
            with patch('lapis.e2e.run_yasa_case', return_value=baseline) as run, \
                 patch('lapis.e2e.build_evidence_gate_report', return_value={'gate_status': 'candidate_fn'}), \
                 patch('lapis.e2e.build_gap_diagnosis_report', return_value={'diagnosis': {'next_step': 'run_ccec', 'gap_type': 'connectivity_gap'}}), \
                 patch('lapis.e2e.build_ccec_candidates', return_value={'candidate_edges': []}), \
                 patch('lapis.e2e.validate_ccec_candidates', return_value={'status': 'rejected'}):
                report = run_end_to_end_case(tool_dir=root, case_path=case, out_dir=root/'out', uast_sdk_path=root/'sdk')
            self.assertEqual(run.call_count, 1)
            self.assertEqual(report['stop_reason'], 'ccec_validation_rejected')

    def test_endpoint_counts_do_not_prove_contract_consumption(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = root/'ccec.json'
            contract.write_text('{"candidate_edges": []}')
            result = summarize_contract_consumption(root,
                {'markedSourceCount': 1, 'matchedSinkCount': 1}, ccec_file=contract, ctpc_file=None)
            self.assertEqual(result['ccec']['status'], 'provided_but_not_observed')
            self.assertEqual(result['ccec']['coverageStatus'], 'no_candidate_edges')

    def test_contract_consumption_reports_partial_edge_coverage(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = root/'ccec.json'
            contract.write_text(json.dumps({'candidate_edges': [{'edge_id': 'one'}, {'edge_id': 'two'}]}))
            (root/'lapis-ccec-materialized-diagnostics.jsonl').write_text(
                json.dumps({'matched': True, 'edge': {'edge_id': 'one'}}) + '\n')
            result = summarize_contract_consumption(root, {}, ccec_file=contract, ctpc_file=None)
            self.assertEqual(result['ccec']['coverageStatus'], 'partially_consumed')
            self.assertEqual(result['ccec']['observedEdgeIds'], ['one'])
            self.assertEqual(result['ccec']['unobservedEdgeIds'], ['two'])

    def test_declared_category_cannot_confirm_connectivity(self):
        gate = {'gate_status': 'candidate_fn', 'declared_repair_branch': 'ccec',
                'baseline_status': {'source_hit': True, 'sink_hit': False},
                'symbolic_callee': {'present': True}, 'local_structure_evidence': {'items': {}}}
        self.assertEqual(diagnose_gap(gate)['gap_type'], 'inconclusive')

    def test_iteration_is_bounded_and_feedback_contains_no_oracle(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root/'case.json'
            case.write_text(json.dumps({'case_id': 'generic', 'gap_type': 'connectivity_gap'}))
            (root/'hidden_oracle.json').write_text(json.dumps({'expected': 'finding', 'secret': 'ORACLE_SECRET'}))
            edge = dict(edge_id='initial', caller='a', callee='b', callsite='b()', guards=['evidence'],
                        guard_evidence=[{}], evidence=['source'], confidence=.8,
                        callee_kind='real_function', target=dict(file='module.py', line=2, function='b'))
            def candidates(case_path, out_path):
                out_path.parent.mkdir(parents=True, exist_ok=True)
                response = {'candidate_edges': [edge]}
                out_path.write_text(json.dumps(response))
                return response
            def gate(**kwargs):
                payload = {'gate_status': 'candidate_fn'}
                kwargs['out_path'].parent.mkdir(parents=True, exist_ok=True)
                kwargs['out_path'].write_text(json.dumps(payload))
                return payload
            def run(**kwargs):
                label = kwargs['label']
                report_dir = kwargs['out_dir']/label
                report_dir.mkdir(parents=True)
                (report_dir/'scan_summary.json').write_text('{}')
                if kwargs.get('ccec_file'):
                    rows = json.loads(kwargs['ccec_file'].read_text())['candidate_edges']
                    (report_dir/'lapis-ccec-materialized-diagnostics.jsonl').write_text(
                        '\n'.join(json.dumps({'matched': True, 'edge': item}) for item in rows))
                return {'status': 'reported', 'result': 'finding' if label.endswith('round-3') else 'no_finding',
                        'report_dir': str(report_dir)}
            def generate(**kwargs):
                self.assertNotIn('ORACLE_SECRET', json.dumps([kwargs['case'], kwargs['gate'], kwargs['diagnosis']]))
                index = kwargs['diagnosis']['diagnosis']['repair_feedback']['round']
                self.assertEqual(kwargs['case']['ccec_evidence_limits']['calls'], 10*index)
                response = {'candidate_edges': [{**edge, 'edge_id': f'new-{index}', 'callsite': f'next_{index}()'}]}
                kwargs['out_path'].parent.mkdir(parents=True)
                kwargs['out_path'].write_text(json.dumps(response))
                return response
            with patch('lapis.e2e.run_yasa_case', side_effect=run) as runner, \
                 patch('lapis.e2e.build_evidence_gate_report', side_effect=gate), \
                 patch('lapis.e2e.build_gap_diagnosis_report', return_value={'diagnosis': {'next_step': 'run_ccec', 'gap_type': 'connectivity_gap'}}), \
                 patch('lapis.e2e.build_ccec_candidates', side_effect=candidates), \
                 patch('lapis.e2e._llm_generate_ccec', side_effect=generate) as model:
                report = run_end_to_end_case(tool_dir=root, case_path=case, out_dir=root/'out', uast_sdk_path=root/'sdk',
                                            llm_config=SimpleNamespace(model='test'), max_ccec_rounds=3)
            self.assertEqual(runner.call_count, 4)
            self.assertEqual(model.call_count, 2)
            self.assertTrue(report['evaluation']['oracle_matched'])
            self.assertEqual(json.loads((root/'out/ccec/round-2/candidate_edges.llm.json').read_text())['candidate_edges'][0]['edge_id'], 'new-2')
