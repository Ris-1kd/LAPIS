import { strict as assert } from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { appendCcecDiagnostic, flushCcecDiagnostics } from '../../src/util/ccec-diagnostics'
import { boundaryMatches, guardDecision, selectTarget, sourceMatches, declaredChain } from '../../src/engine/analyzer/python/common/ccec-matching'

describe('CCEC structural matching', () => {
  const node = { loc: { sourcefile: '/work/src/worker.py', start: { line: 7, column: 4 } },
    callee: { type: 'Identifier', name: 'dispatch' }, arguments: [{}, {}] }
  const boundary = { file: 'src/worker.py', line: 7, expr: 'dispatch(\n  value, other,\n)' }
  const target = { loc: { sourcefile: '/work/impl.py', start: { line: 12 } }, name: 'handler' }
  const edge = { edge_id: 'one', boundary_callsite: boundary, target: { file: 'impl.py', line: 12, function: 'handler' } }
  const select = (edges: any[], targets: any[]) => selectTarget(edges, targets, node, 'dispatch(value,other)', (x) => x, (x) => x.name)

  it('matches layout differences and trailing commas without changing literal contents', () => {
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', boundary), true)
    assert.equal(boundaryMatches(node, 'dispatch("a b")', 'dispatch("ab")'), false)
    assert.equal(boundaryMatches(node, 'dispatch(value, other)', 'dispatch(value)'), false)
    assert.equal(boundaryMatches(node, 'dispatch((value,))', 'dispatch((value))'), false)
  })
  it('does not fall back to text when a file or line constraint fails', () => {
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', { ...boundary, line: 8 }), false)
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', 'elsewhere.py:7: dispatch(value,other)'), false)
    assert.equal(sourceMatches('/work/notimpl.py', 'impl.py'), false)
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', { ...boundary, column: 5 }), false)
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', { expr: 'dispatch(value,other)' }), false)
  })
  it('uses location plus executable UAST facts for strict v1 identity and keeps expr as audit text', () => {
    const strict = { ...edge, _lapis_validation_mode: 'strict', guard_predicates: [
      { fact: 'callee_symbol', op: 'eq', value: 'dispatch' },
      { fact: 'argument_count', op: 'eq', value: 2 },
    ] }
    const prettyPrintedDifferently = { ...boundary, expr: 'dispatch(name=value, other=second)' }
    assert.equal(boundaryMatches(node, 'dispatch(var name:any=value,var other:any=second)', prettyPrintedDifferently, strict), true)
    assert.equal(selectTarget([{ ...strict, boundary_callsite: prettyPrintedDifferently }], [target], node,
      'dispatch(var name:any=value,var other:any=second)', (x) => x, (x) => x.name).target, target)
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', { ...prettyPrintedDifferently, line: 8 }, strict), false)
    assert.equal(boundaryMatches(node, 'dispatch(value,other)', prettyPrintedDifferently,
      { ...strict, guard_predicates: [{ fact: 'source_line', op: 'eq', value: 7 }] }), false)
  })
  it('does not let an unresolved first candidate hide a valid later target', () => {
    const missing = { ...edge, edge_id: 'missing', target: { ...edge.target, line: 99 } }
    assert.equal(select([missing, edge], [target]).target, target)
    assert.equal(select([edge, missing], [target]).target, target)
  })
  it('rejects two resolved targets instead of selecting by candidate order', () => {
    const other = { ...target, loc: { ...target.loc, start: { line: 13 } } }
    const otherEdge = { ...edge, target: { ...edge.target, line: 13 } }
    for (const edges of [[edge, otherEdge], [otherEdge, edge]]) {
      assert.equal(select(edges, [target, other]).reason, 'ambiguous targets')
    }
  })
  it('treats copied wrappers of one definition as one target', () => {
    assert.equal(select([edge], [target, { ...target }]).reason, 'unique target')
  })
  it('executes structured guards and kill conditions, rejects unknown facts', () => {
    const guards = [{ fact: 'callee_symbol', op: 'eq', value: 'dispatch' }, { fact: 'argument_count', op: 'eq', value: 2 }]
    assert.equal(guardDecision({ guard_predicates: guards }, node).passed, true)
    assert.equal(guardDecision({ guard_predicates: guards, kill_predicates: [guards[0]] }, node).passed, false)
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'unknown', op: 'eq', value: 1 }] }, node).passed, false)
    assert.equal(guardDecision({ guard_predicates: guards, kill_predicates: [{ fact: 'unknown', op: 'eq', value: 1 }] }, node).passed, false)
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'source_column', op: 'eq', value: 4 }] }, node).state, 'passed')
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'callee_symbol', op: 'neq', value: 'other' }] }, node).passed, true)
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'unknown', op: 'eq', value: 1 }] }, node).state, 'unknown')
    assert.equal(guardDecision({ _lapis_validation_mode: 'strict' }, node).passed, false)
    assert.equal(guardDecision({ _lapis_validation_mode: 'legacy_compatibility' }, node).state, 'legacy')
  })
  it('observes the immediate receiver for simple and nested member calls', () => {
    const simple = { ...node, callee: { type: 'MemberAccess', object: { type: 'Identifier', name: 'mediafiles' },
      property: { type: 'Identifier', name: 'load' } } }
    const nested = { ...node, callee: { type: 'MemberAccess', object: { type: 'MemberAccess', object: { type: 'CallExpression' },
      property: { type: 'Identifier', name: 'workbooks' } }, property: { type: 'Identifier', name: 'validate' } } }
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'receiver_member', op: 'eq', value: 'mediafiles' }] }, simple).passed, true)
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'receiver_member', op: 'eq', value: 'workbooks' }] }, nested).passed, true)
    const constructed = { ...node, callee: { type: 'MemberAccess', object: {
      type: 'CallExpression', callee: { type: 'Identifier', name: 'PackageIndex' }
    }, property: { type: 'Identifier', name: '_download_url' } } }
    assert.equal(guardDecision({ guard_predicates: [{ fact: 'receiver_member', op: 'eq', value: 'PackageIndex' }] }, constructed).passed, true)
  })
  it('traverses a multi-edge declaration and rejects cycles or ambiguous successors', () => {
    const edges = [{ caller: 'a', callee: 'b' }, { caller: 'b', callee: 'c' },
      { caller: 'c', callee: 'd' }, { caller: 'd', callee: 'sink', callee_kind: 'builtin_sink' }]
    assert.equal(declaredChain(edges, edges[0]).length, 4)
    assert.deepEqual(declaredChain([...edges, { caller: 'b', callee: 'other' }], edges[0]), [])
    const cycle = [{ caller: 'a', callee: 'b' }, { caller: 'b', callee: 'a' }]
    assert.deepEqual(declaredChain(cycle, cycle[0]), [])
  })
  it('bounds diagnostic samples while retaining event counts', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lapis-ccec-diagnostics-'))
    try {
      for (let i = 0; i < 100; i++) appendCcecDiagnostic(dir, 'events.jsonl', { file: 'sample.py', line: i, matched: false, reason: 'no match' })
      flushCcecDiagnostics()
      assert.equal(fs.readFileSync(path.join(dir, 'events.jsonl'), 'utf8').trim().split('\n').length, 8)
      const counts = JSON.parse(fs.readFileSync(path.join(dir, `lapis-ccec-diagnostic-counts.${process.pid}.json`), 'utf8'))
      assert.equal(counts.groups[0].occurrences, 100)
    } finally {
      fs.rmSync(dir, { recursive: true })
    }
  })
})
