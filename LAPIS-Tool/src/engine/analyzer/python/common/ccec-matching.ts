/** Structural CCEC matching. No project names or vulnerability-specific rules. */
const path = require('path')

export function sourceMatches(actual: string | undefined, expected: string): boolean {
  if (!actual || !expected) return false
  const a = path.posix.normalize(actual.replace(/\\/g, '/'))
  const b = path.posix.normalize(expected.replace(/\\/g, '/'))
  return a === b || (!path.posix.isAbsolute(b) && a.endsWith('/' + b))
}

// Ignore layout outside literals, preserving literal contents and token boundaries.
export function callTokens(value: string): string {
  const text = String(value || '').trim().replace(/^return\s+/, '')
  const tokens = text.match(/(?:'''[\s\S]*?'''|"""[\s\S]*?"""|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")|[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|==|!=|<=|>=|\*\*|\/\/|:=|->|[^\s]/g) || []
  // Only the outer call's optional trailing comma is irrelevant. A comma in
  // a nested tuple (x,) changes its meaning and must be preserved.
  return JSON.stringify(tokens.filter((token, i) => !(token === ',' && i === tokens.length - 2 &&
    tokens[i + 1] === ')' && /^[A-Za-z_$]/.test(tokens[0] || ''))))
}

const STRUCTURAL_IDENTITY_FACTS = new Set([
  'callee_symbol', 'receiver_symbol', 'receiver_member', 'callee_member',
  'argument_count', 'source_column', 'enclosing_function',
])

function hasExecutableStructuralIdentity(edge: any): boolean {
  return edge?._lapis_validation_mode === 'strict' &&
    Array.isArray(edge?.guard_predicates) && edge.guard_predicates.some((predicate: any) =>
      predicate?.op === 'eq' && STRUCTURAL_IDENTITY_FACTS.has(predicate?.fact))
}

export function boundaryMatches(node: any, callText: string, boundary: any, edge?: any): boolean {
  if (typeof boundary === 'string') {
    const located = boundary.match(/^(.+\.py):(\d+)(?::(\d+))?:\s*(.*)$/s)
    if (located) {
      return boundaryMatches(node, callText, {
        file: located[1], line: Number(located[2]),
        ...(located[3] ? { column: Number(located[3]) } : {}), expr: located[4],
      }, edge)
    }
    return !!boundary.trim() && callTokens(callText) === callTokens(boundary)
  }
  if (!boundary || typeof boundary !== 'object' || Array.isArray(boundary)) return false
  // Structured identities are intentionally strict. Accepting an object with
  // only an expression silently discards a misspelled/missing location and can
  // redirect every same-looking call in the project.
  const located = typeof boundary.file === 'string' && !!boundary.file &&
    Number.isInteger(boundary.line) && boundary.line > 0
  if (!located) return false
  if (!sourceMatches(node?.loc?.sourcefile, boundary.file) || node?.loc?.start?.line !== boundary.line) return false
  if (boundary.column !== undefined &&
      (!Number.isInteger(boundary.column) || boundary.column < 0 || node?.loc?.start?.column !== boundary.column)) return false
  if (boundary.function) {
    let parent = node?.parent
    const seen = new Set<any>()
    let name = ''
    while (parent && !seen.has(parent)) {
      seen.add(parent)
      if (['FunctionDefinition', 'FunctionDeclaration', 'FunctionExpression', 'MethodDefinition'].includes(parent.type)) {
        name = parent.id?.name || parent.key?.name || parent.name || ''
        break
      }
      parent = parent.parent
    }
    if (name !== boundary.function) return false
  }
  const expression = typeof boundary.expr === 'string' && !!boundary.expr.trim()
  // v1 strict contracts identify a call by source location plus executable
  // UAST facts.  ``expr`` is original-language audit text: comparing it to a
  // YASA pretty-print is not a stable cross-component protocol (keyword args,
  // f-strings and parser normalization differ).  Legacy contracts, and strict
  // contracts without a structural discriminator, retain exact token matching.
  if (expression && !hasExecutableStructuralIdentity(edge) &&
      callTokens(callText) !== callTokens(boundary.expr)) return false
  return true
}

function symbol(node: any): string | undefined {
  if (!node) return undefined
  if (node.type === 'Identifier') return node.name
  if (['MemberAccess', 'MemberExpression'].includes(node.type) && !node.computed) {
    const base = symbol(node.object)
    const member = node.property?.name
    if (base && member) return `${base}.${member}`
  }
  return undefined
}

function receiverMember(node: any): string | undefined {
  const receiver = node?.callee?.object
  // Handles both ``module.call`` and ``factory().service.call``.  The latter
  // is not a complete symbol, but its immediate member is still observable.
  if (receiver?.property?.name || receiver?.name) return receiver?.property?.name || receiver?.name
  if (['CallExpression', 'Call'].includes(receiver?.type)) {
    const constructor = symbol(receiver?.callee)
    return constructor?.split('.').pop()
  }
  return undefined
}

export function observedGuardFacts(node: any): any {
  return {
    callee_symbol: symbol(node?.callee),
    receiver_symbol: symbol(node?.callee?.object),
    receiver_member: receiverMember(node),
    callee_member: node?.callee?.property?.name,
    argument_count: Array.isArray(node?.arguments) ? node.arguments.length : undefined,
    source_file: node?.loc?.sourcefile,
    source_line: node?.loc?.start?.line,
    source_column: node?.loc?.start?.column,
  }
}

type GuardState = 'passed' | 'failed' | 'unknown' | 'legacy'

export function guardDecision(edge: any, node: any): { passed: boolean; state: GuardState; reason: string } {
  // Legacy prose is retained as evidence, never interpreted as executable code.
  // Structured predicates, when supplied, are mandatory; unknown facts fail closed.
  const predicates = edge.guard_predicates
  const kills = edge.kill_predicates
  if (predicates === undefined && kills === undefined) {
    if (edge?._lapis_validation_mode === 'strict') {
      return { passed: false, state: 'unknown', reason: 'strict mode requires executable guard predicates' }
    }
    return { passed: true, state: 'legacy', reason: 'legacy guards: not runtime verified' }
  }
  if (!Array.isArray(predicates) || predicates.length === 0 || (kills !== undefined && !Array.isArray(kills))) {
    return { passed: false, state: 'failed', reason: 'invalid guard predicates' }
  }
  function enclosingFunction(current: any): string | undefined {
    const seen = new Set<any>()
    let parent = current?.parent
    while (parent && !seen.has(parent)) {
      seen.add(parent)
      if (['FunctionDefinition', 'FunctionDeclaration', 'FunctionExpression', 'MethodDefinition'].includes(parent.type)) {
        return parent.id?.name || parent.key?.name || parent.name
      }
      parent = parent.parent
    }
    return undefined
  }
  function evaluate(predicate: any): boolean | undefined {
    if (!predicate || !['eq', 'neq'].includes(predicate.op)) return undefined
    let actual: any
    switch (predicate.fact) {
      case 'callee_symbol': actual = symbol(node?.callee); break
      case 'receiver_symbol': actual = symbol(node?.callee?.object); break
      case 'receiver_member': actual = receiverMember(node); break
      case 'callee_member': actual = node?.callee?.property?.name; break
      case 'argument_count': actual = Array.isArray(node?.arguments) ? node.arguments.length : undefined; break
      case 'source_file':
        if (typeof predicate.value !== 'string' || !node?.loc?.sourcefile) return undefined
        return predicate.op === 'eq'
          ? sourceMatches(node.loc.sourcefile, predicate.value)
          : !sourceMatches(node.loc.sourcefile, predicate.value)
      case 'source_line': actual = node?.loc?.start?.line; break
      case 'source_column': actual = node?.loc?.start?.column; break
      case 'enclosing_function': actual = enclosingFunction(node); break
      default: return undefined
    }
    if (actual === undefined) return undefined
    return predicate.op === 'eq' ? actual === predicate.value : actual !== predicate.value
  }
  for (const predicate of predicates) {
    const result = evaluate(predicate)
    if (result === undefined) {
      return { passed: false, state: 'unknown', reason: `guard unknown: ${predicate?.fact || 'invalid fact'}; observed=${JSON.stringify(observedGuardFacts(node))}` }
    }
    if (!result) return { passed: false, state: 'failed', reason: `guard false: ${predicate.fact}` }
  }
  for (const predicate of kills || []) {
    const result = evaluate(predicate)
    if (result === undefined) {
      return { passed: false, state: 'unknown', reason: `kill condition unknown: ${predicate?.fact || 'invalid fact'}; observed=${JSON.stringify(observedGuardFacts(node))}` }
    }
    if (result) return { passed: false, state: 'failed', reason: `kill condition matched: ${predicate.fact}` }
  }
  return { passed: true, state: 'passed', reason: 'structured guards passed' }
}

/** Resolve every matching candidate before choosing; input ordering is irrelevant. */
export function selectTarget(edges: any[], targets: any[], node: any, callText: string,
  definition: (target: any) => any, name: (target: any) => string | undefined): any {
  const resolved: { edge: any; target: any }[] = []
  const rejected: any[] = []
  for (const edge of edges) {
    const boundary = edge.boundary_callsite || edge.boundary || edge.frontier_callsite || edge.callsite
    if (!boundaryMatches(node, callText, boundary, edge)) continue
    const guard = guardDecision(edge, node)
    if (!guard.passed) { rejected.push({ edge, reason: guard.reason }); continue }
    const matches = targets.filter((target) => {
      const def = definition(target)
      return sourceMatches(def?.loc?.sourcefile, edge.target?.file)
        && def?.loc?.start?.line === edge.target?.line
        && (edge.target?.column === undefined || def?.loc?.start?.column === edge.target.column)
        && (edge.target?.end_line === undefined || def?.loc?.end?.line === edge.target.end_line)
        && name(target) === edge.target?.function
    })
    if (!matches.length) rejected.push({ edge, reason: 'target not materialized' })
    for (const target of matches) resolved.push({ edge, target })
  }
  // Analyzer copies may represent the same function definition as several
  // fclos objects. Ambiguity is about definitions, not wrapper object identity.
  const unique = new Set(resolved.map((item) => {
    const def = definition(item.target)
    return JSON.stringify([
      path.normalize(def.loc.sourcefile), def.loc.start.line, def.loc.start.column,
      def.loc.end?.line, name(item.target),
    ])
  }))
  if (unique.size !== 1) return { target: null, edges: [], rejected, reason: unique.size ? 'ambiguous targets' : 'no resolved target' }
  return { target: resolved[0].target, edges: resolved.map((item) => item.edge), rejected, reason: 'unique target' }
}

/** A declaration chain is evidence only; callers must also verify runtime taint. */
export function declaredChain(edges: any[], first: any): any[] {
  const chain: any[] = []
  const visited = new Set<any>()
  let current = first
  while (current && chain.length <= edges.length) {
    if (visited.has(current)) return []
    visited.add(current)
    chain.push(current)
    if (current.callee_kind === 'builtin_sink' || current.virtual_sink === true || current.virtual_boundary_sink === true) return chain
    const next = edges.filter((edge) => edge.caller === current.callee)
    if (next.length === 0) return chain
    if (next.length !== 1) return []
    current = next[0]
  }
  return []
}
