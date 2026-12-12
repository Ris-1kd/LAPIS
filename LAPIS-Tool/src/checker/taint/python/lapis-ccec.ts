const fs = require('fs')
const AstUtil = require('../../../util/ast-util')
const Config = require('../../../config')
const Matching = require('../../../engine/analyzer/python/common/ccec-matching')
const { appendCcecDiagnostic } = require('../../../util/ccec-diagnostics')

type CcecDecision = {
  enabled: boolean
  matched: boolean
  action: 'none' | 'force' | 'suppress'
  reason: string
  sourceLine?: number
  virtualSink?: boolean
  finalSink?: string
  sinkAttribute?: string
  traces?: any[]
  sourceToBoundaryTraceComplete?: boolean
}

let cachedPath = ''
let cachedCcec: any = null

function loadCcec(): any {
  const ccecPath = Config.lapisCcecFile
  if (!ccecPath) return null
  if (cachedCcec && cachedPath === ccecPath) return cachedCcec
  try {
    cachedPath = ccecPath
    cachedCcec = JSON.parse(fs.readFileSync(ccecPath, 'utf8'))
    const validationMode = cachedCcec?.validation_mode === 'strict' ? 'strict' : 'legacy_compatibility'
    if (Array.isArray(cachedCcec?.candidate_edges)) {
      cachedCcec.candidate_edges = cachedCcec.candidate_edges.map((edge: any) => ({
        ...edge,
        _lapis_validation_mode: validationMode,
      }))
    }
    return cachedCcec
  } catch (error) {
    cachedCcec = null
    return null
  }
}

function reset(): void {
  cachedPath = ''
  cachedCcec = null
}

function pretty(node: any): string {
  try {
    return AstUtil.prettyPrint(node)
  } catch (error) {
    return ''
  }
}

function textMatches(text: string, needle: string): boolean {
  if (!text || !needle) return false
  return Matching.callTokens(compactCallsiteText(text)) === Matching.callTokens(compactCallsiteText(needle))
}

function compactCallsiteText(value: string): string {
  let text = String(value || '').trim()
  const locationPrefixed = text.match(/^(?:[\w./\\-]+\.py|\S+):\d+(?::\d+)?\s*:?[ \t]+(.+)$/)
  if (locationPrefixed) text = locationPrefixed[1].trim()
  if (text.startsWith('return ')) text = text.slice('return '.length).trim()
  return text
}

function strictSymbolMatches(actual: string, expected: string | undefined): boolean {
  if (!actual || !expected) return false
  return actual === expected || actual.endsWith(`.${expected}`) || expected.endsWith(`.${actual}`)
}

function generatedFactoryMatches(fsig: string, edge: any): boolean {
  if (!fsig || !edge) return false
  const callee = String(edge.callee || '')
  return callee.includes(`${fsig}.<generated`) || callee.includes(`.${fsig}.<generated`)
}

function edgeMatchesSink(edge: any, sinkRule: any, callText: string): boolean {
  if (edge?.virtual_boundary_sink === true) return false
  if ((edge?.boundary_callsite || edge?.boundary || edge?.frontier_callsite) && isVirtualSinkEdge(edge)) return false
  const fsig = sinkRule?.fsig || ''
  if (!fsig && !callText) return false
  if (strictSymbolMatches(fsig, edge.caller) || strictSymbolMatches(fsig, edge.callee)) return true
  if (generatedFactoryMatches(fsig, edge)) return true
  return typeof edge.callsite === 'string' && [fsig, callText].filter(Boolean).some((haystack) => textMatches(haystack, edge.callsite))
}

function isVirtualSinkEdge(edge: any, ccec?: any): boolean {
  if (!edge) return false
  if (edge.virtual_sink === true || edge.virtual_boundary_sink === true) return true
  const effects = edge.contract?.effects
  if (Array.isArray(effects) && effects.some((effect: any) => effect?.kind === 'add_virtual_sink_edge')) return true
  if (edge.callee_kind === 'builtin_sink') return true
  const edges = Array.isArray(ccec?.candidate_edges) ? ccec.candidate_edges : []
  const chain = Matching.declaredChain(edges, edge)
  return edge.callee_kind === 'materialized_factory_method' && chain.length > 1 &&
    chain[chain.length - 1].callee_kind === 'builtin_sink'
}

function edgeMatchesVirtualBoundary(edge: any, ccec: any, sinkRule: any, callText: string): boolean {
  const fsig = sinkRule?.fsig || ''
  if (!isVirtualSinkEdge(edge, ccec)) return false
  if (generatedFactoryMatches(fsig, edge)) return true
  if (callText && typeof edge.callsite === 'string' && textMatches(callText, edge.callsite)) return true
  return false
}

function chainEdges(ccec: any, edge: any): any[] {
  const edges = Array.isArray(ccec?.candidate_edges) ? ccec.candidate_edges : []
  return Matching.declaredChain(edges, edge)
}

function finalSinkFromChain(ccec: any, edge: any): string | undefined {
  const chain = chainEdges(ccec, edge)
  const finalEdge = chain[chain.length - 1]
  if (finalEdge?.callee_kind === 'builtin_sink') return finalEdge.callee
  if (isVirtualSinkEdge(finalEdge, ccec) && typeof finalEdge?.callee === 'string') return finalEdge.callee
  return undefined
}

function traceFromGuardEvidence(item: any, tag: string): any | null {
  const evidence = item?.evidence || {}
  if (!evidence.file && !evidence.line && !evidence.code) return null
  return {
    file: evidence.file,
    line: evidence.line,
    code: evidence.code,
    tag,
    affectedNodeName: `LAPIS CCEC ${item?.condition || item?.derived_from || 'evidence'}${evidence.code ? `: ${evidence.code}` : ''}`,
  }
}

function traceTagForGuard(item: any, chainEdge: any): string {
  const condition = String(item?.condition || item?.derived_from || '').toLowerCase()
  const code = String(item?.evidence?.code || '').toLowerCase()
  if (
    chainEdge?.callee_kind === 'builtin_sink' &&
    (condition.includes('final') || code.includes('os.system') || code.includes('pickle.loads'))
  ) {
    return 'SINK: '
  }
  if (condition.includes('invokes') || condition.includes('calls') || /\w+\s*\(/.test(code)) {
    return 'CALL: '
  }
  return 'Var Pass: '
}

function buildTraces(edge: any, node: any, ccec?: any): any[] {
  const chain = chainEdges(ccec, edge)
  const traces: any[] = []
  for (const chainEdge of chain) {
    for (const guardItem of chainEdge.guard_evidence || []) {
      const trace = traceFromGuardEvidence(guardItem, traceTagForGuard(guardItem, chainEdge))
      if (trace) traces.push(trace)
    }
    traces.push({
      file: node?.loc?.sourcefile,
      line: node?.loc?.start?.line,
      node,
      tag: 'CALL: ',
      affectedNodeName: `LAPIS CCEC add_call_edge ${chainEdge.caller} -> ${chainEdge.callee}`,
    })
  }
  if (edge.callsite) {
    traces.push({
      file: node?.loc?.sourcefile,
      line: node?.loc?.start?.line,
      node,
      tag: 'CALL: ',
      affectedNodeName: `LAPIS CCEC callsite ${edge.callsite}`,
    })
  }
  return traces
}

function edgeMatchesBoundary(edge: any, ccec: any, callText: string, node: any): boolean {
  if (!isVirtualSinkEdge(edge, ccec)) return false
  const boundary = edge.boundary_callsite || edge.boundary || edge.frontier_callsite || edge.callsite
  return Matching.boundaryMatches(node, callText, boundary, edge) && Matching.guardDecision(edge, node).passed
}

function evaluatePythonBoundary(node: any): CcecDecision {
  const ccec = loadCcec()
  if (!ccec) {
    return { enabled: false, matched: false, action: 'none', reason: 'ccec disabled' }
  }
  const edges = Array.isArray(ccec.candidate_edges) ? ccec.candidate_edges : []
  const callText = pretty(node)
  const candidates = edges.filter((edge: any) => edgeMatchesBoundary(edge, ccec, callText, node))
  const matched = candidates.length === 1 ? candidates[0] : undefined
  let decision: CcecDecision
  if (matched) {
    decision = {
      enabled: true,
      matched: true,
      action: 'force',
      reason: `ccec virtual boundary ${matched.edge_id || matched.caller}`,
      sourceLine: node?.loc?.start?.line,
      virtualSink: true,
      finalSink: finalSinkFromChain(ccec, matched),
      sinkAttribute: `LAPIS CCEC virtual sink: ${finalSinkFromChain(ccec, matched) || 'unknown'}`,
      traces: buildTraces(matched, node, ccec),
      sourceToBoundaryTraceComplete: matched.source_to_boundary_trace_complete === true,
    }
  } else {
    decision = {
      enabled: true,
      matched: false,
      action: 'none',
      reason: candidates.length > 1 ? 'ambiguous ccec boundaries' : 'no ccec boundary matched current call',
    }
  }
  appendDiagnostics(decision, node, { fsig: decision.finalSink || '<ccec-boundary>' }, matched)
  return decision
}

function evaluatePythonSink(node: any, rule: any): CcecDecision {
  const ccec = loadCcec()
  if (!ccec) {
    return { enabled: false, matched: false, action: 'none', reason: 'ccec disabled' }
  }
  const edges = Array.isArray(ccec.candidate_edges) ? ccec.candidate_edges : []
  const callText = pretty(node)
  const candidates = edges.filter((edge: any) => {
    const boundary = edge.boundary_callsite || edge.boundary || edge.frontier_callsite
    if (boundary && !Matching.boundaryMatches(node, callText, boundary, edge)) return false
    return Matching.guardDecision(edge, node).passed &&
      (edgeMatchesSink(edge, rule, callText) || edgeMatchesVirtualBoundary(edge, ccec, rule, callText))
  })
  const matched = candidates.length === 1 ? candidates[0] : undefined
  let decision: CcecDecision
  if (matched) {
    decision = {
      enabled: true,
      matched: true,
      action: 'force',
      reason: `ccec repaired call edge ${matched.edge_id || matched.caller}`,
      sourceLine: node?.loc?.start?.line,
      virtualSink: isVirtualSinkEdge(matched, ccec),
      finalSink: finalSinkFromChain(ccec, matched) || matched.callee,
      traces: buildTraces(matched, node, ccec),
    }
  } else {
    decision = {
      enabled: true,
      matched: false,
      action: 'none',
      reason: candidates.length > 1 ? 'ambiguous ccec sink edges' : 'no ccec edge matched current sink',
    }
  }
  appendDiagnostics(decision, node, rule, matched)
  return decision
}

function appendDiagnostics(decision: CcecDecision, node: any, rule: any, edge: any): void {
  if (!Config.reportDir) return
  try {
    const diagnostic = {
      file: node?.loc?.sourcefile,
      line: node?.loc?.start?.line,
      sink: rule?.fsig,
      action: decision.action,
      matched: decision.matched,
      reason: decision.reason,
      edge: edge || null,
      guardVerification: edge?.guard_predicates ? 'structured' : 'legacy_prose_not_verified',
    }
    appendCcecDiagnostic(Config.reportDir, 'lapis-ccec-diagnostics.jsonl', diagnostic)
  } catch (error) {
    // Diagnostics must never affect analysis.
  }
}

module.exports = {
  evaluatePythonBoundary,
  evaluatePythonSink,
  reset,
}
