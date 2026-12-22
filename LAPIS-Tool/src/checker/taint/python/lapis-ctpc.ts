const fs = require('fs')
const path = require('path')
const AstUtil = require('../../../util/ast-util')
const Config = require('../../../config')

type CtpcDecision = {
  enabled: boolean
  matched: boolean
  action: 'none' | 'force' | 'suppress'
  reason: string
  sourceFile?: string
  sourceLine?: number
  sourceSymbol?: string
  finalSink?: string
  sinkAttribute?: string
}

type AccessPathFact = {
  fact?: string
  symbol: string
  accessPath: string
  riskKind?: string
  sourceFile?: string
  sourceLine?: number
  mappingKey?: string
  evidence: string
}

type FileFacts = {
  taintedSymbols: Map<string, AccessPathFact>
  taintedDictKeys: Map<string, AccessPathFact>
  preservedDictKeys: Map<string, AccessPathFact>
  sqlStructureVars: Map<string, AccessPathFact>
  genericFacts: Map<string, AccessPathFact>
  killGuards: AccessPathFact[]
  scannedGuardLines: Set<number>
}

type FactMapName = 'taintedSymbols' | 'taintedDictKeys' | 'preservedDictKeys' | 'sqlStructureVars' | 'genericFacts'

let cachedPath = ''
let cachedCtpc: any = null
const fileFacts = new Map<string, FileFacts>()

function emptyFacts(): FileFacts {
  return {
    taintedSymbols: new Map(),
    taintedDictKeys: new Map(),
    preservedDictKeys: new Map(),
    sqlStructureVars: new Map(),
    genericFacts: new Map(),
    killGuards: [],
    scannedGuardLines: new Set(),
  }
}

function factsFor(file: string | undefined): FileFacts {
  const key = file || '<unknown>'
  if (!fileFacts.has(key)) fileFacts.set(key, emptyFacts())
  return fileFacts.get(key)!
}

function allFactScopes(localFacts?: FileFacts): FileFacts[] {
  const scopes = Array.from(fileFacts.values())
  if (!localFacts) return scopes
  return [localFacts, ...scopes.filter((scope) => scope !== localFacts)]
}

function factEntries(
  localFacts: FileFacts,
  mapName: FactMapName
): [string, AccessPathFact][] {
  const entries: [string, AccessPathFact][] = []
  const seen = new Set<string>()
  for (const scope of allFactScopes(localFacts)) {
    for (const [key, fact] of scope[mapName].entries()) {
      if (seen.has(key)) continue
      seen.add(key)
      entries.push([key, fact])
    }
  }
  return entries
}

function lookupFact(
  localFacts: FileFacts,
  mapName: FactMapName,
  key: string | undefined
): AccessPathFact | undefined {
  if (!key) return undefined
  for (const scope of allFactScopes(localFacts)) {
    const fact = scope[mapName].get(key)
    if (fact) return fact
  }
  return undefined
}

function globalFactValues(mapName: FactMapName): AccessPathFact[] {
  const values: AccessPathFact[] = []
  for (const scope of fileFacts.values()) values.push(...scope[mapName].values())
  return values
}

function allFacts(localFacts: FileFacts): AccessPathFact[] {
  const result: AccessPathFact[] = []
  for (const scope of allFactScopes(localFacts)) {
    result.push(...scope.taintedSymbols.values())
    result.push(...scope.taintedDictKeys.values())
    result.push(...scope.preservedDictKeys.values())
    result.push(...scope.sqlStructureVars.values())
    result.push(...scope.genericFacts.values())
  }
  return result
}

function resetFacts(): void {
  fileFacts.clear()
}

function loadCtpc(): any {
  const ctpcPath = Config.lapisCtpcFile
  if (!ctpcPath) return null
  if (cachedCtpc && cachedPath === ctpcPath) return cachedCtpc
  try {
    cachedPath = ctpcPath
    cachedCtpc = JSON.parse(fs.readFileSync(ctpcPath, 'utf8'))
    return cachedCtpc
  } catch (error) {
    cachedCtpc = null
    return null
  }
}

function enabled(): boolean {
  return !!loadCtpc()
}

function pretty(node: any): string {
  try {
    return AstUtil.prettyPrint(node)
  } catch (error) {
    return ''
  }
}

function symbolName(node: any): string | undefined {
  if (!node) return undefined
  if (node.name) return node.name
  if (node.id?.name) return node.id.name
  const text = pretty(node)
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(text) ? text : undefined
}

function accessPathName(node: any): string | undefined {
  const symbol = symbolName(node)
  if (symbol) return symbol
  const text = pretty(node)
  return /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(text) ? text : undefined
}

function lineOf(node: any): number | undefined {
  return node?.loc?.start?.line
}

function isTainted(value: any): boolean {
  return !!value?.taint?.isTaintedRec
}

function sourceOriginFromTaint(value: any, node: any): { file?: string; line?: number } {
  let traces: any[] = []
  try {
    const raw = value?.taint?.getFirstTrace?.()
    traces = Array.isArray(raw) ? raw.flat(Infinity) : raw ? [raw] : []
  } catch (error) {
    traces = []
  }
  const usable = traces.filter((trace: any) => trace && trace.file && Number(trace.line) > 0)
  const sourceTrace = usable.find((trace: any) =>
    /source/i.test(String(trace.tag || '')) || /source/i.test(String(trace.affectedNodeName || ''))
  ) || usable[0]
  return {
    file: sourceTrace?.file || node?.loc?.sourcefile,
    line: Number(sourceTrace?.line || lineOf(node) || 0) || undefined,
  }
}

function hasPattern(event: string, kind: string): boolean {
  return rulesFor(event, kind).length > 0
}

function rulesFor(event: string, kind: string): any[] {
  const ctpc = loadCtpc()
  if (!ctpc) return []
  if (ctpc?.schema_version === 'ctpc.v2') {
    const edges = Array.isArray(ctpc.propagation_edges) ? ctpc.propagation_edges : []
    const summaries = Array.isArray(ctpc.function_summaries) ? ctpc.function_summaries : []
    const upgrades = Array.isArray(ctpc.risk_upgrades) ? ctpc.risk_upgrades : []
    const kills = Array.isArray(ctpc.kill_conditions) ? ctpc.kill_conditions : []
    return [...edges, ...summaries, ...upgrades, ...kills].filter(
      (rule: any) => rule.event === event && rule.pattern?.kind === kind
    )
  }
  const edges = ctpc?.propagation_edges
  const kills = ctpc?.kill_conditions
  if (!Array.isArray(edges)) return []
  const legacyNeedles: Record<string, string[]> = {
    dict_literal_key: ['dict key', 'key position'],
    dict_comprehension_key_preserved: ['dict comprehension', 'items()'],
    percent_mapping_key: ['percent formatting', 'mapping'],
    membership_rejection_guard: ['whitelist', 'rejects dict parameters'],
    missing_mapping_key_fact: ['only used as a value'],
  }
  const needles = legacyNeedles[kind] || [kind]
  const haystacks = [
    ...edges.map((edge: any) => `${edge.kind || ''} ${edge.condition || ''}`.toLowerCase()),
    ...(Array.isArray(kills) ? kills.map((kill: any) => String(kill).toLowerCase()) : []),
  ]
  return haystacks.some((haystack: string) => needles.some((needle: string) => haystack.includes(needle))) ? [{}] : []
}

function riskKind(defaultRisk: string = 'SQL_STRUCTURE'): string {
  const ctpc = loadCtpc()
  return ctpc?.applies_to?.risk_kind || defaultRisk
}

function addFact(map: Map<string, AccessPathFact>, key: string, fact: AccessPathFact): void {
  if (!map.has(key)) map.set(key, fact)
}

function addGenericFact(facts: FileFacts, key: string, fact: AccessPathFact): void {
  const normalized = key.replace(/^\$/, '')
  addFact(facts.genericFacts, normalized, { ...fact, symbol: normalized })
}

function factMapName(factName: string | undefined): FactMapName | undefined {
  if (factName === 'tainted_symbol') return 'taintedSymbols'
  if (factName === 'mapping_key') return 'taintedDictKeys'
  if (factName === 'sql_structure_value') return 'sqlStructureVars'
  if (factName) return 'genericFacts'
  return undefined
}

function ruleFactName(ruleSide: any, fallback: string): string {
  return String(ruleSide?.fact || fallback)
}

function ruleRiskKind(rule: any): string {
  return rule?.to?.risk_kind || rule?.risk_kind || riskKind('GENERIC_RISK')
}

function factKeyFromRule(ruleSide: any, fallback: string): string {
  const expr = String(ruleSide?.expr || ruleSide?.access_path || fallback)
  const cleaned = expr
    .replace(/\$return/g, fallback)
    .replace(/\$call_result/g, fallback)
    .replace(/\$lhs/g, fallback)
    .replace(/\$result/g, fallback)
    .replace(/\$path/g, fallback)
    .replace(/^\$/, '')
  return cleaned || fallback
}

function textContainsSymbol(text: string, symbol: string | undefined): boolean {
  if (!text || !symbol) return false
  const escaped = symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return new RegExp(`(^|[^A-Za-z0-9_])${escaped}([^A-Za-z0-9_]|$)`).test(text)
}

function factMatchesText(fact: AccessPathFact, text: string): boolean {
  if (!text) return false
  if (textContainsSymbol(text, fact.symbol)) return true
  if (fact.accessPath && text.includes(fact.accessPath)) return true
  const base = fact.accessPath?.split(/[.[(]/)[0]
  if (base && textContainsSymbol(text, base)) return true
  const leaf = fact.accessPath?.split(/[.[(]/).filter(Boolean).pop()
  return !!leaf && textContainsSymbol(text, leaf)
}

function sourceFactForExpression(facts: FileFacts, text: string): AccessPathFact | undefined {
  const local = allFacts(facts).find((fact) => factMatchesText(fact, text))
  if (local) return local
  // Explicit CTPC contracts may describe a value crossing a Python function
  // boundary.  The analyzer stores those facts globally so a later call in a
  // different module can consume the same source-derived access path.
  return [
    ...globalFactValues('genericFacts'),
    ...globalFactValues('taintedSymbols'),
    ...globalFactValues('sqlStructureVars'),
  ].find((fact) => factMatchesText(fact, text))
}

function sourceFactForKwarg(facts: FileFacts, expression: string, keyword: string, expectedMapping?: string): AccessPathFact | undefined {
  // UAST call arguments may preserve ``**mapping`` or normalize it to the
  // underlying mapping identifier. Both forms name the same kwargs source.
  const parsedMapping = expression.match(/^\s*(?:\*\*\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*$/)?.[1]
  const mapping = expectedMapping || parsedMapping
  if (!mapping || !keyword) return undefined
  // A wildcard key is used only when static AST evidence proved an actual
  // ``**mapping`` expansion at this exact sink. In that case preserve the
  // tainted mapping fact itself; requiring a pre-enumerated mappingKey loses
  // kwargs assembled dynamically or passed through a function boundary.
  if (keyword === '*') {
    const mappingFact = sourceFactForExpression(facts, mapping)
    if (mappingFact) return mappingFact
  }
  return allFacts(facts).find((fact) => fact.symbol === mapping && fact.mappingKey === keyword)
}

function sourceOriginFactFromStaticPath(rule: any): AccessPathFact | undefined {
  const origin = loadCtpc()?.source_origin || {}
  const sourceFile = String(origin.file || '')
  const sourceLine = Number(origin.line || 0)
  const symbol = String(rule?.pattern?.source_symbol || origin.symbol || '')
  if (!sourceFile || !symbol || !Number.isInteger(sourceLine) || sourceLine <= 0) return undefined
  return {
    fact: ruleFactName(rule?.from, 'tainted_symbol'),
    symbol,
    accessPath: symbol,
    riskKind: ruleRiskKind(rule),
    sourceFile,
    sourceLine,
    evidence: String(origin.evidence || 'static source anchor'),
  }
}

function sourceOriginFactForSink(
  facts: FileFacts,
  sinkArgument: string,
  sinkNode: any
): AccessPathFact | undefined {
  const fact = sourceFactForExpression(facts, sinkArgument)
  if (sourceFactHasValidOrigin(fact, sinkNode)) return fact
  // A proven source-to-sink AST graph may supply the root when YASA's runtime
  // trace for an entrypoint parameter contains only the current use location.
  // This fallback is only materialized by the static-path gate.
  const origin = loadCtpc()?.source_origin || {}
  const sourceFile = String(origin.file || '')
  const sourceLine = Number(origin.line || 0)
  if (fact && sourceFile && Number.isInteger(sourceLine) && sourceLine > 0 &&
      (sourceFile.replace(/\\/g, '/') !== String(sinkNode?.loc?.sourcefile || '').replace(/\\/g, '/') ||
       sourceLine !== Number(lineOf(sinkNode) || 0))) {
    return { ...(fact as AccessPathFact), sourceFile, sourceLine }
  }
  return undefined
}

function sourceFactHasValidOrigin(fact: AccessPathFact | undefined, sinkNode: any): fact is AccessPathFact {
  const sourceFile = String(fact?.sourceFile || '').replace(/\\/g, '/')
  const sinkFile = String(sinkNode?.loc?.sourcefile || '').replace(/\\/g, '/')
  const sourceLine = Number(fact?.sourceLine || 0)
  const sinkLine = Number(lineOf(sinkNode) || 0)
  if (!fact || !sourceFile || !Number.isInteger(sourceLine) || sourceLine <= 0) return false
  // A CTPC sink-site rule can itself create a fact at the sink line. That is
  // evidence for the boundary, not proof that a source-derived value arrived.
  return !(sourceFile === sinkFile && sourceLine === sinkLine)
}

function genericPropagationRules(event: string): any[] {
  const ctpc = loadCtpc()
  if (ctpc?.schema_version !== 'ctpc.v2') return []
  const edges = Array.isArray(ctpc.propagation_edges) ? ctpc.propagation_edges : []
  const summaries = Array.isArray(ctpc.function_summaries) ? ctpc.function_summaries : []
  const upgrades = Array.isArray(ctpc.risk_upgrades) ? ctpc.risk_upgrades : []
  return [...edges, ...summaries, ...upgrades].filter((rule: any) => rule.event === event)
}

function allGenericRules(): any[] {
  const ctpc = loadCtpc()
  if (ctpc?.schema_version !== 'ctpc.v2') return []
  const edges = Array.isArray(ctpc.propagation_edges) ? ctpc.propagation_edges : []
  const summaries = Array.isArray(ctpc.function_summaries) ? ctpc.function_summaries : []
  const upgrades = Array.isArray(ctpc.risk_upgrades) ? ctpc.risk_upgrades : []
  return [...edges, ...summaries, ...upgrades]
}

function rulesForCurrentSink(node: any, sinkRule: any): any[] {
  const callText = pretty(node)
  const call = callExpressionParts(callText)
  const actual = call?.callee || sinkRule?.fsig || ''
  return genericPropagationRules('sink').filter((rule: any) => {
    const callee = rule.pattern?.callee
    const calleeMatched = !callee || calleeMatches(actual, callee) || calleeMatches(String(sinkRule?.fsig || ''), callee)
    return calleeMatched && evidenceMatchesNode(rule, node)
  })
}

function hasVirtualFinalSinkBoundary(node: any): boolean {
  if (!enabled()) return false
  const callText = pretty(node)
  const call = callExpressionParts(callText)
  const actual = call?.callee || ''
  return genericPropagationRules('sink').some((rule: any) => {
    const virtualFinalSink = rule.pattern?.virtual_final_sink
    const callee = rule.pattern?.callee
    return !!virtualFinalSink && evidenceMatchesNode(rule, node) && (!callee || calleeMatches(actual, callee))
  })
}

function hasStaticEvidenceTransferSinkBoundary(node: any): boolean {
  if (!enabled()) return false
  const call = callExpressionParts(pretty(node))
  return genericPropagationRules('sink').some((rule: any) =>
    rule.pattern?.kind === 'static_evidence_transfer' && !!rule.pattern?.virtual_final_sink &&
    evidenceMatchesNode(rule, node) &&
    (!rule.pattern?.callee || calleeMatches(call?.callee || '', rule.pattern.callee))
  )
}

function hasKeywordSinkArgumentBoundary(node: any): boolean {
  if (!enabled()) return false
  const call = callExpressionParts(pretty(node))
  return genericPropagationRules('sink').some((rule: any) =>
    rule.pattern?.kind === 'keyword_sink_argument' && !!rule.pattern?.virtual_final_sink &&
    evidenceMatchesNode(rule, node) &&
    (!rule.pattern?.callee || calleeMatches(call?.callee || '', rule.pattern.callee))
  )
}

function hasStaticPathVirtualBoundary(node: any): boolean {
  if (!enabled() || !hasVirtualFinalSinkBoundary(node)) return false
  const origin = loadCtpc()?.source_origin || {}
  return !!String(origin.file || '') && Number(origin.line || 0) > 0
}

function evidenceMatchesNode(rule: any, node: any): boolean {
  const evidenceFile = rule?.evidence?.file
  if (!evidenceFile) return true
  const sourceFile = String(node?.loc?.sourcefile || '')
  const normalizedEvidence = String(evidenceFile).replace(/\\/g, '/')
  const normalizedSource = sourceFile.replace(/\\/g, '/')
  if (!normalizedSource.endsWith(normalizedEvidence)) return false
  const evidenceLine = Number(rule?.evidence?.line)
  if (!Number.isFinite(evidenceLine)) return true
  const startLine = Number(node?.loc?.start?.line || 0)
  const endLine = Number(node?.loc?.end?.line || startLine)
  // Frozen anchors can point to a call's statement header while the parsed
  // call expression starts on the following line. Callee matching plus this
  // one-line lead-in keeps those multiline calls tied to the same statement.
  return evidenceLine >= Math.max(1, startLine - 1) && evidenceLine <= endLine
}

function evaluatePythonVirtualFinalSinkBoundary(node: any, configuredSinkRules: any[]): CtpcDecision {
  if (!enabled()) {
    return { enabled: false, matched: false, action: 'none', reason: 'ctpc disabled' }
  }
  const facts = factsFor(node?.loc?.sourcefile)
  const callText = pretty(node)
  const call = callExpressionParts(callText)
  if (!call) {
    return { enabled: true, matched: false, action: 'none', reason: 'not a call expression' }
  }
  const virtualBoundaryRule = genericPropagationRules('sink').find((rule: any) => {
    const virtualFinalSink = rule.pattern?.virtual_final_sink
    const callee = rule.pattern?.callee
    return !!virtualFinalSink && evidenceMatchesNode(rule, node) && (!callee || calleeMatches(call.callee, callee))
  })
  if (!virtualBoundaryRule) {
    return { enabled: true, matched: false, action: 'none', reason: 'no ctpc virtual final sink boundary' }
  }
  const finalSink = String(virtualBoundaryRule.pattern?.virtual_final_sink || '')
  const configuredFinalSink = (configuredSinkRules || []).find((rule: any) => calleeMatches(finalSink, rule?.fsig))
  if (!configuredFinalSink) {
    const decision = {
      enabled: true,
      matched: true,
      action: 'suppress' as const,
      reason: `ctpc virtual final sink ${finalSink} is not present in configured sink rules`,
    }
    appendDiagnostics(decision, node, { fsig: finalSink || '<virtual-final-sink>' })
    return decision
  }
  const configuredReceiver = virtualBoundaryRule.pattern?.argument_index === 'receiver'
  const virtualReceiver = call.callee.includes('.') ? call.callee.split('.').slice(0, -1).join('.') : ''
  const argIndex = Number.isInteger(virtualBoundaryRule.pattern?.argument_index)
    ? Number(virtualBoundaryRule.pattern.argument_index)
    : 0
  const sinkArgument = configuredReceiver ? virtualReceiver : call.args[argIndex] || call.args[0] || ''
  const kwargsRule = genericPropagationRules('sink').find((item: any) =>
    item.pattern?.kind === 'kwargs_sink_argument' && evidenceMatchesNode(item, node) &&
    (!item.pattern?.callee || calleeMatches(call.callee, item.pattern.callee))
  )
  const keywordRule = genericPropagationRules('sink').find((item: any) =>
    item.pattern?.kind === 'keyword_sink_argument' && evidenceMatchesNode(item, node) &&
    (!item.pattern?.callee || calleeMatches(call.callee, item.pattern.callee))
  )
  const kwargsFact = kwargsRule
    ? sourceFactForKwarg(facts, sinkArgument, String(kwargsRule.pattern?.mapping_key || ''), String(kwargsRule.pattern?.mapping_variable || ''))
    : undefined
  const keywordFact = keywordRule
    ? sourceFactForExpression(facts, String(keywordRule.from?.expr || '')) || sourceOriginFactFromStaticPath(keywordRule)
    : undefined
  const staticTransferRule = genericPropagationRules('sink').find((item: any) =>
    item.pattern?.kind === 'static_evidence_transfer' && evidenceMatchesNode(item, node) &&
    (!item.pattern?.callee || calleeMatches(call.callee, item.pattern.callee))
  )
  const staticTransferFact = staticTransferRule
    ? sourceFactForExpression(facts, String(staticTransferRule.pattern?.source_symbol || staticTransferRule.from?.expr || ''))
      || sourceOriginFactFromStaticPath(staticTransferRule)
    : undefined
  const sourceFact = kwargsRule
    ? (sourceFactHasValidOrigin(kwargsFact, node) ? kwargsFact : undefined)
    : keywordRule
      ? (sourceFactHasValidOrigin(keywordFact, node) ? keywordFact : undefined)
      : staticTransferRule
        ? (sourceFactHasValidOrigin(staticTransferFact, node) ? staticTransferFact : undefined)
        : sourceOriginFactForSink(facts, sinkArgument, node)
          || sourceOriginFactFromStaticPath(virtualBoundaryRule)
  let decision: CtpcDecision
  if (facts.killGuards.length > 0) {
    decision = {
      enabled: true,
      matched: true,
      action: 'suppress',
      reason: 'ctpc kill condition matched',
      sourceFile: facts.killGuards[0].sourceFile,
      sourceLine: facts.killGuards[0].sourceLine,
    }
  } else if (sourceFact) {
    decision = {
      enabled: true,
      matched: true,
      action: 'force',
      reason: `ctpc access-path propagation reached ${sourceFact.riskKind || 'risk'} value ${sourceFact.symbol}`,
      sourceFile: sourceFact.sourceFile,
      sourceLine: sourceFact.sourceLine,
      sourceSymbol: sourceFact.symbol,
      finalSink,
      sinkAttribute: `LAPIS CTPC virtual sink: ${finalSink}`,
    }
  } else {
    decision = {
      enabled: true,
      matched: true,
      action: 'suppress',
      reason: kwargsRule
        ? `ctpc kwargs mapping fact did not validate at sink: mapping=${kwargsRule.pattern?.mapping_variable || sinkArgument}, key=${kwargsRule.pattern?.mapping_key || ''}, arg=${sinkArgument}, exact_fact=${!!kwargsFact}`
        : `ctpc virtual final sink boundary has no source-derived fact at sink argument ${sinkArgument || '<unparsed>'}; keyword_rule=${!!keywordRule}; keyword_fact=${!!keywordFact}`,
    }
  }
  appendDiagnostics(decision, node, configuredFinalSink)
  return decision
}

function callExpressionParts(callText: string): { callee: string; args: string[] } | undefined {
  const match = callText.match(/([A-Za-z_][A-Za-z0-9_.]*)\s*\((.*)\)\s*$/)
  if (!match) return undefined
  return {
    callee: match[1],
    args: match[2].split(',').map((arg) => arg.trim()).filter((arg) => arg.length > 0),
  }
}

function callArgsByName(callText: string): Record<string, string> {
  const parts = callExpressionParts(callText)
  const result: Record<string, string> = {}
  if (!parts) return result
  for (const arg of parts.args) {
    const match = arg.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/)
    if (match) result[match[1]] = match[2]
  }
  return result
}

function callArgumentText(info: any, positionalIndex?: number, keyword?: string, spreadMapping?: string): string | undefined {
  const callArgs = info?.callInfo?.callArgs?.args || []
  let argument: any
  if (keyword) {
    argument = callArgs.find((item: any) => item?.kind === 'keyword' && item?.name === keyword)
  } else if (spreadMapping) {
    argument = callArgs.find((item: any) => item?.kind === 'kwspread' &&
      textContainsSymbol(pretty(item?.node?.argument || item?.node || ''), spreadMapping))
  } else if (typeof positionalIndex === 'number' && Number.isInteger(positionalIndex)) {
    const positional = callArgs.filter((item: any) => item?.kind === 'positional' || item?.kind === 'spread')
    argument = positional[positionalIndex]
  }
  if (!argument) return undefined
  const callNode = argument.node
  const valueNode = callNode?.init || callNode?.argument || callNode?.value || callNode?.right || callNode
  const text = pretty(valueNode)
  return text && text !== '[object Object]' ? text : undefined
}

function calleeMatches(actual: string, expected: string | undefined): boolean {
  if (!expected) return false
  const actualTail = actual.split('.').pop() || actual
  const expectedTail = expected.split('.').pop() || expected
  return actual === expected || actual.endsWith(`.${expected}`) || actualTail === expected ||
    (actual === actualTail && actualTail === expectedTail)
}

function factFromCallReturnSummary(facts: FileFacts, callText: string, node: any, evidence: string): AccessPathFact | undefined {
  const call = callExpressionParts(callText)
  if (!call) return undefined
  const summaries = [
    ...rulesFor('function_call', 'return_fact_from_argument'),
    ...rulesFor('return', 'return_fact_from_argument'),
  ]
  for (const summary of summaries) {
    const pattern = summary.pattern || {}
    if (!calleeMatches(call.callee, pattern.callee)) continue
    const argIndex = Number.isInteger(pattern.argument_index) ? pattern.argument_index : 0
    const argName = pattern.keyword
      ? callArgsByName(callText)[String(pattern.keyword)]
      : call.args[argIndex]
    const mapName = factMapName(summary.from?.fact)
    if (!mapName) continue
    const sourceFact = lookupFact(facts, mapName, argName)
    if (!sourceFact) continue
    return {
      symbol: '$return',
      accessPath: summary.to?.access_path || '$return',
      riskKind: summary.to?.risk_kind || sourceFact.riskKind || riskKind(),
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence,
    }
  }
  return undefined
}

function recordAssignment(analyzer: any, scope: any, node: any, state: any, info: any): void {
  if (!enabled()) return
  const file = node?.loc?.sourcefile
  const facts = factsFor(file)
  const target = accessPathName(node?.left)
  if (!target) return

  const rightText = pretty(node?.right)
  const leftText = pretty(node?.left)
  const evidence = `${leftText} = ${rightText}`

  if (isTainted(info?.rvalue)) {
    const origin = sourceOriginFromTaint(info?.rvalue, node)
    addFact(facts.taintedSymbols, target, {
      symbol: target,
      accessPath: target,
      sourceFile: origin.file,
      sourceLine: origin.line,
      evidence,
    })
  }

  syncPriorGuardFacts(file, facts, lineOf(node))
  recordGenericAssignment(facts, target, rightText, node, evidence, info)
  const assignedCall = callExpressionParts(rightText)
  if (assignedCall) {
    const returnRule = allGenericRules().find((rule: any) =>
      (rule.event === 'return' || rule.event === 'function_call') &&
      rule.pattern?.kind === 'return_fact_from_argument' &&
      calleeMatches(assignedCall.callee, rule.pattern?.callee)
    )
    const returnedFact = sourceFactForExpression(facts, assignedCall.callee)
    if (returnRule && returnedFact) {
      const outputFactName = ruleFactName(returnRule.to, returnedFact.fact || 'generic_fact')
      const outputMap = factMapName(outputFactName)
      const outputAccessPath = String(returnRule.to?.access_path || returnedFact.accessPath)
        .replace(/\$return(?:\.access_path)?/g, returnedFact.accessPath || target)
        .replace(new RegExp(assignedCall.callee.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g'), target)
      const aliasedFact: AccessPathFact = {
        ...returnedFact,
        fact: outputFactName,
        symbol: target,
        accessPath: outputAccessPath || target,
        riskKind: ruleRiskKind(returnRule) || returnedFact.riskKind,
        evidence,
      }
      addGenericFact(facts, target, aliasedFact)
      if (outputMap) addFact(facts[outputMap], target, aliasedFact)
    }
  }
  recordDictLiteralKey(facts, target, rightText, node, evidence)
  recordDictLiteralValue(facts, target, rightText, node, evidence)
  recordDictItemAssignment(facts, leftText, rightText, node, evidence)
  recordDictComprehensionKeyPreserved(facts, target, rightText, node, evidence)
  recordPercentFormatResult(facts, target, info?.rvalue, rightText, node, evidence)
}

function recordDictItemAssignment(
  facts: FileFacts,
  leftText: string,
  rightText: string,
  node: any,
  evidence: string
): void {
  const match = leftText.match(/^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\[\s*(.+)\s*\]\s*$/)
  if (!match) return
  const mapping = match[1]
  const keyExpression = match[2].trim()
  const literalKey = keyExpression.match(/^(?:['"])(.*)(?:['"])$/)?.[1]
  if (hasPattern('assignment', 'dict_item_value')) {
    const sourceFact = sourceFactForExpression(facts, rightText)
    if (sourceFact) {
      const mappingKey = literalKey || keyExpression
      const propagated: AccessPathFact = {
        fact: 'mapping_value',
        symbol: mapping,
        accessPath: `${mapping}[${literalKey ? `"${literalKey}"` : keyExpression}]`,
        mappingKey,
        riskKind: sourceFact.riskKind || riskKind('GENERIC_RISK'),
        sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
        sourceLine: sourceFact.sourceLine || lineOf(node),
        evidence,
      }
      addGenericFact(facts, mapping, propagated)
      addFact(facts.sqlStructureVars, mapping, propagated)
    }
  }
  if (hasPattern('assignment', 'dict_item_key')) {
    const sourceFact = sourceFactForExpression(facts, keyExpression)
    if (sourceFact) {
      addFact(facts.taintedDictKeys, mapping, {
        fact: 'mapping_key',
        symbol: mapping,
        accessPath: `${mapping}.keys()[*]`,
        riskKind: sourceFact.riskKind || riskKind(),
        sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
        sourceLine: sourceFact.sourceLine || lineOf(node),
        evidence,
      })
    }
  }
}

function traceFromRuleEvidence(rule: any): any | null {
  const evidence = rule?.evidence || {}
  if (!evidence.file && !evidence.line && !evidence.code) return null
  const edgeId = rule?.edge_id || rule?.summary_id || rule?.upgrade_id || rule?.pattern?.kind || 'ctpc_fact'
  const event = String(rule?.event || '')
  const kind = String(rule?.pattern?.kind || '')
  let tag = 'Var Pass: '
  if (event === 'return') {
    tag = 'Return Value: '
  } else if (event === 'function_call' && kind === 'return_fact_from_argument') {
    tag = 'Return Value: '
  } else if (event === 'function_call') {
    tag = 'ARG PASS: '
  } else if (event === 'sink') {
    tag = 'SINK: '
  }
  return {
    file: evidence.file,
    line: evidence.line,
    code: evidence.code,
    tag,
    flowOrder: ctpcRuleFlowOrder(rule),
    affectedNodeName: `LAPIS CTPC ${edgeId}: ${rule?.description || evidence.code || rule?.pattern?.kind || 'propagation fact'}`,
  }
}

function ctpcRuleFlowOrder(rule: any): number {
  const event = String(rule?.event || '')
  const kind = String(rule?.pattern?.kind || '')
  if (event === 'source') return 0
  if (kind === 'dict_literal_key') return 20
  if (kind === 'constructor_keyword_capture') return 20
  if (kind === 'dict_comprehension_key_preserved' || kind === 'return_fact_from_argument') return 40
  if (kind === 'percent_mapping_key') return 60
  if (kind === 'filesystem_sink_argument' || kind === 'sql_sink_argument' || kind === 'sink_argument') return 80
  if (event === 'sink') return 90
  return 50
}

function buildTraceFactsForSink(node: any): any[] {
  if (!enabled()) return []
  const traces: any[] = []
  const seen = new Set<string>()

  // Preserve the concrete source endpoint for fact-driven findings. A CTPC
  // edge may be the first emitted SARIF location, but the independent trace
  // validator must still be able to verify where the taint originated.
  for (const [file, scope] of fileFacts.entries()) {
    for (const fact of scope.taintedSymbols.values()) {
      if (!fact.sourceLine || !file || file === '<unknown>') continue
      const key = `${file}:${fact.sourceLine}:source`
      if (seen.has(key)) continue
      seen.add(key)
      traces.push({
        file,
        line: fact.sourceLine,
        code: fact.evidence,
        tag: 'SOURCE: ',
        flowOrder: 0,
        affectedNodeName: `LAPIS CTPC source fact ${fact.symbol}`,
      })
    }
  }

  for (const rule of allGenericRules()) {
    const trace = traceFromRuleEvidence(rule)
    if (!trace) continue
    const key = `${trace.file || ''}:${trace.line || ''}:${trace.tag || ''}:${trace.affectedNodeName || ''}`
    if (seen.has(key)) continue
    seen.add(key)
    traces.push(trace)
  }
  return traces.sort((left, right) => {
    const orderDelta = Number(left.flowOrder || 50) - Number(right.flowOrder || 50)
    if (orderDelta !== 0) return orderDelta
    const leftLine = Number(left.line || 0)
    const rightLine = Number(right.line || 0)
    return leftLine - rightLine
  })
}

function buildTraceFactsForCcecBoundary(node: any): any[] {
  if (!enabled()) return []
  const traces = buildTraceFactsForSink(node)
  if (traces.length === 0) return []
  traces.push({
    file: node?.loc?.sourcefile,
    line: node?.loc?.start?.line,
    node,
    tag: 'ARG PASS: ',
    affectedNodeName: 'LAPIS CTPC supplied a fact-derived source-to-boundary propagation trace; CCEC appends the repaired virtual call edge from this boundary.',
  })
  return traces
}

function recordIdentifier(analyzer: any, scope: any, node: any, state: any, info: any): void {
  if (!enabled()) return
  const name = symbolName(node)
  if (!name || !isTainted(info?.res)) return
  const facts = factsFor(node?.loc?.sourcefile)
  const evidence = pretty(node) || name
  const origin = sourceOriginFromTaint(info?.res, node)
  const fact = {
    fact: 'tainted_symbol',
    symbol: name,
    accessPath: name,
    riskKind: riskKind(),
    sourceFile: origin.file,
    sourceLine: origin.line,
    evidence,
  }
  addFact(facts.taintedSymbols, name, fact)
  addGenericFact(facts, name, fact)
}

function recordGenericAssignment(
  facts: FileFacts,
  target: string,
  rightText: string,
  node: any,
  evidence: string,
  info: any
): void {
  const call = callExpressionParts(rightText)
  const assignmentRules = [
    ...genericPropagationRules('assignment'),
    ...genericPropagationRules('function_call').filter((rule: any) => {
      const kind = rule.pattern?.kind
      const callee = rule.pattern?.callee
      return kind === 'constructor_keyword_capture' &&
        !!call &&
        (!callee || calleeMatches(call.callee, callee))
    }),
  ]
  for (const rule of assignmentRules) {
    const kind = rule.pattern?.kind || ''
    const sourceExpression = kind === 'static_evidence_transfer'
      ? String(rule.pattern?.source_symbol || rule.from?.expr || rightText)
      : rightText
    const sourceFact = sourceFactForExpression(facts, sourceExpression) ||
      (isTainted(info?.rvalue)
        ? (() => {
            const origin = sourceOriginFromTaint(info?.rvalue, node)
            return {
            fact: ruleFactName(rule.from, 'tainted_symbol'),
            symbol: target,
            accessPath: target,
            riskKind: ruleRiskKind(rule),
            sourceFile: origin.file,
            sourceLine: origin.line,
            evidence,
            }
          })()
        : undefined)
    if (!sourceFact) continue

    const supported =
      kind === 'direct_assignment' ||
      kind === 'mapping_key_alias' ||
      kind === 'mapping_value_alias' ||
      kind === 'tuple_list_element' ||
      kind === 'static_evidence_transfer' ||
      kind === 'constructor_keyword_capture' ||
      (kind === 'generator_tuple_index_join' && /\.join\s*\(/.test(rightText)) ||
      (kind === 'fstring_sql_interpolation' && /(^|[^A-Za-z])f["']/.test(rightText)) ||
      (kind === 'path_join_keep_filename' && /(?:os\.path\.)?join\s*\(/.test(rightText)) ||
      (kind === 'filesystem_path_assignment' && /path/i.test(target))
    if (!supported) continue

    const factName = ruleFactName(rule.to, ruleFactName(rule.from, 'generic_fact'))
    const key = factKeyFromRule(rule.to, target)
    const propagated: AccessPathFact = {
      fact: factName,
      symbol: key,
      accessPath: rule.to?.access_path || key,
      riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence,
    }
    addGenericFact(facts, key, propagated)
    const targetMap = factMapName(factName)
    if (targetMap) addFact(facts[targetMap], key, propagated)
    if (propagated.riskKind) {
      addFact(facts.sqlStructureVars, key, propagated)
    }
  }
}

function syncPriorGuardFacts(file: string | undefined, facts: FileFacts, upToLine: number | undefined): void {
  if (!file || !upToLine || !fs.existsSync(file)) return
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/)
  for (let index = 0; index < Math.min(lines.length, upToLine - 1); index++) {
    const lineNo = index + 1
    if (facts.scannedGuardLines.has(lineNo)) continue
    const line = lines[index]
    for (const sourceSymbol of facts.taintedSymbols.keys()) {
      const guardPattern = new RegExp(`\\b${sourceSymbol}\\b\\s+not\\s+in\\s+[{([]`)
      if (!guardPattern.test(line)) continue
      facts.killGuards.push({
        symbol: sourceSymbol,
        accessPath: sourceSymbol,
        riskKind: 'SQL_STRUCTURE',
        sourceFile: file,
        sourceLine: lineNo,
        evidence: line.trim(),
      })
      facts.scannedGuardLines.add(lineNo)
    }
  }
}

function recordDictLiteralKey(
  facts: FileFacts,
  target: string,
  rightText: string,
  node: any,
  evidence: string
): void {
  if (!hasPattern('assignment', 'dict_literal_key')) return
  for (const [sourceSymbol, sourceFact] of facts.taintedSymbols.entries()) {
    const dictKeyPattern = new RegExp(`[{,]\\s*${sourceSymbol}\\s*:`)
    if (!dictKeyPattern.test(rightText)) continue
    addFact(facts.taintedDictKeys, target, {
      symbol: target,
      accessPath: `${target}.keys()[*]`,
      riskKind: riskKind(),
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence,
    })
  }
}

function recordDictLiteralValue(
  facts: FileFacts,
  target: string,
  rightText: string,
  node: any,
  evidence: string
): void {
  if (!hasPattern('assignment', 'dict_literal_value')) return
  for (const [sourceSymbol, sourceFact] of facts.taintedSymbols.entries()) {
    const valuePattern = new RegExp(`:\\s*${sourceSymbol}\\b`)
    if (!valuePattern.test(rightText)) continue
    const escapedSymbol = sourceSymbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const entry = rightText.match(new RegExp(`(?:['"])?([A-Za-z_][A-Za-z0-9_-]*)(?:['"])?\\s*:\\s*${escapedSymbol}\\b`))
    const mappingKey = entry?.[1]
    const propagated: AccessPathFact = {
      fact: 'mapping_value',
      symbol: target,
      accessPath: mappingKey ? `${target}["${mappingKey}"]` : `${target}.values()[*]`,
      mappingKey,
      riskKind: sourceFact.riskKind || riskKind('GENERIC_RISK'),
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence,
    }
    addFact(facts.genericFacts, target, propagated)
    addFact(facts.sqlStructureVars, target, propagated)
  }
}

function recordDictComprehensionKeyPreserved(
  facts: FileFacts,
  target: string,
  rightText: string,
  node: any,
  evidence: string
): void {
  if (!hasPattern('assignment', 'dict_comprehension_key_preserved')) return
  for (const [sourceMap, sourceFact] of factEntries(facts, 'taintedDictKeys')) {
    const itemsPattern = new RegExp(`for\\s*\\(\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*,\\s*[A-Za-z_][A-Za-z0-9_]*\\s*\\)\\s*in\\s*${sourceMap}\\.items\\s*\\(`)
    const match = rightText.match(itemsPattern)
    if (!match) continue
    const keyVar = match[1]
    const emitsOriginalKey = new RegExp(`[{]\\s*${keyVar}\\s*:`).test(rightText)
    if (!emitsOriginalKey) continue
    addFact(facts.preservedDictKeys, target, {
      symbol: target,
      accessPath: `${target}.keys()[*]`,
      riskKind: sourceFact.riskKind,
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence,
    })
  }
}

function recordPercentFormatResult(
  facts: FileFacts,
  target: string,
  rvalue: any,
  rightText: string,
  node: any,
  evidence: string
): void {
  if (!hasPattern('assignment', 'percent_mapping_key') && !hasPattern('binary_operation', 'percent_mapping_key')) return
  const operator = rvalue?.operator
  if (operator !== '%' && !/\s%\s/.test(rightText)) return

  const rhs = rvalue?.right
  const rhsName = rhs?.sid || rhs?.qid || symbolName(node?.right?.right) || rightText.split('%').pop()?.trim()
  const rhsCallText = rightText.includes('%') ? rightText.split('%').pop()?.trim() : undefined
  let sourceFact = lookupFact(facts, 'preservedDictKeys', rhsName) || lookupFact(facts, 'taintedDictKeys', rhsName)
  if (!sourceFact) sourceFact = factFromCallReturnSummary(facts, rhsCallText || rhsName, node, evidence)
  if (!sourceFact && rhsCallText !== rhsName) sourceFact = factFromCallReturnSummary(facts, rhsName, node, evidence)
  if (!sourceFact) return

  addFact(facts.sqlStructureVars, target, {
    symbol: target,
    accessPath: target,
    riskKind: riskKind(),
    sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
    sourceLine: sourceFact.sourceLine || lineOf(node),
    evidence,
  })
}

function recordBinaryOperation(analyzer: any, scope: any, node: any, state: any, info: any): void {
  if (!enabled()) return
  const file = node?.loc?.sourcefile
  const facts = factsFor(file)
  if (node?.operator === '+') {
    if (!hasPattern('binary_operation', 'string_concat')) return
    const expression = pretty(node)
    const left = pretty(node?.left)
    const right = pretty(node?.right)
    const sourceFact = sourceFactForExpression(facts, left) || sourceFactForExpression(facts, right)
    if (!sourceFact) return
    const propagated: AccessPathFact = {
      fact: 'string_concat',
      symbol: expression,
      accessPath: expression,
      riskKind: sourceFact.riskKind,
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence: expression,
    }
    addGenericFact(facts, expression, propagated)
    addFact(facts.sqlStructureVars, expression, propagated)
    return
  }
  if (node?.operator !== '%') return
  const rightText = pretty(node?.right)
  const rightName = symbolName(node?.right) || rightText
  const expression = pretty(node)
  const evidence = expression
  // Binary expressions can be consumed directly at a sink (for example,
  // cursor.execute(query % escaped_args)).  Materialize the same fact that
  // assignment handling creates so the sink check can verify the actual
  // argument expression instead of merely logging that a mapping was seen.
  recordPercentFormatResult(facts, expression, node, expression, node, evidence)
  if (lookupFact(facts, 'sqlStructureVars', expression)) {
    appendDiagnostics(
      {
        enabled: true,
        matched: true,
        action: 'none',
        reason: `ctpc observed percent-format consumer for ${rightName}`,
      },
      node,
      { fsig: '<binary:%>' }
    )
  }
}

function recordFunctionCall(analyzer: any, scope: any, node: any, state: any, info: any): void {
  if (!enabled()) return
  const file = node?.loc?.sourcefile
  const facts = factsFor(file)
  const callText = pretty(node)
  const call = callExpressionParts(callText)
  if (!call) return
  const namedArgs = callArgsByName(callText)

  // A declared return summary creates a typed fact on the call expression.
  // Assignments can then alias it through recordAssignment without depending
  // on YASA's ordinary value taint to model the container semantics.
  const returnRules = allGenericRules().filter((rule: any) =>
    (rule.event === 'return' || rule.event === 'function_call') &&
    rule.pattern?.kind === 'return_fact_from_argument'
  )
  for (const rule of returnRules) {
    if (!calleeMatches(call.callee, rule.pattern?.callee)) continue
    const index = Number.isInteger(rule.pattern?.argument_index) ? rule.pattern.argument_index : 0
    const argText = rule.pattern?.keyword
      ? namedArgs[String(rule.pattern.keyword)] || ''
      : call.args[index] || ''
    const inputMap = factMapName(factNameForSide(rule.from))
    const sourceFact = inputMap
      ? lookupFact(facts, inputMap, symbolNameFromText(argText) || argText)
      : sourceFactForExpression(facts, argText)
    if (!sourceFact) continue
    const outputFactName = ruleFactName(rule.to, sourceFact.fact || 'generic_fact')
    const outputMap = factMapName(outputFactName)
    const rawAccessPath = String(rule.to?.access_path || '$return')
    const accessPath = rawAccessPath.includes('$return.access_path')
      ? sourceFact.accessPath
      : rawAccessPath.replace(/\$return/g, call.callee)
    const returnedFact: AccessPathFact = {
      ...sourceFact,
      fact: outputFactName,
      symbol: call.callee,
      accessPath: accessPath || call.callee,
      riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
      sourceFile: sourceFact.sourceFile,
      sourceLine: sourceFact.sourceLine,
      evidence: callText,
    }
    addGenericFact(facts, call.callee, returnedFact)
    if (outputMap) addFact(facts[outputMap], call.callee, returnedFact)
  }

  for (const rule of genericPropagationRules('function_call')) {
    const kind = rule.pattern?.kind || ''
    const callee = rule.pattern?.callee
    if (callee && !calleeMatches(call.callee, callee)) continue

    let sourceText = ''
    if (kind === 'static_evidence_transfer') {
      sourceText = String(rule.pattern?.source_symbol || rule.from?.expr || '')
    } else if (Number.isInteger(rule.pattern?.argument_index)) {
      sourceText = call.args[rule.pattern.argument_index] || ''
    } else if (kind === 'keyword_sink_argument') {
      const keyword = String(rule.pattern?.keyword || '')
      sourceText = callArgumentText(info, undefined, keyword) || namedArgs[keyword] || ''
    } else if (rule.pattern?.keyword) {
      sourceText = namedArgs[rule.pattern.keyword] || ''
    } else if (kind === 'constructor_keyword_capture') {
      sourceText = namedArgs.file_name || namedArgs.filename || ''
    } else {
      sourceText = call.args.join(', ')
    }
    const structuredSourceText = callArgumentText(
      info,
      Number.isInteger(rule.pattern?.argument_index) ? rule.pattern.argument_index : undefined,
      String(rule.pattern?.keyword || '') || undefined,
      String(rule.pattern?.mapping_variable || '') || undefined
    )
    if (structuredSourceText) sourceText = structuredSourceText
    if (kind === 'receiver_argument_propagation') {
      const receiverText = String(rule.pattern?.receiver || '')
      const sourceFact = sourceFactForExpression(facts, receiverText)
      const formalName = String(rule.pattern?.formal_parameter || '')
      const bound = info?.callInfo?.boundCall?.params || []
      const boundParam = bound.find((param: any) => param?.name === formalName)
      if (!sourceFact || !boundParam?.name) continue
      const factName = ruleFactName(rule.to, sourceFact.fact || 'tainted_symbol')
      const propagated: AccessPathFact = {
        ...sourceFact,
        fact: factName,
        symbol: boundParam.name,
        accessPath: rule.to?.access_path || boundParam.name,
        riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
        evidence: callText,
      }
      addGenericFact(facts, boundParam.name, propagated)
      const targetMap = factMapName(factName)
      if (targetMap) addFact(facts[targetMap], boundParam.name, propagated)
      continue
    }
    if (kind === 'starred_tuple_argument_propagation') {
      const sourceSymbol = String(rule.pattern?.source_symbol || '')
      const formalName = String(rule.pattern?.formal_parameter || '')
      const sourceFact = sourceFactForExpression(facts, sourceSymbol)
      const bound = info?.callInfo?.boundCall?.params || []
      const boundParam = bound.find((param: any) => param?.name === formalName)
      if (!sourceFact || !boundParam?.name) continue
      const factName = ruleFactName(rule.to, sourceFact.fact || 'tainted_symbol')
      const propagated: AccessPathFact = {
        ...sourceFact,
        fact: factName,
        symbol: boundParam.name,
        accessPath: rule.to?.access_path || boundParam.name,
        riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
        evidence: callText,
      }
      addGenericFact(facts, boundParam.name, propagated)
      const targetMap = factMapName(factName)
      if (targetMap) addFact(facts[targetMap], boundParam.name, propagated)
      continue
    }
    if (kind === 'kwargs_mapping_value_to_parameter') {
      const sourceFact = sourceFactForKwarg(
        facts,
        sourceText || call.args.join(', ') || String(rule.pattern?.mapping_variable || ''),
        String(rule.pattern?.mapping_key || ''),
        String(rule.pattern?.mapping_variable || '')
      )
      const bound = info?.callInfo?.boundCall?.params || []
      const formalName = String(rule.pattern?.formal_parameter || '')
      const boundParam = bound.find((param: any) => param?.name === formalName)
      if (!sourceFact || !boundParam?.name || boundParam.name === 'self') continue
      const factName = factNameForSide(rule.to) || sourceFact.fact || 'mapping_value'
      const propagated: AccessPathFact = {
        ...sourceFact,
        fact: factName,
        symbol: boundParam.name,
        accessPath: rule.to?.access_path || boundParam.name,
        riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
        evidence: callText,
      }
      addGenericFact(facts, boundParam.name, propagated)
      const targetMap = factMapName(factName)
      if (targetMap) addFact(facts[targetMap], boundParam.name, propagated)
      continue
    }
    const sourceFact = sourceFactForExpression(facts, sourceText)
    if (!sourceFact) continue

    if (kind === 'method_argument_propagation' || kind === 'keyword_argument_propagation') {
      const methodFact: AccessPathFact = {
        fact: ruleFactName(rule.to, 'tainted_symbol'),
        symbol: call.callee,
        accessPath: rule.to?.access_path || `${call.callee}.arg0`,
        riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
        sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
        sourceLine: sourceFact.sourceLine || lineOf(node),
        evidence: callText,
      }
      const targetMap = factMapName(methodFact.fact)
      addGenericFact(facts, call.callee, methodFact)
      addGenericFact(facts, sourceFact.symbol, { ...methodFact, symbol: sourceFact.symbol })
      if (targetMap) addFact(facts[targetMap], call.callee, methodFact)
      // bind the concrete callee formal parameter when PythonAnalyzer has
      // resolved it. This lets a subsequent callee-local expression such as
      // ``"title " + title`` consume the fact rather than only seeing the
      // synthetic ``callee.arg0`` access path.
      const bound = info?.callInfo?.boundCall?.params || []
      const formalName = String(rule.pattern?.formal_parameter || rule.to?.access_path || '')
      const boundParam = kind === 'keyword_argument_propagation' && formalName
        ? bound.find((param: any) => param?.name === formalName)
        : bound.find((param: any) => Array.isArray(param?.argIndexes) && param.argIndexes.includes(Number(rule.pattern?.argument_index || 0)))
      if (boundParam?.name && boundParam.name !== 'self') {
        const sourceMap = factMapName(sourceFact.fact)
        const boundFact = {
          ...methodFact,
          fact: sourceFact.fact || methodFact.fact,
          symbol: boundParam.name,
          accessPath: rule.to?.access_path || boundParam.name,
        }
        addGenericFact(facts, boundParam.name, boundFact)
        // Preserve the source fact's semantic map across the call boundary.
        // Later rules such as percent_mapping_key look up mapping keys by
        // type, so a generic-only alias silently breaks the chain.
        if (sourceMap) addFact(facts[sourceMap], boundParam.name, boundFact)
        if (targetMap) addFact(facts[targetMap], boundParam.name, boundFact)
      }
      addFact(facts.sqlStructureVars, call.callee, methodFact)
      continue
    }

    const factName = ruleFactName(rule.to, ruleFactName(rule.from, 'generic_fact'))
    const key = factKeyFromRule(rule.to, sourceText || call.callee)
    const propagated: AccessPathFact = {
      fact: factName,
      symbol: key,
      accessPath: rule.to?.access_path || key,
      riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence: callText,
    }
    addGenericFact(facts, key, propagated)
    if (propagated.riskKind) {
      addFact(facts.sqlStructureVars, key, propagated)
    }
  }

  for (const rule of genericPropagationRules('sink')) {
    const kind = rule.pattern?.kind || ''
    const callee = rule.pattern?.callee
    if (callee && !calleeMatches(call.callee, callee)) continue
    if (kind !== 'filesystem_sink_argument' && kind !== 'sql_sink_argument' && kind !== 'sink_argument' &&
        kind !== 'keyword_sink_argument' && kind !== 'static_evidence_transfer' &&
        kind !== 'kwargs_sink_argument' && kind !== 'receiver_sink_argument') continue
    const argIndex = Number.isInteger(rule.pattern?.argument_index) ? rule.pattern.argument_index : 0
    const receiver = call.callee.includes('.') ? call.callee.split('.').slice(0, -1).join('.') : ''
    const argText = kind === 'static_evidence_transfer'
      ? String(rule.pattern?.source_symbol || rule.from?.expr || '')
      : kind === 'receiver_sink_argument'
      ? receiver
      : kind === 'keyword_sink_argument'
        ? callArgsByName(callText)[String(rule.pattern?.keyword || '')] || ''
      : call.args[argIndex] || call.args.join(', ')
    const sourceFact = kind === 'kwargs_sink_argument'
      ? sourceFactForKwarg(facts, argText, String(rule.pattern?.mapping_key || ''), String(rule.pattern?.mapping_variable || ''))
      : sourceFactForExpression(facts, argText)
    if (!sourceFact) continue
    const key = factKeyFromRule(rule.to, argText || call.callee)
    const riskFact: AccessPathFact = {
      fact: ruleFactName(rule.to, 'sink_reached_value'),
      symbol: key,
      accessPath: rule.to?.access_path || key,
      riskKind: ruleRiskKind(rule) || sourceFact.riskKind,
      sourceFile: sourceFact.sourceFile || node?.loc?.sourcefile,
      sourceLine: sourceFact.sourceLine || lineOf(node),
      evidence: callText,
    }
    addGenericFact(facts, key, riskFact)
    addFact(facts.sqlStructureVars, key, riskFact)
  }
}

function factNameForSide(side: any): string | undefined {
  return typeof side?.fact === 'string' ? side.fact : undefined
}

function symbolNameFromText(text: string): string | undefined {
  const candidate = text.trim().replace(/^\*+/, '')
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(candidate) ? candidate : undefined
}

function recordIfCondition(analyzer: any, scope: any, node: any, state: any, info: any): void {
  if (!enabled()) return
  const file = node?.loc?.sourcefile
  const facts = factsFor(file)
  const text = pretty(node)
  const operator = String(node?.operator || '').replace(/\s/g, '').toLowerCase()
  const hasNotInGuard = hasPattern('if_condition', 'membership_rejection_guard') &&
    (/\bnot\s*in\b/.test(text) || operator === 'notin' || operator === 'not_in')
  if (!hasNotInGuard) return
  const guardedSymbol = symbolName(node?.left)
  for (const sourceSymbol of facts.taintedSymbols.keys()) {
    if (guardedSymbol && guardedSymbol !== sourceSymbol) continue
    if (!guardedSymbol && !new RegExp(`\\b${sourceSymbol}\\b`).test(text)) continue
    facts.killGuards.push({
      symbol: sourceSymbol,
      accessPath: sourceSymbol,
      riskKind: 'SQL_STRUCTURE',
      sourceFile: node?.loc?.sourcefile,
      sourceLine: lineOf(node),
      evidence: text,
    })
  }
}

function evaluatePythonSink(node: any, rule: any): CtpcDecision {
  if (!enabled()) {
    return { enabled: false, matched: false, action: 'none', reason: 'ctpc disabled' }
  }
  const facts = factsFor(node?.loc?.sourcefile)
  const call = callExpressionParts(pretty(node))
  const currentSinkRules = rulesForCurrentSink(node, rule)
  // A CTPC sink contract with evidence is scoped to that exact callsite.
  // Do not let the same fsig elsewhere in the project consume or suppress
  // facts for the frozen final Sink.
  const matchingSinkContracts = genericPropagationRules('sink').filter((item: any) => {
    const callee = item.pattern?.callee
    return !callee || calleeMatches(call?.callee || '', callee) || calleeMatches(String(rule?.fsig || ''), callee)
  })
  if (matchingSinkContracts.length > 0 && currentSinkRules.length === 0) {
    return { enabled: true, matched: false, action: 'none', reason: 'ctpc sink evidence does not match this callsite' }
  }
  const virtualBoundaryRule = currentSinkRules.find((item: any) => item.pattern?.virtual_final_sink)
  const configuredArg = rule?.args?.[0]
  const argIndex = Number(configuredArg ?? 0)
  const receiver = call?.callee?.includes('.') ? call.callee.split('.').slice(0, -1).join('.') : ''
  const namedSinkArg = typeof configuredArg === 'string' && configuredArg !== 'receiver' && configuredArg !== 'this'
    ? callArgsByName(pretty(node))[configuredArg]
    : undefined
  const receiverContract = currentSinkRules.some((item: any) => item.pattern?.kind === 'receiver_sink_argument')
  const sinkArgText = configuredArg === 'receiver' || configuredArg === 'this' || receiverContract
    ? receiver
    : namedSinkArg || call?.args?.[Number.isFinite(argIndex) ? argIndex : 0] || call?.args?.[0] || ''
  const kwargsSinkRule = currentSinkRules.find((item: any) => item.pattern?.kind === 'kwargs_sink_argument')
  const keywordSinkRule = currentSinkRules.find((item: any) => item.pattern?.kind === 'keyword_sink_argument')
  const kwargsFact = kwargsSinkRule
    ? sourceFactForKwarg(facts, sinkArgText, String(kwargsSinkRule.pattern?.mapping_key || ''), String(kwargsSinkRule.pattern?.mapping_variable || ''))
    : undefined
  const keywordSinkFact = keywordSinkRule
    ? sourceFactForExpression(facts, String(keywordSinkRule.from?.expr || '')) || sourceOriginFactFromStaticPath(keywordSinkRule)
    : undefined
  const staticSinkRule = currentSinkRules.find((item: any) => item.pattern?.kind === 'static_evidence_transfer')
  const staticSinkFact = staticSinkRule
    ? sourceFactForExpression(facts, String(staticSinkRule.pattern?.source_symbol || staticSinkRule.from?.expr || ''))
      || sourceOriginFactFromStaticPath(staticSinkRule)
    : undefined
  const sinkArgRiskFact = kwargsSinkRule
    ? (sourceFactHasValidOrigin(kwargsFact, node) ? kwargsFact : undefined)
    : keywordSinkRule
      ? sourceFactHasValidOrigin(keywordSinkFact, node) ? keywordSinkFact : undefined
      : staticSinkRule
        ? sourceFactHasValidOrigin(staticSinkFact, node) ? staticSinkFact : undefined
        : sourceOriginFactForSink(facts, sinkArgText, node)
  let decision: CtpcDecision
  if (facts.killGuards.length > 0) {
    decision = {
      enabled: true,
      matched: true,
      action: 'suppress',
      reason: 'ctpc kill condition matched',
      sourceLine: facts.killGuards[0].sourceLine,
    }
  } else if (sinkArgRiskFact) {
    const finalSink = currentSinkRules.find((item: any) => item.pattern?.virtual_final_sink)?.pattern?.virtual_final_sink
      || currentSinkRules.find((item: any) => item.to?.expr)?.to?.expr
      || rule?.fsig
    decision = {
      enabled: true,
      matched: true,
      action: 'force',
      reason: `ctpc access-path propagation reached ${sinkArgRiskFact.riskKind || 'risk'} value ${sinkArgRiskFact.symbol}`,
      sourceFile: sinkArgRiskFact.sourceFile,
      sourceLine: sinkArgRiskFact.sourceLine,
      sourceSymbol: sinkArgRiskFact.symbol,
      finalSink,
      sinkAttribute: finalSink && finalSink !== rule?.fsig ? `LAPIS CTPC virtual sink: ${finalSink}` : undefined,
    }
  } else {
    decision = {
      enabled: true,
      matched: globalFactValues('taintedDictKeys').length > 0 || globalFactValues('taintedSymbols').length > 0,
      action: 'suppress',
      reason: kwargsSinkRule
        ? `ctpc kwargs mapping fact did not validate at sink: mapping=${kwargsSinkRule.pattern?.mapping_variable || sinkArgText}, key=${kwargsSinkRule.pattern?.mapping_key || ''}, arg=${sinkArgText}, exact_fact=${!!kwargsFact}`
        : 'ctpc SQL-structure risk not supported by access-path facts',
    }
  }
  appendDiagnostics(decision, node, rule)
  return decision
}

function appendDiagnostics(decision: CtpcDecision, node: any, rule: any): void {
  if (!Config.reportDir) return
  try {
    fs.mkdirSync(Config.reportDir, { recursive: true })
    const facts = factsFor(node?.loc?.sourcefile)
    const diagnostic = {
      file: node?.loc?.sourcefile,
      line: node?.loc?.start?.line,
      sink: rule?.fsig,
      action: decision.action,
      reason: decision.reason,
      facts: {
        taintedSymbols: Array.from(facts.taintedSymbols.values()),
        taintedDictKeys: Array.from(facts.taintedDictKeys.values()),
        preservedDictKeys: Array.from(facts.preservedDictKeys.values()),
        sqlStructureVars: Array.from(facts.sqlStructureVars.values()),
        genericFacts: Array.from(facts.genericFacts.values()),
        killGuards: facts.killGuards,
        global: {
          taintedSymbols: globalFactValues('taintedSymbols'),
          taintedDictKeys: globalFactValues('taintedDictKeys'),
          preservedDictKeys: globalFactValues('preservedDictKeys'),
          sqlStructureVars: globalFactValues('sqlStructureVars'),
          genericFacts: globalFactValues('genericFacts'),
        },
      },
    }
    fs.appendFileSync(
      path.join(Config.reportDir, 'lapis-ctpc-diagnostics.jsonl'),
      JSON.stringify(diagnostic) + '\n',
      'utf8'
    )
  } catch (error) {
    // Diagnostics must never affect analysis.
  }
}

module.exports = {
  buildTraceFactsForCcecBoundary,
  buildTraceFactsForSink,
  evaluatePythonSink,
  evaluatePythonVirtualFinalSinkBoundary,
  hasVirtualFinalSinkBoundary,
  hasStaticEvidenceTransferSinkBoundary,
  hasKeywordSinkArgumentBoundary,
  hasStaticPathVirtualBoundary,
  recordAssignment,
  recordBinaryOperation,
  recordFunctionCall,
  recordIdentifier,
  recordIfCondition,
  resetFacts,
}
