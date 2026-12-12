/** Bounded representative diagnostics plus exact per-process event counts. */
const fs = require('fs')
const path = require('path')
const runs = new Map<string, Map<string, { count: number; samples: Set<string> }>>()

export function appendCcecDiagnostic(reportDir: string, filename: string, row: any): void {
  if (!reportDir) return
  try {
    let groups = runs.get(reportDir)
    if (!groups) { groups = new Map(); runs.set(reportDir, groups) }
    const key = JSON.stringify([filename, row.edge?.edge_id || '', !!row.matched, row.action || '', row.reason || ''])
    let group = groups.get(key)
    if (!group) { group = { count: 0, samples: new Set() }; groups.set(key, group) }
    group.count++
    const site = JSON.stringify([row.file, row.line, row.callsite, row.sink])
    if (group.samples.has(site) || group.samples.size >= 8) return
    group.samples.add(site)
    fs.mkdirSync(reportDir, { recursive: true })
    fs.appendFileSync(path.join(reportDir, filename), JSON.stringify(row) + '\n', 'utf8')
  } catch {
    // Diagnostics never change analysis results.
  }
}

export function flushCcecDiagnostics(): void {
  for (const [reportDir, groups] of runs) {
    try {
      if (!fs.existsSync(reportDir)) continue
      fs.writeFileSync(path.join(reportDir, `lapis-ccec-diagnostic-counts.${process.pid}.json`), JSON.stringify({
        sampleLimitPerGroup: 8,
        groups: Array.from(groups, ([key, value]) => ({ key: JSON.parse(key), occurrences: value.count, samples: value.samples.size })),
      }, null, 2))
    } catch {
      // A timeout may prevent this flush; sampled JSONL still remains usable.
    }
  }
}
process.on('exit', flushCcecDiagnostics)
