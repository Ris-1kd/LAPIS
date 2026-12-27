# LAPIS Full-CVE YASA Report

- Label: `post-ccec-ctpc`
- Case: `None`
- Status: `reported`
- Result: `finding`
- Return code: `0`
- Tool: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Tool`
- Source path: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/dataset`
- Entry binding: `not_applicable`
- Rule: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/normalized-rules/final-sink-only.json`
- CTPC: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/ctpc.llm.json`
- Report dir: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/runs/post-ccec-ctpc`

## Summary

- Findings: `2`
- Sources marked: `4`
- Sinks matched: `4`
- Entry points: `19`
- Files analyzed: `12`
- Lines analyzed: `2383`

## Trace Quality

- Trace status: `ctpc_fact_unverified`
- CCEC virtual sink: `False`
- CTPC fact trace: `True`
- FACT TRACE GAP: `False`
- Needs CTPC: `False`
- Needs trace review: `True`

## Contract Consumption

- CCEC status: `materialized_call_edge_consumed`
- CCEC candidate edges: `1`
- CCEC materialized matches: `1`
- CCEC verified distinct materialized edges: `1`
- CCEC checker matches: `4`
- Post-CCEC source+sink reached: `True`
- CTPC status: `fact_forced_finding`
- CTPC rules: `6`
- CTPC forced findings: `4`

## Interpretation

This is a full original-CVE run. A finding here is evidence that the enhanced analyzer connected the case entrypoint, interprocedural execution context, CTPC access-path facts, and final sink rule on the original dataset.

## Findings

```text
Finding 1
  sinkRule: op
  sinkAttribute: OperatorFuncNode invokes a schema-selected operator function
  primary: /home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/dataset/skops/io/_general.py:632:16
  Step 0: file:///skops/io/_persist.py:149:1
    node: LAPIS CTPC source-origin fact attrs reached the validated sink argument
    snippet:
      /home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/dataset/skops/io/_persist.py
        AffectedNodeName: LAPIS CTPC source-origin fact attrs reached the validated sink argument
        149:  SOURCE:      LAPIS CTPC source-origin fact attrs reached the validated sink argument
  Step 1: file:///skops/io/_persist.py:148:1
    node: LAPIS CTPC edge-source-assignment-call-result: The accepted runtime probe reports an assignment_call source with assignment_observed, call_return_identity_matches_assignment, and selected_identity_observed, and observes the selected identity at the configured sink argument. This edge models only the configured source call result entering schema.
    snippet:
      skops/io/_persist.py
        AffectedNodeName: LAPIS CTPC edge-source-assignment-call-result: The accepted runtime probe reports an assignment_call source with assignment_observed, call_return_identity_matches_assignment, and selected_identity_observed, and observes the selected identity at the configured sink argument. This edge models only the configured source call result entering schema.
        148:  Var Pass:      schema = json.loads(input_zip.read("schema.json"))
  Step 2: file:///skops/io/_persist.py:150:1
    node: LAPIS CTPC edge-load-schema-to-get-tree-state: The runtime identity path carries schema['attrs']['content'][0]['content'] into get_tree's state parameter at the observed call.
    snippet:
      skops/io/_persist.py
        AffectedNodeName: LAPIS CTPC edge-load-schema-to-get-tree-state: The runtime identity path carries schema['attrs']['content'][0]['content'] into get_tree's state parameter at the observed call.
        150:  ARG PASS:      get_tree(schema, load_context, trusted=trusted)
  Step 3: file:///skops/io/_persist.py:152:1
    node: LAPIS CTPC edge-load-tree-to-construct-receiver: The accepted runtime stack and identity path bind the source-derived tree receiver to Node.construct's self at tree.construct().
    snippet:
      skops/io/_persist.py
        AffectedNodeName: LAPIS CTPC edge-load-tree-to-construct-receiver: The accepted runtime stack and identity path bind the source-derived tree receiver to Node.construct's self at tree.construct().
        152:  ARG PASS:      tree.construct()
  Step 4: file:///skops/io/_audit.py:165:1
    node: LAPIS CTPC edge-construct-self-to-inner-construct: The runtime stack shows Node.construct invoking self._construct() and reaching OperatorFuncNode._construct with the same selected identity under self.children['attrs'].children['content'][0].content.
    snippet:
      skops/io/_audit.py
        AffectedNodeName: LAPIS CTPC edge-construct-self-to-inner-construct: The runtime stack shows Node.construct invoking self._construct() and reaching OperatorFuncNode._construct with the same selected identity under self.children['attrs'].children['content'][0].content.
        165:  ARG PASS:      self._construct()
  Step 5: file:///skops/io/_audit.py:368:1
    node: LAPIS CTPC edge-get-tree-state-to-loaded-tree: The runtime path shows the selected identity under state['attrs']['content'][0]['content'] and then under loaded_tree.children['attrs'].children['content'][0].content after node construction.
    snippet:
      skops/io/_audit.py
        AffectedNodeName: LAPIS CTPC edge-get-tree-state-to-loaded-tree: The runtime path shows the selected identity under state['attrs']['content'][0]['content'] and then under loaded_tree.children['attrs'].children['content'][0].content after node construction.
        368:  Var Pass:      loaded_tree = node_cls(state, load_context, trusted=trusted)
  Step 6: file:///skops/io/_general.py:631:1
    node: LAPIS CTPC edge-operator-attrs-construct-to-attrs: The runtime identity path shows the selected identity under self.children['attrs'].children['content'][0].content and then at attrs[0] after constructing the attrs child.
    snippet:
      skops/io/_general.py
        AffectedNodeName: LAPIS CTPC edge-operator-attrs-construct-to-attrs: The runtime identity path shows the selected identity under self.children['attrs'].children['content'][0].content and then at attrs[0] after constructing the attrs child.
        631:  Var Pass:      attrs = self.children["attrs"].construct()
  Step 7: file:///skops/io/_general.py:632:16
    node: op
    snippet:
       /skops/io/_general.py
        AffectedNodeName: op
        632: SINK:          return op(*attrs)
```

## Ordered Source-To-Sink Chain

```text
Step 0: SOURCE skops/io/_persist.py:148  schema = json.loads(input_zip.read("schema.json")) [case.source]
Step 1: ARG PASS skops/io/_general.py:629  def _construct(self): [ccec-1]
Step 2: CTPC method_argument_propagation skops/io/_persist.py:150  tree = get_tree(schema, load_context, trusted=trusted) [edge-load-schema-to-get-tree-state]
Step 3: CTPC receiver_argument_propagation skops/io/_persist.py:152  instance = tree.construct() [edge-load-tree-to-construct-receiver]
Step 4: CTPC direct_assignment skops/io/_audit.py:368  loaded_tree = node_cls(state, load_context, trusted=trusted) [edge-get-tree-state-to-loaded-tree]
Step 5: CCEC CALL EDGE skops/io/_audit.py:165  self._constructed = self._construct() [ccec-1]
Step 6: CTPC VAR PASS skops/io/_general.py:630  op = getattr(operator, self.class_name) [ctpc-intra-function-scan]
Step 7: CTPC direct_assignment skops/io/_general.py:631  attrs = self.children["attrs"].construct() [edge-operator-attrs-construct-to-attrs]
Step 8: SINK skops/io/_general.py:632  return op(*attrs) [case.sink]
```

## Reconstructed CCEC Chain

```text
source: skops/io/_persist.py:148  schema = json.loads(input_zip.read("schema.json"))
CCEC edge 1: ccec-1
  from: skops.io._audit.Node.construct
  at: skops/io/_audit.py:165:construct:self._construct()
  to: skops.io._general._construct#line_629
  calleeKind: real_function
  evidence: skops/io/_audit.py:165  self._construct()  [ast_callsite]
  evidence: skops/io/_general.py:629  def _construct(self):  [baseline_diagnostic]
  effect: add_call_edge skops.io._audit.Node.construct -> skops.io._general._construct#line_629 at self._construct()
sink: skops/io/_general.py:632  return op(*attrs)
```
