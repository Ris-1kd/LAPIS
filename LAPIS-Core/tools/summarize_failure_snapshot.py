"""Write a case-level evidence snapshot without changing experiment artifacts."""
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / 'LAPIS-Experiments/reports'
OUT = ROOT / 'docs/experiment/four-category-failure-analysis-2026-12-16.md'
SUITES = {
    'propagation_gap': 'deepseek-propagation-32-v6-2026-12-15',
    'mixed_case': 'deepseek-first-100-blind-2026-12-14-v2',
    'no_gap_control': 'deepseek-no-gap-control-2026-12-14',
}


def read(path):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def link(path):
    return '[' + path.name + '](../../' + str(path.relative_to(ROOT)) + ')'


def main():
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    lines = ['# 四类检测逐例结果及失败原因快照', '',
             '生成时间：' + now + '。运行中批次会继续变化；重新运行本脚本刷新。', '',
             '说明：闭环失败项是框架检查结果，并非已经确认的根因；单例报告缺失时仅列批次记录。类别批次及版本不同，不能合并为统一准确率。', '']
    con = REPORTS / 'con-full-19-pr10-rerun-20261216'
    cases = sorted((ROOT / 'LAPIS-Experiments/benchmarks/connectivity_gap').glob('cve-*/manifest.json'))
    rows = []
    for manifest in cases:
        case = manifest.parent.name
        path = con / case / 'e2e/end_to_end_report.json'
        data = read(path)
        if data is None:
            rows.append((case, '未完成或报告缺失', None, '', path))
        else:
            r = data.get('inference_result') or {}
            rows.append((case, r.get('final_result', 'unknown'), r.get('closure_accepted'), ', '.join(r.get('closure_failures') or []), path))
    lines += ['## connectivity_gap：PR #10 进行中', '', '完成报告：%d/%d；闭环通过：%d；未通过：%d。' % (sum(r[2] is not None for r in rows), len(rows), sum(r[2] is True for r in rows), sum(r[2] is False for r in rows)), '', '| 案例 | 结果 | 闭环 | 失败检查项 | 证据 |', '|---|---|---|---|---|']
    for case, result, closure, failures, path in rows:
        lines.append('| %s | %s | %s | %s | %s |' % (case, result, '通过' if closure is True else '未通过' if closure is False else '未完成', failures or '—', link(path) if path.exists() else '—'))
    lines += ['', '### 已复核的失败：CVE-2026-24123 BentoML', '',
              'baseline 标记 source 2、入口 1，但匹配 sink 0；规则指定的 shutil.copy 在源码存在，匹配失败的具体原因尚未确认。CCEC 三轮结构验证均拒绝，0 次候选被实际应用；因此三分验证和修复后重分析均被跳过。三轮分别报告缺少 4、1、1 个路径桥接位置，第二轮涉及 secret.py:243，第三轮涉及 models.py:350。多个候选目标同名 create 且分布于不同模块，可能存在调用目标关联过宽，需结合真实调用链验证，不能直接认定误杀。',
              '', '证据：' + link(con / 'cve-2026-24123-bentoml/e2e/runs/baseline/scan_summary.json') + '；' + link(con / 'cve-2026-24123-bentoml/e2e/ccec/feedback_chain.json') + '。', '']
    for category, suite in SUITES.items():
        base = REPORTS / suite
        report = read(base / 'benchmark_suite_report.json') or {}
        records = [r for r in report.get('cases', []) if r.get('category') == category]
        failures = Counter()
        missing = 0
        rows = []
        for r in records:
            path = base / 'reports' / r['case_id'] / 'end_to_end_report.json'
            detail = read(path)
            result = (detail or {}).get('inference_result') or {}
            checks = result.get('closure_failures') or []
            failures.update(checks)
            if detail is None:
                missing += 1
            rows.append((r, result, checks, path, detail))
        lines += ['## ' + category + '：' + suite, '',
                  '案例 %d；闭环通过 %d；单例详细报告缺失 %d。' % (len(records), sum(r.get('closure_accepted') is True for r in records), missing), '',
                  '闭环失败检查项（可重叠，不代表独立根因）：' + ('；'.join('%s %d' % x for x in failures.most_common()) or '无可用记录') + '。', '',
                  '| 案例 | baseline | 最终结果 | 闭环 | 诊断 | 失败检查项 / 证据 |', '|---|---|---|---|---|---|']
        for r, result, checks, path, detail in rows:
            evidence = (', '.join(checks) or '—') + ('；' + link(path) if detail is not None else '；单例报告缺失')
            closure = r.get('closure_accepted')
            lines.append('| %s | %s | %s | %s | %s | %s |' % (r['case_id'], r.get('baseline_result', '—'), r.get('final_result', '—'), '通过' if closure is True else '未通过' if closure is False else '未记录', result.get('predicted_gap_type', '未记录'), evidence))
        lines.append('')
    lines += ['## 解释边界', '', 'final_finding 表示未得到框架要求的最终 finding；trace_validation_accepted 表示路径验证未接受或未执行；LLM-B 独立评审的拒绝、未知和错误需要回看逐边正反例及源码证据。旧报告中的 three_way 字段只用于历史兼容。no_gap_control 是对照组，不应把无 finding 自动等同真实漏洞漏报。报告不足的案例保留未知，不推断指针分析或模型缺陷。', '', '历史 propagation 独立评估 2/30 完整匹配，但 source/sink 端点作为提示输入，不代表端点独立发现或所有中间链路正确。']
    OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(OUT)


if __name__ == '__main__':
    main()
