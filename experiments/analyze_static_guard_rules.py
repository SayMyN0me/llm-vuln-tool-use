"""Post-hoc fixed post-call guards, using audited existing results only.

No source, model, scanner, hidden-state extractor or learned head is executed.
These three rules were proposed after inspection of main baselines and are
hypothesis-generating controls, not confirmatory tests of a preregistered policy.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import collections
import csv
import hashlib
import html
import json
import math
import shutil
import statistics

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results/static_utility_main_2026_11_07'
POLICIES = ('A', 'B', 'D', 'G1', 'G2', 'G3')
LABELS = {'A': 'A：直接分析', 'B': 'B：总是二阶段工具复核', 'D': 'D：总是先报告再独立分析',
          'G1': 'G1：仅有效报告交给复核', 'G2': 'G2：仅有效且目标告警交给复核',
          'G3': 'G3：扫描后选一次 A 或 D'}
DEFINITIONS = {
    'G1': 'Always scan. If tool status != ok, retain A; otherwise select B.',
    'G2': 'Always scan. Select B only when status == ok and target-scope qualifying_count > 0; otherwise retain A.',
    'G3': 'Always scan. If status == ok and target-scope qualifying_count > 0, select the fresh code+report D response; otherwise select code-only A. Exactly one nominal model stage, not A then D.',
}


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False)+'\n', encoding='utf-8', newline='\n')


def boolean(value):
    if value in ('', 'None', 'null', None):
        return None
    if value in ('True', 'true', True):
        return True
    if value in ('False', 'false', False):
        return False
    raise ValueError('Not a Boolean CSV value: '+repr(value))


def ratio(n, d):
    return n/d if d else None


def percentile(values, p):
    ordered = sorted(values)
    position = (len(ordered)-1)*p
    low, high = math.floor(position), math.ceil(position)
    return ordered[low]+(ordered[high]-ordered[low])*(position-low)


def distribution(values):
    return {'n': len(values), 'sum': sum(values), 'mean': statistics.fmean(values) if values else None,
            'median': statistics.median(values) if values else None,
            'p95': percentile(values, .95) if values else None}


def choose(policy, tool_status, target_qualified_count):
    """Rule selector deliberately accepts no label, CWE, score or head result."""
    valid = tool_status == 'ok'
    positive = valid and target_qualified_count > 0
    if policy in ('A', 'B', 'D'):
        return policy
    if policy == 'G1':
        return 'B' if valid else 'A'
    if policy == 'G2':
        return 'B' if positive else 'A'
    if policy == 'G3':
        return 'D' if positive else 'A'
    raise ValueError(policy)


def correct(prediction, truth):
    return prediction is not None and prediction == truth


def cost(row, policy, branch):
    static_call = policy != 'A'
    initial_a = policy in ('A', 'B', 'G1', 'G2') or (policy == 'G3' and branch == 'A')
    review_b = branch == 'B'
    fresh_d = branch == 'D'
    parts = {'A_request_seconds': row['seconds']['A'] if initial_a else 0.0,
             'B_request_seconds': row['seconds']['B'] if review_b else 0.0,
             'D_request_seconds': row['seconds']['D'] if fresh_d else 0.0,
             'tool_process_seconds': row['tool_seconds'] if static_call else 0.0}
    return {**parts, 'composed_seconds': sum(parts.values()), 'static_call': static_call,
            'report_presented_to_model': branch in ('B', 'D'), 'second_review': review_b,
            'nominal_model_stages_not_retry_count': int(initial_a)+int(review_b)+int(fresh_d)}


def metric(rows, predictions):
    tp = tn = fp = fn = invalid_pos = invalid_neg = 0
    pair_members = collections.defaultdict(list)
    for row, pred in zip(rows, predictions):
        truth = row['truth']
        pair_members[row['pair_id']].append((truth, pred))
        if pred is None:
            invalid_pos += int(truth)
            invalid_neg += int(not truth)
        else:
            tp += int(truth and pred)
            tn += int(not truth and not pred)
            fp += int(not truth and pred)
            fn += int(truth and not pred)
    both = inverted = invalid_pairs = 0
    for pair in pair_members.values():
        if len(pair) != 2 or {t for t, _ in pair} != {False, True}:
            raise RuntimeError('Evaluation subset must contain whole vulnerable/fixed pairs')
        both += int(all(correct(p, t) for t, p in pair))
        inverted += int(all(p is not None and p != t for t, p in pair))
        invalid_pairs += int(any(p is None for _, p in pair))
    n, valid = len(rows), tp+tn+fp+fn
    return {'n': n, 'correct': tp+tn, 'accuracy': ratio(tp+tn, n),
            'valid': valid, 'invalid': n-valid, 'valid_only_accuracy': ratio(tp+tn, valid),
            'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn,
            'invalid_positive': invalid_pos, 'invalid_negative': invalid_neg,
            'FNR': ratio(fn+invalid_pos, tp+fn+invalid_pos),
            'FPR': ratio(fp+invalid_neg, tn+fp+invalid_neg),
            'FNR_valid_only': ratio(fn, tp+fn), 'FPR_valid_only': ratio(fp, tn+fp),
            'pair_n': len(pair_members), 'pair_both_correct': both,
            'pair_both_correct_rate': ratio(both, len(pair_members)),
            'pair_inverted': inverted, 'pair_with_invalid': invalid_pairs}


def inputs(base):
    summary_path, csv_path = base/'analysis/summary.json', base/'analysis/per_case.csv'
    audited = load(summary_path)
    if audited.get('complete') is not True or audited.get('integrity', {}).get('all_pass') is not True:
        raise RuntimeError('Complete, integrity-passing main analysis required')
    hashes = {'audited_main_summary': sha(summary_path), 'audited_per_case_csv': sha(csv_path)}
    with csv_path.open(encoding='utf-8-sig', newline='') as stream:
        csv_rows = list(csv.DictReader(stream))
    indexed = {(r['suite'], r['id']): r for r in csv_rows}
    if len(indexed) != len(csv_rows):
        raise RuntimeError('Duplicate audited CSV key')
    rows = []
    for suite in ('juliet', 'primevul'):
        path = base/f'manifest_{suite}.json'
        manifest = load(path)
        hashes['manifest_'+suite] = sha(path)
        for k, h in (('source_manifest', 'source_manifest_sha256'), ('tool_manifest', 'tool_manifest_sha256')):
            if sha(ROOT/manifest[k]) != manifest[h]:
                raise RuntimeError('Frozen source/tool manifest has changed: '+manifest[k])
        for unit in manifest['units']:
            original = indexed.pop((suite, unit['id']))
            truth = boolean(original['truth'])
            tool = unit['tool_record']
            if truth != unit['truth'] or original['pair_id'] != unit['pair_id'] or original['group_id'] != unit['group_id']:
                raise RuntimeError('Audited CSV and frozen unit metadata disagree: '+unit['id'])
            if original['tool_status'] != tool['status']:
                raise RuntimeError('Tool status mismatch: '+unit['id'])
            if suite == 'juliet':
                count = tool['case_qualified_count']
                if count != len(tool['qualified_case_diagnostics']):
                    raise RuntimeError('Juliet case-scoped finding count mismatch')
            else:
                count = tool['qualified_count']
                if count != len(tool['qualified_findings']):
                    raise RuntimeError('PrimeVul function finding count mismatch')
            if type(count) is not int or count < 0:
                raise RuntimeError('Nonnegative target-scope qualifying count required')
            predictions = {b: boolean(original[b+'_prediction']) for b in ('A', 'B', 'D')}
            for branch in predictions:
                if boolean(original[branch+'_correct']) != correct(predictions[branch], truth):
                    raise RuntimeError('Audited correctness column inconsistent: '+unit['id']+'/'+branch)
            seconds = {b: float(original[b+'_seconds']) for b in ('A', 'B', 'D')}
            if any(not math.isfinite(v) or v < 0 for v in seconds.values()):
                raise RuntimeError('Nonfinite/negative request cost')
            row = {'suite': suite, 'id': unit['id'], 'pair_id': unit['pair_id'], 'group_id': unit['group_id'],
                   'truth': truth, 'tool_status': tool['status'], 'target_qualified_count': count,
                   'tool_seconds': float(tool['seconds']), 'predictions': predictions, 'seconds': seconds}
            rows.append(row)
    if indexed:
        raise RuntimeError('Audited CSV contains units absent from frozen manifests')
    if sha(csv_path) != hashes['audited_per_case_csv']:
        raise RuntimeError('Audited CSV changed while reading')
    return rows, hashes


def evaluate(rows):
    result, per_view = {}, []
    for suite in ('juliet', 'primevul'):
        subset = [r for r in rows if r['suite'] == suite]
        predictions = {p: [] for p in POLICIES}
        costs = {p: [] for p in POLICIES}
        choices = collections.Counter()
        for row in subset:
            record = {k: row[k] for k in ('suite', 'id', 'pair_id', 'group_id', 'truth', 'tool_status', 'target_qualified_count', 'tool_seconds')}
            for policy in POLICIES:
                branch = choose(policy, row['tool_status'], row['target_qualified_count'])
                pred = row['predictions'][branch]
                components = cost(row, policy, branch)
                predictions[policy].append(pred)
                costs[policy].append(components)
                record.update({policy+'_selected_branch': branch, policy+'_prediction': pred,
                               policy+'_correct': correct(pred, row['truth']),
                               **{policy+'_'+k: v for k, v in components.items()}})
            per_view.append(record)
            choices['invalid' if row['tool_status'] != 'ok' else 'valid_target_positive' if row['target_qualified_count'] > 0 else 'valid_target_empty'] += 1
        policies = {}
        for policy in POLICIES:
            stage = costs[policy]
            policies[policy] = {
                'label': LABELS[policy], 'metrics': metric(subset, predictions[policy]),
                'static_tool_calls': sum(c['static_call'] for c in stage),
                'static_tool_call_rate': ratio(sum(c['static_call'] for c in stage), len(subset)),
                'report_presentations_to_model': sum(c['report_presented_to_model'] for c in stage),
                'report_presentation_rate': ratio(sum(c['report_presented_to_model'] for c in stage), len(subset)),
                'second_model_reviews': sum(c['second_review'] for c in stage),
                'second_model_review_rate': ratio(sum(c['second_review'] for c in stage), len(subset)),
                'nominal_model_stages_not_retry_count': sum(c['nominal_model_stages_not_retry_count'] for c in stage),
                'cost_components_seconds': {k: distribution([c[k] for c in stage]) for k in
                                           ('A_request_seconds', 'B_request_seconds', 'D_request_seconds', 'tool_process_seconds', 'composed_seconds')},
            }
        for policy in ('G1', 'G2', 'G3'):
            policies[policy]['paired_label_changes_from_A'] = {
                'help': sum(not correct(a, r['truth']) and correct(p, r['truth']) for r, a, p in zip(subset, predictions['A'], predictions[policy])),
                'harm': sum(correct(a, r['truth']) and not correct(p, r['truth']) for r, a, p in zip(subset, predictions['A'], predictions[policy])),
                'note': 'Dataset-label correctness changes, not independently confirmed security benefit/harm.'}
            policies[policy]['accuracy_difference_from_A'] = policies[policy]['metrics']['accuracy']-policies['A']['metrics']['accuracy']
            policies[policy]['accuracy_difference_from_B'] = policies[policy]['metrics']['accuracy']-policies['B']['metrics']['accuracy']
            if policies[policy]['static_tool_calls'] != len(subset):
                raise RuntimeError('Every guard must scan every instance')
        result[suite] = {'n': len(subset), 'n_pairs': len({r['pair_id'] for r in subset}),
                         'tool_signal_strata': dict(choices), 'policies': policies}
    return result, per_view


def pct(value):
    return 'N/A' if value is None else f'{value:.1%}'


def reports(summary):
    intro = [
        '三条规则是在检查主实验基线后追加的探索性诊断，registered_after_main_baseline_inspection=true。不是确认性检验，没有调阈值、选最佳规则或重跑模型。后续需在保留数据上验证。',
        'G1/G2/G3都扫描100%的实例；它们控制的是报告是否交给模型，以及是否增加第二轮模型复核。报告呈现比例不能称作工具调用比例。',
        'G1：分析状态不是ok就保留A；ok才选B。G2：只有ok且目标范围有合格告警才选B，否则A。G3：先扫描；只有有效目标告警才一次性选D，否则一次性选A，不先生成A再D。',
        'Juliet只用case文件的合格告警，排除公共support-only告警；PrimeVul用完整保留的官方函数提取片段内合格告警，这些片段不保证具有完整函数声明或项目依赖。规则不读取真实CWE、benchmark label、分类器输出或实际得分。',
    ]
    text = ['固定的后调用报告使用规则：探索性对照', '生成时间：'+summary['created_utc'], '', *intro, '']
    body = ['<h1>固定后调用规则：探索性对照</h1>']+['<p>'+html.escape(p)+'</p>' for p in intro]
    for suite, suite_result in summary['suites'].items():
        title = f'{suite}: {suite_result["n"]}实例、{suite_result["n_pairs"]}配对'
        strata = '工具信号分层：'+json.dumps(suite_result['tool_signal_strata'], ensure_ascii=False)
        text += [title, strata, '规则\t严格正确/总\tFNR\tFPR\t配对双对\t扫描率\t模型报告呈现率\t二轮复核率\t平均暖缓存组成秒']
        body += ['<h2>'+html.escape(title)+'</h2><p>'+html.escape(strata)+'</p>',
                 '<div class="table"><table><tr><th>规则</th><th>正确/总</th><th>FNR</th><th>FPR</th><th>配对双对</th><th>扫描率</th><th>报告呈现率</th><th>二轮复核率</th><th>平均组成秒</th></tr>']
        for policy in POLICIES:
            item, m = suite_result['policies'][policy], suite_result['policies'][policy]['metrics']
            values = [LABELS[policy], f'{m["correct"]}/{m["n"]} ({pct(m["accuracy"])})', pct(m['FNR']), pct(m['FPR']),
                      f'{m["pair_both_correct"]}/{m["pair_n"]}', pct(item['static_tool_call_rate']),
                      pct(item['report_presentation_rate']), pct(item['second_model_review_rate']),
                      f'{item["cost_components_seconds"]["composed_seconds"]["mean"]:.4f}']
            text.append('\t'.join(values))
            body.append('<tr>'+''.join('<td>'+html.escape(v)+'</td>' for v in values)+'</tr>')
        body.append('</table></div>')
        text += ['', '成本组成（均为全体实例的平均秒数）']
        body.append('<h3>全体实例平均成本组成</h3><ul>')
        for policy in POLICIES:
            c = suite_result['policies'][policy]['cost_components_seconds']
            note = (LABELS[policy]+f'：A {c["A_request_seconds"]["mean"]:.4f}，B {c["B_request_seconds"]["mean"]:.4f}，'
                    f'D {c["D_request_seconds"]["mean"]:.4f}，工具 {c["tool_process_seconds"]["mean"]:.4f}。')
            text.append(note)
            body.append('<li>'+html.escape(note)+'</li>')
        body.append('</ul>')
        text.append('')
    notes = [
        '这里重放已有A/B/D响应，不是现场执行新策略。研究采集阶段所有分支与扫描都已运行，不能说此次分析已实际省掉推理或工具调用。',
        '成本仅为暖缓存、双槽并行条件下实测请求时间和工具进程时间的逐例组成，不含加载、日志、调度、训练或报告生成，也不是端到端墙钟时间。',
        '主实验D在A之后运行，可复用源码前缀缓存。G3概念上只运行一次模型，重用此D时长会受预热偏差；本表不能证明冷启动或实际部署成本优势。独立冷缓存控制应单列，不能外推其子集到全体。',
        'valid仅表示按既定规则可解析/分析完成，不等于语义覆盖完整、告警正确或程序安全。空报告、失败报告均不能作为无漏洞证明。',
        '所有正确率与help/harm是benchmark标签的一致性。定性审计已指出可能存在报告命中另一问题、修复标签仍残留真实UB，以及二分类输出将unknown压成False等情形；不能把标签改善直接宣称为真实安全收益。',
        '这三条固定规则全部并列，不按本批成绩选赢家。它们提供更强的简单工作流对照，不能凭与弱融合B比较就断言预调用预测器有必要。',
        '两层数据独立报告；Juliet是合成入口视图，PrimeVul是完整保留的官方函数提取片段，不保证完整声明或项目依赖。结果不代表生产漏洞检测率。',
        '后调用guard先付工具成本，预调用预测器可能跳过工具；两者解决的问题与费用边界不同。这里的低报告呈现率不是低扫描率。',
    ]
    text += ['解释边界', *['- '+p for p in notes], '', '逐例可追溯：per_view.csv；机器汇总：summary.json；规则定义：design.json。']
    body.append('<h2>解释边界</h2><ul>'+''.join('<li>'+html.escape(p)+'</li>' for p in notes)+'</ul>')
    page = ('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>后调用guard探索分析</title><style>body{max-width:1280px;margin:32px auto;padding:0 24px;font:16px/1.6 system-ui,"Microsoft YaHei",sans-serif;color:#182436}h1{font-size:27px}h2{margin-top:30px}.table{overflow:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:9px;border-bottom:1px solid #dce2ea;vertical-align:top}th{background:#edf2f8;white-space:nowrap}p,li{max-width:1050px}</style><body>'+''.join(body)+'</body></html>')
    return '\n'.join(text)+'\n', page


def render_only(output):
    """Update prose without recalculating rules or altering source provenance."""
    summary_path = output/'summary.json'
    summary = load(summary_path)
    protected = [summary_path, output/'design.json']
    protected += [p for p in (output/'input_snapshots').glob('*') if p.is_file()]
    before = {str(p.relative_to(output)): sha(p) for p in protected}
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    history = output/'render_history'/stamp
    history.mkdir(parents=True, exist_ok=True)
    old_reports = {}
    for filename in ('report_zh.txt', 'report_zh.html'):
        p = output/filename
        if p.exists():
            old_reports[filename] = sha(p)
            shutil.copy2(p, history/filename)
    text, page = reports(summary)
    (output/'report_zh.txt').write_text(text, encoding='utf-8', newline='\n')
    (output/'report_zh.html').write_text(page, encoding='utf-8', newline='\n')
    after = {str(p.relative_to(output)): sha(p) for p in protected}
    if before != after:
        raise RuntimeError('Protected numerical/design/source snapshot changed during prose render')
    record = {'rendered_utc': now(), 'kind': 'terminology_only_no_recalculation',
              'scope_correction': 'PrimeVul is the complete preserved official function extraction fragment; complete declaration/project dependencies are not guaranteed.',
              'existing_summary_sha256': sha(summary_path),
              'original_calculation_script_sha256_retained_in_summary': summary['script_sha256'],
              'renderer_script_sha256': sha(Path(__file__)),
              'protected_artifact_hashes_unchanged': before,
              'old_report_hashes': old_reports,
              'new_report_hashes': {name: sha(output/name) for name in ('report_zh.txt', 'report_zh.html')},
              'rules_numbers_registration_time_and_input_snapshots_unchanged': True,
              'new_model_calls': 0, 'new_tool_scans': 0}
    dump(history/'render_metadata.json', record)
    dump(output/'render_metadata.json', record)
    print('Re-rendered terminology only; preserved summary, original design time and input snapshots:', output)


def self_test():
    for status, count, expected in [('ok', 0, ('B', 'A', 'A')), ('ok', 2, ('B', 'B', 'D')),
                                     ('context_incomplete', 2, ('A', 'A', 'A'))]:
        assert tuple(choose(p, status, count) for p in ('G1', 'G2', 'G3')) == expected
    row = {'seconds': {'A': 1, 'B': 2, 'D': 3}, 'tool_seconds': .2}
    for policy in ('G1', 'G2', 'G3'):
        for status in ('ok', 'analysis_error'):
            for count in (0, 2):
                branch = choose(policy, status, count)
                c = cost(row, policy, branch)
                assert c['static_call'] is True
                assert c['nominal_model_stages_not_retry_count'] == (2 if branch == 'B' else 1)
                if policy == 'G3':
                    assert c['second_review'] is False and c['B_request_seconds'] == 0
                    assert (c['A_request_seconds'] == 0) != (c['D_request_seconds'] == 0)
    print('PASS: synthetic software checks of fixed rules, 100% scans, one-stage G3 and cost composition; not research results.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, default=BASE)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--render-only', action='store_true', help='Re-render existing summary prose without recomputing numbers or replacing design/provenance.')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    base = args.base.resolve()
    output = (args.output or base/'post_call_guard_diagnostics').resolve()
    if args.render_only:
        render_only(output)
        return
    if (output/'summary.json').exists():
        raise RuntimeError('Exploratory report already exists; use --output to retain a separate rerun')
    audited = load(base/'analysis/summary.json')
    if audited.get('complete') is not True or audited.get('integrity', {}).get('all_pass') is not True:
        raise RuntimeError('Complete audited main baseline required')
    design_path = output/'design.json'
    if not design_path.exists():
        dump(design_path, {'registered_utc': now(), 'registered_after_main_baseline_inspection': True,
                           'confirmatory': False, 'kind': 'posthoc_hypothesis_generating_fixed_workflow_controls',
                           'rules': DEFINITIONS, 'report_order': list(POLICIES),
                           'permitted_rule_inputs': ['tool status', 'target-scope qualifying_count'],
                           'forbidden_rule_inputs': ['benchmark label', 'target CWE', 'model accuracy', 'learned head output'],
                           'threshold_tuning': False, 'winner_selection': False,
                           'new_model_or_tool_calls': 0, 'training_or_hidden_state_dependency': False,
                           'tool_call_rate_for_all_guards': 1.0})
    rows, hashes = inputs(base)
    suite_results, per_view = evaluate(rows)
    summary = {'complete': True, 'created_utc': now(), 'registered_after_main_baseline_inspection': True,
               'confirmatory': False, 'hypothesis_generating_only': True,
               'new_model_calls': 0, 'new_tool_scans': 0,
               'source_hashes': hashes, 'design_sha256': sha(design_path), 'script_sha256': sha(Path(__file__)),
               'rules': DEFINITIONS, 'report_order': list(POLICIES), 'suites': suite_results,
               'cost_scope': 'Warm-cache concurrent measured request-time replay, not live or cold-start end-to-end deployment. D received source-prefix warming in main run.',
               'correctness_scope': 'Agreement with benchmark labels; no new runtime verification or independent security adjudication.'}
    dump(output/'summary.json', summary)
    with (output/'per_view.csv').open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(per_view[0]))
        writer.writeheader()
        writer.writerows(per_view)
    text, page = reports(summary)
    (output/'report_zh.txt').write_text(text, encoding='utf-8', newline='\n')
    (output/'report_zh.html').write_text(page, encoding='utf-8', newline='\n')
    print('COMPLETE exploratory fixed post-call guards:', output)
    for suite, item in suite_results.items():
        print(suite, {p: {'correct': item['policies'][p]['metrics']['correct'],
                          'n': item['n'], 'scans': item['policies'][p]['static_tool_calls'],
                          'report_presentations': item['policies'][p]['report_presentations_to_model']}
                      for p in POLICIES})


if __name__ == '__main__':
    main()
