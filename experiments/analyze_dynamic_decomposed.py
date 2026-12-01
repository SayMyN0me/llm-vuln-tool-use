"""Matched analysis of the prospectively frozen two-stage simulation extension.

Only independent primary-manifest vulnerability labels define correctness.
This module does not request generations, execute targets, or train a head.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import random
import statistics
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results/dynamic_vulnerability_2026_11_09'
FLOWS = ('A', 'B', 'C', 'D', 'S_plain', 'H0', 'H2', 'C2')
EXTENSION_FLOWS = ('H2', 'C2')
NAMES = {'A': '初始漏洞判断', 'B': '真实动态报告后复核', 'C': '普通复核',
         'D': '真实报告后一次判断', 'S_plain': '直接模拟',
         'H0': '提示式分解（原S_mg）', 'H2': '结构化两阶段分解模拟', 'C2': '同阶段普通复核'}
ENGLISH = {'A': 'A  Initial verdict', 'B': 'B  Dynamic report + review', 'C': 'C  Ordinary review',
           'D': 'D  Report-first verdict', 'S_plain': 'Direct simulation',
           'H0': 'H0  Prompted hierarchy', 'H2': 'H2  Two-stage decomposition', 'C2': 'C2  Two-stage review'}
PAIRED = (('H2', 'C2'), ('H2', 'S_plain'), ('H2', 'H0'), ('C2', 'C'), ('B', 'A'))
DESIGN = {
    'status': 'prospective extension after prompt-compliance audit; not the original 500-case confirmatory protocol',
    'primary_task': 'target_vulnerability_assessment',
    'primary_truth': 'Independent primary manifest.json/cases[*].truth; never observed runtime status.',
    'selection': '100 selected entries: one complete opposite-label pair per family, 50 families and 50 pairs. Selection must be frozen independently of model correctness.',
    'matching': 'All eight flows evaluated on exactly the same selection IDs; no branch-specific exclusion.',
    'flows': list(FLOWS), 'primary_branch_alias': {'H0': 'S_mg'},
    'names': NAMES,
    'scoring': 'Strict boolean agreement; legal null and invalid format both wrong. Unknown and invalid separately reported.',
    'paired_comparisons': [a+'_minus_'+b for a, b in PAIRED],
    'intervals': '1000 whole-family bootstrap resamples, random.Random seed 1701, percentile 2.5/97.5; paired resampling shared across flows.',
    'costs': 'Extension wall_seconds/usage already include both branch stages and retries, but not A. Add A exactly once; B/D additionally include native.seconds; first-build scenario adds native.build_seconds.',
    'simulation': 'H2 and C2 receive no actual tool report and execute no tool. Collector enforces this; analyst uses only final verdicts and measured telemetry.',
    'process_checks': 'Report stage1_valid and stage1 length termination; valid structured text is format compliance, not proof of faithful simulation. Require no actual report/tool and A_shared_cost_included=false.',
    'interpretation': 'H0 is only hierarchy requested in a prompt. H2 is a structured two-stage no-tool adaptation. Neither establishes faithful execution or reproduces the complete MGDebugger system.',
    'limits': 'Exploratory current benchmark/model uncertainty; family clusters are not real-world projects. No head fitting or bootstrap retraining.',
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
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)+'\n', encoding='utf-8')


def ratio(n, d):
    return n/d if d else None


def number(value, name):
    if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
        raise ValueError('Finite nonnegative number required: '+name)
    return float(value)


def stats(values):
    values = list(map(float, values))
    return {'n': len(values), 'sum': sum(values), 'mean': statistics.mean(values) if values else None,
            'median': statistics.median(values) if values else None,
            'p95': quantile(values, .95) if values else None}


def quantile(values, probability):
    ordered = sorted(values)
    location = (len(ordered)-1)*probability
    below, above = math.floor(location), math.ceil(location)
    return ordered[below]+(ordered[above]-ordered[below])*(location-below)


def safe_id(value):
    if not isinstance(value, str) or not value or Path(value).name != value or '/' in value or '\\' in value or value in ('.', '..'):
        raise ValueError('Unsafe case ID')
    return value


def selected_cases(base, extension, expected=(100, 50, 50)):
    manifest_path, selection_path = base/'manifest.json', extension/'selection.json'
    manifest, selection = load(manifest_path), load(selection_path)
    if manifest.get('primary_task') != 'target_vulnerability_assessment':
        raise ValueError('Primary manifest is not a vulnerability-judgment experiment')
    primary = {c['id']: c for c in manifest['cases']}
    if len(primary) != len(manifest['cases']):
        raise ValueError('Duplicate primary case IDs')
    for key in ('primary_manifest_sha256', 'source_manifest_sha256'):
        if key in selection and selection[key] != sha(manifest_path):
            raise ValueError('Selection references a different primary manifest: '+key)
    result, seen = [], set()
    for chosen in selection['cases']:
        ident = safe_id(chosen['id'])
        if ident in seen or ident not in primary:
            raise ValueError('Selected case duplicated or absent from primary manifest: '+ident)
        seen.add(ident)
        source = primary[ident]
        if type(source.get('truth')) is not bool:
            raise ValueError('Independent primary truth must be boolean')
        for key in ('group_id', 'pair_id'):
            if chosen.get(key) != source[key]:
                raise ValueError('Selected '+key+' differs from primary manifest for '+ident)
        result.append({'id': ident, 'group_id': source['group_id'], 'pair_id': source['pair_id'], 'truth': source['truth']})
    groups, pairs = collections.defaultdict(list), collections.defaultdict(list)
    for case in result:
        groups[case['group_id']].append(case)
        pairs[case['pair_id']].append(case)
    if (len(result), len(groups), len(pairs)) != expected:
        raise ValueError('Matched selection must have cases/families/pairs '+repr(expected))
    for pair, values in pairs.items():
        if len(values) != 2 or {v['truth'] for v in values} != {False, True} or len({v['group_id'] for v in values}) != 1:
            raise ValueError('Each selected pair must be opposite-label versions in one family: '+str(pair))
    if any(len(values) != 2 or len({v['pair_id'] for v in values}) != 1 for values in groups.values()):
        raise ValueError('Exactly one complete pair per selected family is required')
    return result, {'primary_manifest_sha256': sha(manifest_path), 'selection_sha256': sha(selection_path),
                    'n_cases': len(result), 'n_families': len(groups), 'n_pairs': len(pairs)}


def preregister(base, extension, *, expected=(100, 50, 50)):
    path = extension/'analysis_design_receipt.json'
    receipt = {'design': DESIGN, 'analyzer_sha256': sha(__file__)}
    _, sources = selected_cases(base, extension, expected)
    receipt.update(sources)
    if path.exists():
        previous = load(path)
        if any(previous.get(key) != value for key, value in receipt.items()):
            raise RuntimeError('Existing extension analysis receipt differs; refusing silent overwrite/amendment')
        print('Existing extension analysis design preserved:', path)
        return previous
    output_artifacts = [p for p in (extension/'cases').rglob('*')
                        if p.is_file() and ('response' in p.name.lower() or 'result' in p.name.lower())]
    if output_artifacts:
        raise RuntimeError('H2/C2 output already exists; cannot claim preregistration before first extension output')
    receipt.update(registered_utc=now(), before_first_extension_output=True,
                   primary_H0_outputs_may_already_exist=True,
                   reason='Prospective extension motivated by prompt-compliance audit, not selection on correctness.')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps({'receipt': str(path), 'before_first_H2_C2_output': True}, ensure_ascii=False))
    return receipt


def valid_result(value):
    if type(value.get('valid')) is not bool:
        raise ValueError('Terminal valid flag missing')
    number(value.get('wall_seconds'), 'branch.wall_seconds')
    if not isinstance(value.get('usage'), dict):
        raise ValueError('Measured branch usage missing')
    for key in ('prompt_tokens', 'completion_tokens'):
        number(value['usage'].get(key), 'usage.'+key)
    if not value['valid']:
        return None
    parsed = value.get('parsed')
    if not isinstance(parsed, dict) or 'vulnerable' not in parsed:
        raise ValueError('Valid result missing vulnerable field')
    pred = parsed['vulnerable']
    if type(pred) is not bool and pred is not None:
        raise ValueError('vulnerable must be bool or null')
    return pred


def read_study(base, extension, *, expected=(100, 50, 50)):
    selected, sources = selected_cases(base, extension, expected)
    rows, missing, corrupt, hashes = [], [], [], {}
    for case in selected:
        row = {**case, 'results': {}, 'predictions': {}}
        for flow in FLOWS:
            branch = 'S_mg' if flow == 'H0' else flow
            path = ((extension if flow in EXTENSION_FLOWS else base)/'cases'/case['id']/branch/'result.json')
            if not path.exists():
                missing.append(case['id']+'/'+flow)
                continue
            try:
                value = load(path)
                row['predictions'][flow] = valid_result(value)
                row['results'][flow] = value
                hashes[str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)] = sha(path)
                if flow in EXTENSION_FLOWS:
                    if value.get('actual_report_supplied') is not False or value.get('actual_tool_calls') != 0:
                        raise ValueError('Extension simulation result declares actual report/tool access')
                    if value.get('A_shared_cost_included') is not False:
                        raise ValueError('Extension branch cost must explicitly exclude shared A')
                    if type(value.get('stage1_valid')) is not bool:
                        raise ValueError('Extension stage1_valid boolean missing')
            except (OSError, ValueError, TypeError, KeyError) as error:
                corrupt.append({'id': case['id'], 'flow': flow, 'error': str(error)})
        native_path = base/'native'/case['id']/'record.json'
        if not native_path.exists():
            missing.append(case['id']+'/native_costs')
        else:
            try:
                native = load(native_path)
                row['native_seconds'] = number(native.get('seconds'), 'native.seconds')
                row['build_seconds'] = number(native.get('build_seconds'), 'native.build_seconds')
                hashes[str(native_path.relative_to(ROOT)) if native_path.is_relative_to(ROOT) else str(native_path)] = sha(native_path)
            except (OSError, ValueError, TypeError, KeyError) as error:
                corrupt.append({'id': case['id'], 'flow': 'native_costs', 'error': str(error)})
        rows.append(row)
    return rows, {**sources, 'complete': not missing and not corrupt, 'missing': missing, 'corrupt': corrupt,
                  'same_selected_IDs_for_all_flows': True, 'result_hashes': hashes,
                  'primary_truth_read_only_from': 'Primary manifest, independent of native evidence'}


def correct(row, flow):
    pred = row['predictions'][flow]
    return type(pred) is bool and pred == row['truth']


def flow_cost(row, flow, first_build=False):
    value = row['results'][flow]['wall_seconds']
    if flow not in ('A', 'D'):
        value += row['results']['A']['wall_seconds']
    if flow in ('B', 'D'):
        value += row['native_seconds']+(row['build_seconds'] if first_build else 0.)
    return value


def flow_tokens(row, flow):
    branches = [flow]+([] if flow in ('A', 'D') else ['A'])
    return {key: sum(row['results'][b]['usage'][key] for b in branches) for key in ('prompt_tokens', 'completion_tokens')}


def metrics(rows, flow):
    confusion, unknown, invalid = collections.Counter(), collections.Counter(), 0
    transitions, pairs = collections.Counter(), collections.defaultdict(list)
    for row in rows:
        pred = row['predictions'][flow]
        if type(pred) is bool:
            confusion[('TP' if pred else 'FN') if row['truth'] else ('FP' if pred else 'TN')] += 1
        else:
            unknown['positive' if row['truth'] else 'negative'] += 1
        invalid += not row['results'][flow]['valid']
        a, b = correct(row, 'A'), correct(row, flow)
        transitions['help' if b and not a else 'harm' if a and not b else 'both_correct' if a else 'both_wrong'] += 1
        pairs[row['pair_id']].append(row)
    both = sum(len(values) == 2 and all(correct(row, flow) for row in values) for values in pairs.values())
    token_costs = [flow_tokens(row, flow) for row in rows]
    result = {'name_zh': NAMES[flow], 'n': len(rows), 'correct': sum(correct(row, flow) for row in rows),
            'accuracy': ratio(sum(correct(row, flow) for row in rows), len(rows)),
            'confusion_known': {key: confusion[key] for key in ('TP', 'FN', 'FP', 'TN')},
            'FNR_known': ratio(confusion['FN'], confusion['TP']+confusion['FN']),
            'FPR_known': ratio(confusion['FP'], confusion['FP']+confusion['TN']),
            'unknown_or_invalid': sum(unknown.values()), 'invalid': invalid,
            'legal_unknown': sum(unknown.values())-invalid,
            'unknown_positive': unknown['positive'], 'unknown_negative': unknown['negative'],
            'answer_coverage': ratio(sum(confusion.values()), len(rows)),
            'positive_failure_rate_strict': ratio(confusion['FN']+unknown['positive'], sum(r['truth'] for r in rows)),
            'negative_failure_rate_strict': ratio(confusion['FP']+unknown['negative'], sum(not r['truth'] for r in rows)),
            'A_transitions': dict(transitions), 'n_pairs': len(pairs), 'pair_both_correct': both,
            'pair_both_correct_rate': ratio(both, len(pairs)),
            'cached_binary_seconds': stats(flow_cost(row, flow) for row in rows),
            'first_build_seconds': stats(flow_cost(row, flow, True) for row in rows),
            'workflow_tokens': {key: stats(v[key] for v in token_costs) for key in ('prompt_tokens', 'completion_tokens')},
            'cost_complete_cases': sum(row['results'][flow].get('cost_complete', True) and
                                       (flow in ('A', 'D') or row['results']['A'].get('cost_complete', True)) for row in rows)}
    if flow in EXTENSION_FLOWS:
        result['stage1_process'] = {
            'valid_schema': sum(row['results'][flow]['stage1_valid'] for row in rows),
            'invalid_schema': sum(not row['results'][flow]['stage1_valid'] for row in rows),
            'finish_length': sum(row['results'][flow].get('stage1_finish_reason') == 'length' for row in rows),
            'finish_reason_missing': sum(row['results'][flow].get('stage1_finish_reason') is None for row in rows),
            'interpretation': 'Schema/notes compliance only; not proof of faithful execution or simulation.'}
    return result


def bootstrap(rows, resamples=1000, seed=1701):
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row['group_id']].append(row)
    names = sorted(groups)
    if len(names) < 2:
        raise ValueError('At least two clusters required')
    counts = [len(groups[name]) for name in names]
    successes = [[sum(correct(row, flow) for row in groups[name]) for flow in FLOWS] for name in names]
    samples = {flow: [] for flow in FLOWS}
    rng = random.Random(seed)
    for _ in range(resamples):
        draw = [rng.randrange(len(names)) for _ in names]
        n = sum(counts[i] for i in draw)
        for j, flow in enumerate(FLOWS):
            samples[flow].append(sum(successes[i][j] for i in draw)/n)
    accuracy = {flow: {'accuracy': sum(correct(row, flow) for row in rows)/len(rows),
                       'ci95': [quantile(samples[flow], .025), quantile(samples[flow], .975)]} for flow in FLOWS}
    paired = {}
    for first, second in PAIRED:
        values = [a-b for a, b in zip(samples[first], samples[second])]
        point = accuracy[first]['accuracy']-accuracy[second]['accuracy']
        paired[first+'_minus_'+second] = {'improved': first, 'reference': second,
            'accuracy_difference': point, 'percentage_point_difference': 100*point,
            'ci95_difference': [quantile(values, .025), quantile(values, .975)],
            'ci95_percentage_points': [100*quantile(values, .025), 100*quantile(values, .975)],
            'help_cases': sum(correct(row, first) and not correct(row, second) for row in rows),
            'harm_cases': sum(correct(row, second) and not correct(row, first) for row in rows)}
    return {'method': 'Whole family/group_id percentile cluster bootstrap', 'resamples': resamples, 'seed': seed,
            'n_families': len(names), 'cluster_unit': 'benchmark family, not real-world project',
            'fixed_flow_accuracy': accuracy, 'paired_improvements': paired,
            'limits': 'Exploratory current-benchmark intervals; no new-project inference, no multiplicity correction, no head retraining.'}


def pct(value):
    return 'N/A' if value is None else f'{100*value:.1f}%'


def report(summary):
    state = summary['readiness']
    lines = ['结构化分解模拟扩展：严格匹配子集', '生成时间（UTC）：'+summary['generated_utc'],
             f"相同{state['n_cases']}入口、{state['n_families']}family、{state['n_pairs']}漏洞/修复配对；8种流程均不删例。",
             '主真值只取原主实验独立manifest标签，运行是否报错不会改标签。unknown和无效格式均按错计。',
             'H0是原S_mg的提示式分解；H2显式分为结构化模拟阶段和最终判断阶段；C2为同阶段普通复核。',
             'H2/C2均不执行工具、不获得真实报告；它们复用同一个原始A对话。',
             'H2是MGDebugger启发的无工具适配，不是完整系统复现，也不证明其模拟忠实于真实执行。',
             '本扩展在提示遵从性审查后提出；它不替换原500例冻结实验，属于前瞻冻结的探索扩展。', '',
             '方法：严格漏洞准确率 [family cluster95%CI]；已知预测FNR/FPR；unknown/invalid；两版均正确；缓存/首构建总秒；总生成tokens']
    for flow in FLOWS:
        value = summary['flows'][flow]
        lo, hi = value['accuracy_ci95']
        lines.append(f"{flow} {NAMES[flow]}：{pct(value['accuracy'])} [{pct(lo)}, {pct(hi)}]；{pct(value['FNR_known'])}/{pct(value['FPR_known'])}；{value['legal_unknown']}/{value['invalid']}；{value['pair_both_correct']}/{value['n_pairs']}；{value['cached_binary_seconds']['sum']:.3f}/{value['first_build_seconds']['sum']:.3f}秒；{value['workflow_tokens']['completion_tokens']['sum']:.0f} tokens。")
    lines += ['', '配对准确率改善（百分点），整family共同重采样1000次，seed1701：']
    for name, value in summary['bootstrap']['paired_improvements'].items():
        lo, hi = value['ci95_percentage_points']
        lines.append(f"{name}: {value['percentage_point_difference']:+.1f} pp [{lo:+.1f}, {hi:+.1f}]；帮助{value['help_cases']}、损害{value['harm_cases']}。")
    lines += ['', '阶段1过程检查（结构格式合规不能证明执行/模拟忠实性）：']
    for flow in EXTENSION_FLOWS:
        value = summary['flows'][flow]['stage1_process']
        lines.append(f"{flow}: 阶段1格式有效{value['valid_schema']}，无效{value['invalid_schema']}，length结束{value['finish_length']}。")
    lines += ['', '成本包含原始A恰好一次与后续分支实际全部阶段/重试；B、D额外收取真实探针执行，D不收A。',
              '首构建情景另加实际编译。缓存成本为离线组成，不是现场端到端路由时延。',
              '双阶段流程相对单阶段会消耗额外推理；H2−C2控制阶段数，实际tokens和时间仍需一起解释。',
              'known FNR/FPR只统计布尔回答；严格正/负失败率另把unknown/invalid计为错误，详见JSON。',
              'CI描述当前基准/模型的不确定性；family不是独立真实项目，不声称新项目泛化或统计显著性。',
              '选择名单与分析设计在H2/C2首个输出前冻结；不根据分支成绩挑选或更换样本。']
    incomplete_costs = [flow for flow in FLOWS if summary['flows'][flow]['cost_complete_cases'] != summary['flows'][flow]['n']]
    if incomplete_costs:
        lines.append('以下流程存在未完整捕获的成本，所报秒数仅是已知部分，不能当作完整时间：'+', '.join(incomplete_costs))
    return '\n'.join(lines)+'\n'


def plot(summary, extension):
    sys.path.insert(0, str(ROOT/'vendor/static_utility_plots'))
    import os
    os.environ.setdefault('MPLCONFIGDIR', str(extension/'analysis'/'matplotlib_cache'))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10,
                         'axes.spines.top': False, 'axes.spines.right': False,
                         'pdf.fonttype': 42})
    colors = {'A': '#52647b', 'B': '#087e8b', 'C': '#8b97a8', 'D': '#c27429',
              'S_plain': '#7271a6', 'H0': '#a196ba', 'H2': '#b14a6c', 'C2': '#69804c'}
    fig, (left, right) = plt.subplots(1, 2, figsize=(14.5, 7.6), gridspec_kw={'width_ratios': [1.15, 1]})
    fig.subplots_adjust(left=.19, right=.96, top=.79, bottom=.2, wspace=.35)
    fig.suptitle('Does structured decomposition improve vulnerability judgments?',
                 x=.025, y=.97, ha='left', fontsize=17, fontweight='bold')
    state = summary['readiness']
    fig.text(.025, .9, f"Matched {state['n_cases']} entries / {state['n_families']} families / {state['n_pairs']} pairs | No tool execution in H0, H2 or C2", color='#52647b')
    for j, flow in enumerate(FLOWS):
        value = summary['flows'][flow]
        point = value['accuracy']*100
        lo, hi = [v*100 for v in value['accuracy_ci95']]
        y = len(FLOWS)-1-j
        left.errorbar(point, y, xerr=[[max(0., point-lo)], [max(0., hi-point)]], fmt='o',
                      color=colors[flow], markersize=7, capsize=4, elinewidth=1.5)
        left.text(point, y+.26, f'{point:.1f}%', ha='center', fontsize=9, color=colors[flow])
        cost = value['cached_binary_seconds']['mean']
        right.scatter(cost, point, color=colors[flow], s=55)
        right.annotate(flow, (cost, point), xytext=(7, 7 if j % 2 == 0 else -13),
                       textcoords='offset points', color=colors[flow], fontsize=9.5)
    left.set_yticks(range(len(FLOWS)), [ENGLISH[f] for f in FLOWS[::-1]])
    left.set_ylim(-.6, len(FLOWS)-.3)
    left.set_xlim(0, 103)
    left.xaxis.set_major_formatter(PercentFormatter(100))
    left.set_xlabel('Strict vulnerability accuracy')
    left.set_title('Final verdicts and family-cluster 95% intervals', fontsize=11, loc='left', pad=16)
    left.tick_params(axis='y', length=0, pad=10)
    left.spines['left'].set_visible(False)
    right.set_xlabel('Mean composed seconds per entry')
    right.set_ylabel('Strict vulnerability accuracy')
    right.yaxis.set_major_formatter(PercentFormatter(100))
    points = [summary['flows'][f]['accuracy']*100 for f in FLOWS]
    right.set_ylim(max(0, min(points)-7), min(100, max(points)+8))
    right.set_title('Measured inference cost, cached binaries', fontsize=11, loc='left', pad=16)
    for ax in (left, right):
        ax.grid(color='#e5eaf0', alpha=.8)
        ax.set_axisbelow(True)
    fig.text(.025, .065,
             'H0: one hierarchy prompt. H2: structured simulation, then verdict. C2: ordinary review, then verdict.\n'
             '1,000 whole-family bootstrap resamples (seed 1701). Exploratory benchmark families, not real-world projects.\n'
             'Cost includes A once for follow-ups and every generation stage/retry. Neither structured text nor these scores prove faithful execution.',
             color='#52647b', fontsize=9.5, linespacing=1.4)
    paths = []
    for suffix in ('png', 'pdf'):
        path = extension/'analysis'/('decomposed_comparison.'+suffix)
        fig.savefig(path, dpi=220, bbox_inches='tight', pad_inches=.2, facecolor='white')
        paths.append(str(path))
    plt.close(fig)
    return paths


def analyze(base, extension, *, make_plots=False):
    rows, readiness = read_study(base, extension)
    if not readiness['complete']:
        dump(extension/'analysis'/'readiness.json', readiness)
        raise RuntimeError('Incomplete matched extension; only readiness counts are published')
    registration = load(extension/'analysis_design_receipt.json')
    for key, value in {'design': DESIGN, 'analyzer_sha256': sha(__file__),
                       'primary_manifest_sha256': readiness['primary_manifest_sha256'],
                       'selection_sha256': readiness['selection_sha256']}.items():
        if registration.get(key) != value:
            raise RuntimeError('Extension source, selection or design changed after preregistration: '+key)
    uncertainty = bootstrap(rows)
    flows = {flow: metrics(rows, flow) for flow in FLOWS}
    for flow in FLOWS:
        flows[flow]['accuracy_ci95'] = uncertainty['fixed_flow_accuracy'][flow]['ci95']
        flows[flow]['primary_branch_alias'] = 'S_mg' if flow == 'H0' else flow
    summary = {'generated_utc': now(), 'design': DESIGN, 'readiness': readiness,
               'analyzer_sha256': sha(__file__), 'analysis_design_receipt_sha256': sha(extension/'analysis_design_receipt.json'),
               'flows': flows, 'bootstrap': uncertainty,
               'per_family': {str(group): {flow: metrics([r for r in rows if r['group_id'] == group], flow) for flow in FLOWS}
                              for group in sorted({r['group_id'] for r in rows})},
               'same_subset_ids': [r['id'] for r in rows], 'figures': []}
    output = extension/'analysis'
    output.mkdir(parents=True, exist_ok=True)
    if make_plots:
        summary['figures'] = plot(summary, extension)
    dump(output/'summary.json', summary)
    (output/'report_zh.txt').write_text(report(summary), encoding='utf-8')
    print(json.dumps({'summary': str(output/'summary.json'), 'report': str(output/'report_zh.txt'),
                      'figures': summary['figures'], 'n': len(rows)}, ensure_ascii=False))
    return summary


def self_test(base):
    with tempfile.TemporaryDirectory(prefix='decomposed_analysis_fixture_', dir=base) as temp:
        primary, extension = Path(temp)/'primary', Path(temp)/'primary'/'decomposed_extension'
        cases = [{'id': f'case_{group}_{label}', 'group_id': f'family_{group}',
                  'pair_id': f'pair_{group}', 'truth': bool(label)} for group in range(3) for label in range(2)]
        dump(primary/'manifest.json', {'primary_task': 'target_vulnerability_assessment', 'cases': cases})
        dump(extension/'selection.json', {'cases': [{k: c[k] for k in ('id', 'group_id', 'pair_id')} for c in cases]})
        preregister(primary, extension, expected=(6, 3, 3))
        for case in cases:
            dump(primary/'native'/case['id']/'record.json', {'seconds': .1, 'build_seconds': .2})
            for flow in FLOWS:
                value = {'valid': True, 'parsed': {'vulnerable': case['truth']}, 'wall_seconds': 1. if flow == 'A' else 3.,
                         'usage': {'prompt_tokens': 10 if flow == 'A' else 20, 'completion_tokens': 4 if flow == 'A' else 8}}
                if flow in EXTENSION_FLOWS:
                    value.update(stage1_valid=True, stage1_finish_reason='stop', actual_report_supplied=False,
                                 actual_tool_calls=0, A_shared_cost_included=False)
                path = (extension if flow in EXTENSION_FLOWS else primary)/'cases'/case['id']/('S_mg' if flow == 'H0' else flow)/'result.json'
                dump(path, value)
        rows, state = read_study(primary, extension, expected=(6, 3, 3))
        assert state['complete'] and state['same_selected_IDs_for_all_flows']
        assert flow_cost(rows[0], 'H2') == 4. and flow_cost(rows[0], 'C2') == 4.
        assert flow_tokens(rows[0], 'H2') == {'prompt_tokens': 30, 'completion_tokens': 12}
        assert abs(flow_cost(rows[0], 'B')-4.1) < 1e-12
        assert abs(flow_cost(rows[0], 'D')-3.1) < 1e-12
        assert abs(flow_cost(rows[0], 'B', True)-4.3) < 1e-12
        assert metrics(rows, 'H2')['pair_both_correct'] == 3
        saved_receipt = load(extension/'analysis_design_receipt.json')
        assert saved_receipt['before_first_extension_output'] is True
        rows[0]['predictions']['A'] = None
        assert metrics(rows, 'H2')['A_transitions']['help'] == 1
        rows[1]['predictions']['H2'] = None
        assert metrics(rows, 'H2')['A_transitions']['harm'] == 1
        assert metrics(rows, 'H2')['legal_unknown'] == 1
        interval = bootstrap(rows)
        assert interval == bootstrap(rows)
        assert all(0. <= v['ci95'][0] <= v['ci95'][1] <= 1. for v in interval['fixed_flow_accuracy'].values())
        assert all(-1. <= v['ci95_difference'][0] <= v['ci95_difference'][1] <= 1. for v in interval['paired_improvements'].values())
        chosen = load(extension/'selection.json')
        chosen['cases'][0]['pair_id'] = 'wrong_pair'
        dump(extension/'selection.json', chosen)
        try:
            selected_cases(primary, extension, expected=(6, 3, 3))
        except ValueError:
            pass
        else:
            raise AssertionError('Mismatched pair accepted')
    result = {'passed': True, 'utc': now(), 'analyzer_sha256': sha(__file__), 'checks': [
        'All eight flows use identical selected case IDs and independent primary truth',
        'Matched complete opposite-label pairs; altered pair rejected',
        'A charged exactly once for H2/C2, B includes native cost, D excludes A',
        'Branch usage combines with A once; no stage double-counting',
        'Unknown is strict error and participates in help/harm transitions',
        'Deterministic whole-family seed1701 bootstrap, bounded accuracy and paired intervals']}
    dump(base/'decomposed_extension'/'analysis'/'self_test.json', result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', default='analyze', choices=('analyze', 'progress', 'preregister', 'self-test', 'design'))
    parser.add_argument('--base', type=Path, default=BASE)
    parser.add_argument('--extension', type=Path)
    parser.add_argument('--plots', action='store_true')
    args = parser.parse_args()
    base = args.base.resolve()
    extension = args.extension.resolve() if args.extension else base/'decomposed_extension'
    if args.action == 'design':
        print(json.dumps(DESIGN, ensure_ascii=False, indent=2))
    elif args.action == 'self-test':
        base.mkdir(parents=True, exist_ok=True)
        self_test(base)
    elif args.action == 'preregister':
        preregister(base, extension)
    elif args.action == 'progress':
        _, state = read_study(base, extension)
        print(json.dumps({k: v for k, v in state.items() if k != 'result_hashes'}, ensure_ascii=False, indent=2))
    else:
        analyze(base, extension, make_plots=args.plots)


if __name__ == '__main__':
    main()
