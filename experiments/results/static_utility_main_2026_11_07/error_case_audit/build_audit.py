"""Render a qualitative audit from frozen existing main-run evidence only."""
from pathlib import Path
from datetime import datetime, timezone
import collections
import difflib
import hashlib
import json

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'results/static_utility_main_2026_11_07'
OUT = Path(__file__).resolve().parent


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')


def main():
    evidence = load(OUT / 'evidence_private.json')
    selection = load(OUT / 'selection.json')
    manual = load(OUT / 'assessment_manual.json')
    full = load(BASE / 'analysis/summary.json')
    if not full['complete'] or set(manual['cases']) != {e['id'] for e in evidence}:
        raise RuntimeError('Complete main results and unchanged selected cases are required')
    prime = load(BASE / 'manifest_primevul.json')['units']
    cases = []
    for item in evidence:
        assessment = manual['cases'][item['id']]
        for branch in item['branches'].values():
            if sha((ROOT / branch['result_path']).read_bytes()) != branch['result_sha256']:
                raise RuntimeError('Original model result changed')
        for file in item['source_files']:
            if sha((ROOT / file['path']).read_bytes()) != file['sha256']:
                raise RuntimeError('Original model source changed')
        if sha((ROOT / item['tool_report_supplied_path']).read_bytes()) != item['tool_report_supplied_sha256']:
            raise RuntimeError('Report supplied to model changed')
        a, b = item['branches']['A']['parsed']['vulnerable'], item['branches']['B']['parsed']['vulnerable']
        effect = 'help' if a != item['truth'] and b == item['truth'] else 'harm' if a == item['truth'] and b != item['truth'] else 'neutral'
        if effect != assessment['observed_label_effect'] or effect != item['effect']:
            raise RuntimeError('Qualitative effect is inconsistent with actual boolean scoring')
        located = []
        for anchor in assessment['evidence']:
            file = next(f for f in item['source_files'] if f['name'] == anchor['file'])
            lines = (ROOT / file['path']).read_text(encoding='utf-8-sig').splitlines()
            hits = [{'line': i + 1, 'text': line} for i, line in enumerate(lines) if anchor['needle'] in line]
            if not hits:
                raise RuntimeError('Source evidence anchor missing: ' + item['id'] + ' / ' + repr(anchor['needle']))
            located.append({'file': file['path'], 'source_sha256': file['sha256'], 'matches': hits})
        pair_context = None
        if item['suite'] == 'primevul':
            pair = sorted([u for u in prime if u['pair_id'] == item['pair_id']], key=lambda u: not u['truth'])
            if len(pair) != 2 or {u['truth'] for u in pair} != {True, False}:
                raise RuntimeError('Expected one original vulnerability/fix pair')
            bodies, sources = [], []
            for unit in pair:
                metadata = unit['metadata']
                path = ROOT / 'data/realworld_utility_2026_11_07' / metadata['source_path']
                raw = path.read_bytes()
                if sha(raw) != metadata['raw_sha256']:
                    raise RuntimeError('Raw paired source changed')
                bodies.append(raw.decode('utf-8-sig'))
                sources.append({'unit_id': unit['id'], 'truth': unit['truth'],
                                'source_path': path.relative_to(ROOT).as_posix(),
                                'source_sha256': sha(raw), 'commit_url': metadata['commit_url']})
            diff = ''.join(difflib.unified_diff(bodies[0].splitlines(keepends=True), bodies[1].splitlines(keepends=True),
                                               fromfile='reference_vulnerable', tofile='reference_fixed', n=4))
            diff_path = OUT / 'paired_source_diffs' / (item['pair_id'] + '.patch')
            diff_path.parent.mkdir(parents=True, exist_ok=True)
            diff_path.write_text(diff, encoding='utf-8', newline='\n')
            pair_context = {'sources': sources, 'diff_path': diff_path.relative_to(ROOT).as_posix(),
                            'diff_sha256': sha(diff.encode()),
                            'scope': 'Existing benchmark pair diff, no program execution or external exploit validation.'}
        cases.append({
            'suite': item['suite'], 'id': item['id'], 'reference_truth': item['truth'],
            'pair_id': item['pair_id'], 'reference_cwe': item['metadata']['cwe'],
            'metric_level_effect': effect, 'report_category': item['report_category'],
            'source_files': item['source_files'], 'source_evidence': located,
            'tool_status': item['tool_status'], 'report_supplied_path': item['tool_report_supplied_path'],
            'report_supplied_sha256': item['tool_report_supplied_sha256'],
            'complete_report_text_supplied_to_model': item['tool_report_supplied_text'],
            'complete_boolean_confidence_explanations': item['branches'],
            'assessment': {k: v for k, v in assessment.items() if k != 'evidence'},
            'paired_source_context': pair_context,
            'internal_cognitive_mechanism_established': False,
            'reference_labels_changed': False,
        })
    paired = {}
    for suite, source in full['suites'].items():
        policies = {}
        for name in ('A', 'B', 'C', 'D'):
            p = source['policies'][name]
            metrics = p['pairs']
            policies[name] = {'label_correct': p['correct'], 'n_views': p['n'],
                              'both_correct_pairs': metrics['both_correct'],
                              'all_pairs': metrics['complete'], 'valid_pairs': metrics['valid'],
                              'inverted_pairs': metrics['inverted'],
                              'same_boolean_for_both_sides_valid_pairs': metrics['valid'] - metrics['both_correct'] - metrics['inverted']}
        paired[suite] = policies
    result = {
        'created_utc': datetime.now(timezone.utc).isoformat(), 'complete': True,
        'scope': 'Eight deliberately stratified qualitative cases, not a population estimate or new model experiment.',
        'selection': selection, 'method': manual['method'],
        'reference_labels_changed': False, 'main_scores_or_training_changed': False,
        'metric_level_help_harm_is_not_automatically_real_security_help_harm': True,
        'limits': [
            'All primary accuracy/FN/FP and help/harm scores remain benchmark-label agreement under the fixed model/prompt/tool greedy run.',
            'A correct binary label does not establish correct vulnerability localization or rationale; a disagreement with a fixed-side reference label does not prove a reported additional issue is false.',
            'Explanations and report citations are observed text only, not verified cognitive mechanisms or a causal attribution of improvement to real evidence.',
            'The eight cases are selected by utility and report-type strata before reading explanations, and cannot estimate what fraction of all errors have a given cause.',
            'The source and pair-context checks do not independently verify exploitability or that a repaired function has no other defects.',
        ],
        'low_confidence_unknown_cases': [c['id'] for c in cases if c['assessment']['low_confidence_unknown']],
        'paired_discrimination_full_dataset_descriptive': paired,
        'oracle_interpretation': {
            'juliet_A_B_oracle_correct': full['suites']['juliet']['hindsight_A_B']['hindsight_either_correct'],
            'primevul_A_B_oracle_correct': full['suites']['primevul']['hindsight_A_B']['hindsight_either_correct'],
            'mathematical_demonstration_not_an_experiment': 'For binary labels, constant-true and constant-false predictors each score 50% on balanced data, yet their hindsight oracle is 100% by definition. Large oracle disagreement headroom does not establish a pre-call learnable policy.',
            'learned_oracle_policy_claimed': False,
        },
        'cases': cases,
    }
    dump(OUT / 'audit_summary.json', result)
    text = [
        '静态工具效用正式实验：8例解释与源码审计', '',
        '本报告显著区分“按benchmark标签的help/harm”和真实目标漏洞收益。全部主标签、分数、输入及训练方法保持不变。',
        '选例：每suite两例help、两例harm，seed1701，按实际报告类型作有目的分层；选例冻结后才读逐例解释。不是总体错误原因比例估计。', '',
        '三个关键观察',
        '1. 正确布尔值可能依赖错误或未验证的漏洞理由：pngquant的help引用了与目标溢出补丁不同的告警；Juliet格式字符串案例的A虽为true，却把原因说成已有边界的fgetws；不能把标签正确当作定位正确。',
        '2. “无目标告警”与“分析失败”都不是安全证据。模型文本有时围绕support-only告警作答；但仅解释文本不足以证明注意力、锚定或确认偏差的心理因果。低置信度syntax-error案例必须单列，不能说它已确认安全。',
        '3. PrimeVul约50%整体正确率不意味着能分辨修复：A双对14/300，B12/300，D1/300；对应同一对给相同布尔值分别268、278、295对。整体分数主要可来自每对只答对一侧。', '',
        'Oracle边界：Juliet的A/B事后上限461/500，PrimeVul396/600。二元标签下，只要两路答案相反就必有一路正确。即使常量true/false两路也能有100%事后oracle，却没有部署时该选哪路的信息；不能据此宣称已存在可学路由器。', '',
        '选例逐项核对',
    ]
    for i, case in enumerate(cases, 1):
        a = case['assessment']
        text += [f'{i}. {case["suite"]}/{case["id"]} — metric {case["metric_level_effect"]}，参考标签={case["reference_truth"]}',
                 '提供报告类型：' + case['report_category'] + '；实际工具状态=' + case['tool_status'],
                 '报告使用：' + a['actual_report_use'], '源码核对：' + a['source_check'],
                 'A的范围/理由：' + a['A_scope_and_rationale'], 'C/D核对：' + a['C_D_check'],
                 '解释边界：' + a['limitations']]
        if a['low_confidence_unknown']:
            text.append('低置信度未知案例：B的false、confidence=0.2与“无法判断”解释同时保留；不事后重标为abstain，不称确认安全。')
        for branch, raw in case['complete_boolean_confidence_explanations'].items():
            p = raw['parsed']
            text += [f'{branch}: vulnerable={p["vulnerable"]}, confidence={p["confidence"]}, request_tool={p["request_tool"]}',
                     '完整解释：' + p['explanation'], '原始结果：' + raw['result_path'] + ' SHA256=' + raw['result_sha256']]
        text += ['源码位置：' + json.dumps(case['source_evidence'], ensure_ascii=False),
                 '实际提供报告：' + case['report_supplied_path'] + ' SHA256=' + case['report_supplied_sha256']]
        if case['paired_source_context']:
            text.append('参考漏洞/修复差异：' + case['paired_source_context']['diff_path'])
        text.append('')
    text += ['共同support边界：这4个Juliet选例的A解释都指向目标case，不支持据此把A的总体误报归因于shared support。B/D在若干例中反复讨论support-only告警；要量化其作用需要独立编码或干预，不能从这4例估计总体原因。', '',
             '完整实际报告、模型布尔值/置信度/解释、源码SHA与定位都在audit_summary.json及evidence_private.json；原始文件均未修改。']
    (OUT / 'report_zh.txt').write_text('\n'.join(text) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({'n_cases': len(cases), 'suite_effect_counts': dict(collections.Counter(c['suite'] + ':' + c['metric_level_effect'] for c in cases)),
                      'low_confidence_unknown': result['low_confidence_unknown_cases'],
                      'output': str(OUT)}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
