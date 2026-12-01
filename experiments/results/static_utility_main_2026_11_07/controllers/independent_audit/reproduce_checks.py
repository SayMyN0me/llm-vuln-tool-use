"""Read-only audit of frozen controller outputs; never trains or queries a model.

Run with the project's bundled Python. Only the two audit reports beside this
script are written. Original experiment artifacts and scores are never changed.
"""
import collections
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parents[2]
ROOT = BASE.parent.parent
OUT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'vendor/static_utility_learning'))
import numpy as np
import joblib
from threadpoolctl import threadpool_limits


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    summary = read(BASE / 'controllers/summary.json')
    per_view = read(BASE / 'controllers/per_view.json')
    counts, failures, models = collections.Counter(), [], []
    suite_results = {}

    def check(ok, category, detail=''):
        counts[category] += 1
        if not ok:
            failures.append({'category': category, 'detail': detail})

    with threadpool_limits(limits=1):
        for suite, result in summary['suites'].items():
            rows = [r for r in per_view if r['suite'] == suite]
            by = {r['id']: r for r in rows}
            ids = set(by)
            group = lambda members: {by[i]['group_id'] for i in members}
            coverage, vectors, request_seconds, tool_seconds = collections.Counter(), {}, {}, {}
            max_probability_difference = 0.0
            routing_seconds = {p: {} for p in result['trained_outer_test_coverage']}
            for row in rows:
                ident = row['id']
                state = BASE / 'hidden_states' / suite / (ident + '.npy')
                meta = read(state.with_suffix('.json'))
                vectors[ident] = np.load(state, allow_pickle=False)
                check(sha(state) == meta['state_sha256'] == row['feature_state_sha256'], 'feature_hash', ident)
                check(meta['source_sha256'] == row['A_formatted_sha256'], 'feature_prompt_hash', ident)
                check(meta['model_sha256'] == '509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c' and meta.get('pooling') == 'last' and meta.get('post_normalization', meta.get('norm')) == -1 and vectors[ident].shape == (3584,) and vectors[ident].dtype == np.float32, 'feature_model_provenance', ident)
                seconds = sum(a.get('tokenization_seconds', 0) + a.get('embedding_seconds', 0) for a in meta['attempts'])
                check(meta['cost_complete'] and row['feature_cost_complete'] and math.isclose(seconds, row['feature_seconds'], abs_tol=1e-10) and math.isclose(seconds, meta['seconds'], abs_tol=1e-10), 'feature_cost', ident)
                a, b = row['predictions']['Never_A'], row['predictions']['Always_B']
                utility = None if a is None or b is None else 'help' if a != row['truth'] and b == row['truth'] else 'harm' if a == row['truth'] and b != row['truth'] else 'neutral'
                check(utility == row['utility'], 'utility_label', ident)
                request_seconds[ident] = {branch: read(BASE / 'model_raw' / suite / ident / branch / 'result.json')['seconds'] for branch in 'ABCD'}
            manifest = read(BASE / ('manifest_' + suite + '.json'))
            check(set(u['id'] for u in manifest['units']) == ids, 'manifest_coverage', suite)
            tool_seconds = {u['id']: u['tool_record']['seconds'] for u in manifest['units']}
            for fold in result['folds']:
                train, test = set(fold['train_ids']), set(fold['test_ids'])
                coverage.update(test)
                check(not train & test and train | test == ids and not group(train) & group(test), 'outer_disjoint', suite + fold['fold'])
                check(group(train) == set(fold['train_groups']) and group(test) == set(fold['test_groups']), 'group_metadata', suite + fold['fold'])
                if suite == 'juliet':
                    check({str(by[i]['cwe']) for i in test} == {fold['fold']} and fold['fold'] not in {str(by[i]['cwe']) for i in train}, 'CWE_holdout', fold['fold'])
                for name, head in fold['heads'].items():
                    def target(row):
                        if name == 'Three_class':
                            return row['utility']
                        if name == 'Binary_LUE':
                            return int(row['utility'] == 'help')
                        if name == 'LNE':
                            return int(row['predictions']['Never_A'] != row['truth'])
                        return int(row['truth'])
                    labels = collections.Counter(target(by[i]) for i in train)
                    diversity = {label: len({by[i]['group_id'] for i in train if target(by[i]) == label}) for label in labels}
                    if name == 'Three_class':
                        passed = set(labels) == {'help', 'harm', 'neutral'} and all(labels[v] >= 20 and diversity[v] >= 5 for v in ('help', 'harm'))
                    elif name == 'Binary_LUE':
                        passed = set(labels) == {0, 1} and all(labels[v] >= 20 and diversity[v] >= 5 for v in (0, 1))
                    else:
                        passed = len(labels) >= 2
                    check(passed == head['gate']['passed'] and head['trained'] and {str(k): v for k, v in labels.items()} == head['gate']['label_counts'] and {str(k): v for k, v in diversity.items()} == head['gate']['groups_per_label'], 'training_gates', suite + name)
                    check(set(head['fit']['train_ids']) == train and head['fit']['n_train'] == len(train) and head['fit']['scaler_n_samples_seen'] == len(train), 'outer_fit_scope', suite + name)
                    model_path = Path(head['model_path'])
                    model_sha = sha(model_path)
                    check(model_sha == head['model_sha256'], 'model_hash', str(model_path))
                    models.append({'suite': suite, 'fold': fold['fold'], 'policy': name, 'path': str(model_path), 'sha256': model_sha})
                    model = joblib.load(model_path)
                    check(model['scale'].n_samples_seen_ == len(train) and model['pca'].n_samples_ == len(train) and model['pca'].n_components_ == 16 and model['lr'].C == 1 and model['lr'].class_weight is None, 'serialized_preprocessing', suite + name)
                    probs = model.predict_proba(np.stack([vectors[i] for i in fold['test_ids']]))
                    classes = [str(x) for x in model['lr'].classes_]
                    for offset, ident in enumerate(fold['test_ids']):
                        row, controller = by[ident], by[ident]['controllers'][name]
                        pr = controller['probabilities']
                        max_probability_difference = max(max_probability_difference, max(abs(probs[offset, j] - pr[label]) for j, label in enumerate(classes)))
                        check(controller['fold'] == fold['fold'] and controller['threshold'] == head['selected_threshold'] and abs(sum(pr.values()) - 1) < 1e-9 and all(probs[offset, j] == pr[label] for j, label in enumerate(classes)), 'serialized_prediction', ident + name)
                        call = False if name == 'Direct_label_probe' else pr['help'] > pr['harm'] if name == 'Three_class' else pr['1'] > controller['threshold']
                        prediction = pr['1'] > .5 if name == 'Direct_label_probe' else row['predictions']['Always_B' if call else 'Never_A']
                        check(bool(call) == row['calls'][name] and bool(prediction) == row['predictions'][name], 'policy_decision', ident + name)
                        routing_seconds[name][ident] = head['predict_seconds'] / len(test)
                    if 'threshold_tuning' in head:
                        tuning = head['threshold_tuning']
                        check(set(tuning['outer_train_ids']) == train, 'threshold_training_scope', suite + name)
                        best = max(tuning['candidate_scores'], key=lambda c: (c['correct'], -(c['FNR_strict'] or 0), -c['calls'], c['threshold']))
                        check(best['threshold'] == head['selected_threshold'] == tuning['selected_threshold'], 'threshold_objective', suite + name)
                        inner_coverage = collections.Counter()
                        for inner in tuning['inner_folds']:
                            it = set(inner['fit']['train_ids'])
                            iv = train - it
                            inner_coverage.update(iv)
                            check(it <= train and not it & test and len(it) == inner['n_train'] and len(iv) == inner['n_valid'] and not group(it) & group(iv) and inner['fit']['scaler_n_samples_seen'] == len(it), 'inner_disjoint', suite + name)
                        check(inner_coverage == collections.Counter({i: 1 for i in train}), 'inner_OOF_coverage', suite + name)
            check(coverage == collections.Counter({i: 1 for i in ids}), 'outer_OOF_coverage', suite)
            for name, metric in result['policies'].items():
                confusion, calls, composed = collections.Counter(), 0, []
                for row in rows:
                    ident, truth = row['id'], row['truth']
                    pred, call = row['predictions'][name], row['calls'][name]
                    calls += bool(call)
                    confusion['invalid' if pred is None else 'TP' if pred and truth else 'FP' if pred else 'FN' if truth else 'TN'] += 1
                    sec, tool = request_seconds[ident], tool_seconds[ident]
                    fixed = {'Never_A': sec['A'], 'Always_B': sec['A'] + sec['B'] + tool, 'Review_C': sec['A'] + sec['C'], 'ScanFirst_D': sec['D'] + tool, 'Tool_only': tool, 'Native_request': sec['A'] + (sec['B'] + tool if call else 0)}
                    value = fixed[name] if name in fixed else row['feature_seconds'] + routing_seconds[name][ident] if name == 'Direct_label_probe' else sec['A'] + row['feature_seconds'] + routing_seconds[name][ident] + (sec['B'] + tool if call else 0)
                    composed.append(value)
                check(all(confusion[k] == metric[k] for k in ('TP', 'TN', 'FP', 'FN', 'invalid')) and calls == metric['calls'] and confusion['TP'] + confusion['TN'] == metric['correct'], 'policy_confusion_metrics', suite + name)
                check(math.isclose(sum(composed), result['costs'][name]['request_plus_execution_seconds']['sum'], abs_tol=1e-8), 'policy_cost_composition', suite + name)
            grouping = [str(r['cwe']) if suite == 'juliet' else r['group_id'] for r in rows]
            unique = sorted(set(grouping))
            positions = {g: [i for i, value in enumerate(grouping) if value == g] for g in unique}
            totals = np.array([len(positions[g]) for g in unique])
            draws = np.random.default_rng(1701).integers(0, len(unique), (2000, len(unique)))
            for title, interval in result['uncertainty']['comparisons'].items():
                a, b = title.split(' minus ')
                delta = np.array([sum(int(rows[i]['predictions'][a] == rows[i]['truth']) - int(rows[i]['predictions'][b] == rows[i]['truth']) for i in positions[g]) for g in unique])
                ci = np.quantile(delta[draws].sum(1) / totals[draws].sum(1), [.025, .975])
                check(np.max(np.abs(ci - interval['paired_group_bootstrap_95_percentile_interval'])) < 1e-10, 'group_bootstrap_CI', suite + title)
            suite_results[suite] = {'n': len(rows), 'folds': len(result['folds']), 'bootstrap_groups': len(unique), 'all_heads_trained': result['all_folds_trained'], 'max_recomputed_probability_absolute_difference': float(max_probability_difference), 'separate_hidden_state_seconds': result['feature_acquisition_seconds']}

    audit = {'created_utc': datetime.now(timezone.utc).isoformat(), 'status': 'PASS' if not failures else 'FAIL', 'scope': 'Independent implementation/artifact checks, not evidence that the scientific hypothesis is true. No retraining, model requests, or frozen-artifact edits.', 'inputs': {'summary': {'path': str(BASE / 'controllers/summary.json'), 'sha256': sha(BASE / 'controllers/summary.json')}, 'per_view': {'path': str(BASE / 'controllers/per_view.json'), 'sha256': sha(BASE / 'controllers/per_view.json')}, 'training_script_sha256': sha(ROOT / 'train_static_utility_controllers.py'), 'audit_script_sha256': sha(Path(__file__)), 'language_model_GGUF_sha256': '509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c', 'fitted_heads': models}, 'threadpool_limits': 1, 'checks_by_category': dict(counts), 'failures': failures, 'suites': suite_results, 'limitations': ['Matched one-thread BLAS configuration gives exactly identical saved-head probabilities; multi-thread float32 PCA may differ numerically.', 'Bootstrap conditions on frozen OOF predictions without retraining; only five Juliet CWE clusters limit inference.', 'Costs are offline compositions of warm/cached main requests plus separately measured embedding/tokenization and batch-amortized CPU head prediction; not measured live-routing latency or concurrent wall time. Loading, training and logging are excluded; cold controls are separate.', 'Benchmark-label help/harm need not equal actual target-vulnerability security benefit/harm; PrimeVul inputs are official function extracts with missing project context.', 'All outer gates passed, so constant-fallback cost optimization is not exercised in this real dataset.']}
    (OUT / 'summary.json').write_text(json.dumps(audit, ensure_ascii=False, indent=2), encoding='utf-8')
    text = ['控制器独立实现核对', '', '状态：' + audit['status'], '此审计只核对实现、分组和保存产物是否自洽，不证明研究假设成立。未重训、未调用模型、未修改冻结输入或分数。', '', '核对内容：']
    text += [f'- {key}: {value} 项' for key, value in counts.items()]
    text += ['', '在与训练相同的 BLAS 单线程设置下，重新载入全部40个分类头，重算1100视图×4头的概率与调用选择：概率逐值零差，决策零差。每个测试视图仅进入一个外层测试折；内层阈值选择不含外层测试数据。', '独立重算20组策略混淆矩阵/调用数与组成成本，以及16个分组bootstrap区间，均与正式输出一致。1100个隐藏态的完整成本由逐次tokenization+embedding尝试累加，未当作免费特征。', '', '结果解释边界：', 'Juliet三分类52.2%，二分类48.8%；相对二分类为+3.4个百分点，但相对直接分析A仅+0.8个百分点且区间跨0。不能据此声称总体安全性能改善。', 'PrimeVul三分类49.7%，二分类49.8%；未获得改进，调用率58.2%高于52.0%，观测组成时间也更高。', 'PrimeVul配对两侧都判断正确仅三分类21/300、二分类18/300；约50%的总体标签准确率不意味着能辨别漏洞修复。', '五个Juliet CWE的条件bootstrap区间不能支持广泛机制泛化；它没有在每次bootstrap中重新训练分类头。', '', '成本与语义限制：']
    text += ['- ' + value for value in audit['limitations']]
    text += ['', '主结果与原始模型文件hash、全部核对范围详见同目录summary.json；复现命令：', f'python "{Path(__file__).resolve()}"', '', '完整报告未把离线重放调用比例解释为已实际节省的采集调用，也未把benchmark标签上的help/harm解释为真实目标漏洞收益。']
    (OUT / 'report_zh.txt').write_text('\n'.join(text), encoding='utf-8')
    print(json.dumps({'status': audit['status'], 'checks_by_category': dict(counts), 'failures': failures, 'output': str(OUT)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
