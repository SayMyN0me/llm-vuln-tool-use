"""Grouped, preregistered static-tool controllers.

Default is progress only. ``train`` requires every frozen A/B/C/D result and every
verified pre-call state; it never runs a model or benchmark source. ``self-test``
uses synthetic software fixtures and writes only controllers/software_test/.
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
import sys
import time
import warnings

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results/static_utility_main_2026_11_07'
VENDOR = ROOT/'vendor/static_utility_learning'
SUITES = ('juliet', 'primevul')
BRANCHES = ('A', 'B', 'C', 'D')
MODEL_SHA = '509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c'
POLICIES = ('Never_A', 'Always_B', 'Review_C', 'ScanFirst_D', 'Tool_only',
            'Native_request', 'Binary_LUE', 'Three_class', 'LNE', 'Direct_label_probe')
LEARNED = ('Binary_LUE', 'Three_class', 'LNE', 'Direct_label_probe')
ROUTED_HEADS = ('Binary_LUE', 'Three_class', 'LNE')
np = None


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    return digest(Path(path).read_bytes())


def json_default(value):
    if hasattr(value, 'item'):
        return value.item()
    if hasattr(value, 'tolist'):
        return value.tolist()
    if isinstance(value, Path):
        return str(value)
    raise TypeError(type(value).__name__)


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=json_default)+'\n', encoding='utf-8', newline='\n')


def ratio(n, d):
    return n/d if d else None


def learning_imports():
    global np, Pipeline, StandardScaler, PCA, LogisticRegression, GroupKFold, joblib, threadpool_limits
    sys.path.insert(0, str(VENDOR))
    import numpy as np
    import sklearn
    import scipy
    import joblib
    import threadpoolctl
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.decomposition import PCA
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import GroupKFold
    from threadpoolctl import threadpool_limits
    expected = {'numpy': (np.__version__, '2.2.6'), 'sklearn': (sklearn.__version__, '1.6.1'),
                'scipy': (scipy.__version__, '1.15.2'), 'joblib': (joblib.__version__, '1.4.2'),
                'threadpoolctl': (threadpoolctl.__version__, '3.6.0')}
    bad = {k: v for k, v in expected.items() if v[0] != v[1]}
    if bad:
        raise RuntimeError('Fixed dependency versions required: '+repr(bad))
    return {k: v[0] for k, v in expected.items()}


def readiness(base, suites, hidden_root):
    state = {'utc': now(), 'complete': True, 'suites': {}}
    for suite in suites:
        path = base/f'manifest_{suite}.json'
        if not path.exists():
            state['suites'][suite] = {'manifest_missing': True}
            state['complete'] = False
            continue
        units = load(path)['units']
        counters = {b: collections.Counter() for b in BRANCHES}
        feature = collections.Counter()
        for row in units:
            for branch in BRANCHES:
                p = base/'model_raw'/suite/row['id']/branch/'result.json'
                if not p.exists():
                    counters[branch]['missing'] += 1
                    continue
                try:
                    status = load(p).get('status')
                    if status not in ('ok', 'format_error', 'skipped_due_to_A_format_error'):
                        counters[branch]['unrecognized_status'] += 1
                    else:
                        counters[branch][status] += 1
                except (OSError, ValueError):
                    counters[branch]['write_in_progress'] += 1
            feature_path = hidden_root/suite/(row['id']+'.npy')
            meta_path = hidden_root/suite/(row['id']+'.json')
            if not feature_path.exists() or not meta_path.exists():
                feature['missing'] += 1
            else:
                try:
                    meta = load(meta_path)
                    if meta.get('dimension', meta.get('dim')) != 3584:
                        feature['wrong_dimension_metadata'] += 1
                    else:
                        feature['present'] += 1
                except (OSError, ValueError):
                    feature['write_in_progress'] += 1
        complete = all(sum(counts[s] for s in ('ok', 'format_error', 'skipped_due_to_A_format_error')) == len(units)
                       for counts in counters.values()) and feature['present'] == len(units)
        state['suites'][suite] = {'n': len(units), 'complete': complete,
                                  'model_branches': {b: dict(v) for b, v in counters.items()},
                                  'hidden_states': dict(feature)}
        state['complete'] &= complete
    return state


def read_design(base):
    registration = base/'controller_preregistration.json'
    clarification = base/'controller_gate_clarification.json'
    design, clarified = load(registration), load(clarification)
    if clarified['original_registration_sha256'] != file_sha(registration):
        raise RuntimeError('Gate clarification refers to a different registration')
    if not design.get('before_first_formal_model_response'):
        raise RuntimeError('Controller design was not registered before model collection')
    if 'row.group_id' not in clarified['clarification']['juliet_gate_groups']:
        raise RuntimeError('Explicit Juliet family diversity-gate clarification required')
    return design, {'registration_path': str(registration), 'registration_sha256': file_sha(registration),
                    'clarification_path': str(clarification), 'clarification_sha256': file_sha(clarification)}


def register_secondary(base):
    path = base/'controllers/secondary_same_mask_design.json'
    if path.exists():
        print('Secondary diagnostic already registered:', path)
        return
    if (base/'controllers/summary.json').exists():
        raise RuntimeError('Register secondary diagnostics before any controller evaluation')
    dump(path, {'registered_utc': now(), 'kind': 'secondary_diagnostic_not_primary_change',
                'timing': 'Registered during model collection. Parent and controller developer stated no formal model utility results had been inspected.',
                'heads': list(ROUTED_HEADS),
                'selection': 'Use exactly the same held-out call mask produced by each original A/B-trained controller; no new head, refitting, threshold selection or C-based model selection.',
                'intervention': 'On selected calls, replace B response with the already collected ordinary self-review C response; otherwise retain A.',
                'metrics': 'Strict accuracy, FNR/FPR, paired group bootstrap B-minus-C accuracy, same-mask costs with C request time and zero external-tool time.',
                'unchanged': ['primary A/B help-neutral-harm labels', 'training gates', 'outer and inner splits',
                              'feature definition', 'primary policies and report ordering'],
                'interpretation': 'Checks whether a learned call mask identifies generic benefit from another review or incremental benefit from real tool evidence. The replacement is an offline diagnostic, not a newly trained three-action policy.'})
    print('Registered secondary same-mask diagnostic:', path)


def branch_prediction(result):
    if result.get('status') != 'ok':
        return None
    value = result['parsed']['vulnerable']
    if type(value) is not bool:
        raise RuntimeError('Valid model result lacks Boolean verdict')
    return value


def load_experiment(base, suite, hidden_root):
    manifest_path = base/f'manifest_{suite}.json'
    manifest = load(manifest_path)
    if manifest['settings_sha256'] != load(base/'protocol.json')['settings_sha256']:
        raise RuntimeError('Dataset prompt manifest refers to a different frozen model protocol')
    audit = {'suite': suite, 'manifest_sha256': file_sha(manifest_path), 'checks': [],
             'feature_dimension': 3584, 'feature_cost_incomplete_ids': [], 'result_hashes': []}
    for key, expected_key in (('source_manifest', 'source_manifest_sha256'), ('tool_manifest', 'tool_manifest_sha256')):
        path = ROOT/manifest[key]
        if file_sha(path) != manifest[expected_key]:
            raise RuntimeError('Frozen experiment input changed: '+str(path))
    rows, vectors = [], []
    for unit in manifest['units']:
        ident = unit['id']
        for source in unit['code_files']:
            if file_sha(ROOT/source['path']) != source['sha256']:
                raise RuntimeError('Frozen code changed: '+source['path'])
        prompt = base/unit['prompt_path']/'A_formatted.txt'
        if file_sha(prompt) != unit['A_formatted_sha256']:
            raise RuntimeError('Exact A formatted prompt changed: '+ident)
        for fname, key in (('A_user.txt', 'A_user_sha256'), ('code.txt', 'code_prompt_sha256'), ('report.txt', 'report_sha256')):
            if file_sha(base/unit['prompt_path']/fname) != unit[key]:
                raise RuntimeError('Frozen prompt/report changed: '+ident+'/'+fname)
        state_path = hidden_root/suite/(ident+'.npy')
        state_meta_path = hidden_root/suite/(ident+'.json')
        meta = load(state_meta_path)
        if meta.get('formatted_sha256', meta.get('source_sha256')) != unit['A_formatted_sha256']:
            raise RuntimeError('Hidden state is not from the exact pre-call A prompt: '+ident)
        if meta.get('source_sha256') != unit['A_formatted_sha256']:
            raise RuntimeError('Feature source SHA mismatch: '+ident)
        if meta.get('model_sha256') != MODEL_SHA:
            raise RuntimeError('Feature model differs from frozen Qwen GGUF: '+ident)
        if meta.get('pooling') != 'last' or meta.get('post_normalization', meta.get('norm')) != -1:
            raise RuntimeError('Last-token unnormalized output_norm state required: '+ident)
        if 'output_norm' not in str(meta.get('layer', '')):
            raise RuntimeError('Final output_norm layer provenance missing: '+ident)
        if meta.get('n_tokens', meta.get('tokens')) != unit['A_prompt_tokens']:
            raise RuntimeError('Feature/model prefill token counts differ: '+ident)
        if file_sha(state_path) != meta['state_sha256']:
            raise RuntimeError('Hidden state artifact changed: '+ident)
        vector = np.load(state_path, allow_pickle=False)
        if vector.shape != (3584,) or vector.dtype != np.float32 or not np.all(np.isfinite(vector)):
            raise RuntimeError('Invalid hidden-state vector: '+ident)
        if type(meta.get('cost_complete')) is not bool:
            raise RuntimeError('Feature cost-completeness metadata required: '+ident)
        feature_seconds = meta.get('seconds')
        if not isinstance(feature_seconds, (int, float)) or feature_seconds < 0:
            raise RuntimeError('Measured feature request cost required: '+ident)
        if not meta['cost_complete']:
            audit['feature_cost_incomplete_ids'].append(ident)
        results = {}
        for branch in BRANCHES:
            path = base/'model_raw'/suite/ident/branch/'result.json'
            results[branch] = load(path)
            audit['result_hashes'].append({'id': ident, 'branch': branch, 'sha256': file_sha(path)})
        a, b = branch_prediction(results['A']), branch_prediction(results['B'])
        truth = bool(unit['truth'])
        utility = None if a is None or b is None else ('help' if a != truth and b == truth
                  else 'harm' if a == truth and b != truth else 'neutral')
        row = {'id': ident, 'suite': suite, 'truth': truth, 'pair_id': unit['pair_id'],
               'group_id': unit['group_id'], 'cwe': unit['metadata'].get('cwe'),
               'predictions': {branch: branch_prediction(result) for branch, result in results.items()},
               'results': results, 'tool': unit['tool_record'], 'utility': utility,
               'need': None if a is None else int(a != truth),
               'feature_seconds': float(feature_seconds), 'feature_cost_complete': meta['cost_complete'],
               'feature_state_sha256': meta['state_sha256'], 'feature_meta_sha256': file_sha(state_meta_path),
               'A_formatted_sha256': unit['A_formatted_sha256']}
        rows.append(row)
        vectors.append(vector)
    if len({r['id'] for r in rows}) != len(rows):
        raise RuntimeError('Duplicate model unit')
    pairs = collections.defaultdict(list)
    for row in rows:
        pairs[row['pair_id']].append(row)
    for pair, members in pairs.items():
        if len(members) != 2 or {r['truth'] for r in members} != {False, True}:
            raise RuntimeError('Before/after pair is not one vulnerable plus one fixed view: '+pair)
        if len({r['group_id'] for r in members}) != 1:
            raise RuntimeError('Pair spans evaluation groups: '+pair)
    audit.update(n=len(rows), n_pairs=len(pairs), n_gate_groups=len({r['group_id'] for r in rows}),
                 all_source_and_feature_checks_pass=True)
    return rows, np.stack(vectors), audit


def right(prediction, truth):
    return prediction is not None and bool(prediction) == bool(truth)


def metrics(rows, predictions, calls):
    tp = tn = fp = fn = invalid_positive = invalid_negative = 0
    for row, predicted in zip(rows, predictions):
        truth = row['truth']
        if predicted is None:
            invalid_positive += int(truth)
            invalid_negative += int(not truth)
        else:
            tp += int(truth and predicted)
            tn += int(not truth and not predicted)
            fp += int(not truth and predicted)
            fn += int(truth and not predicted)
    n = len(rows)
    valid = tp+tn+fp+fn
    paired = collections.defaultdict(list)
    for row, predicted in zip(rows, predictions):
        paired[row['pair_id']].append((row, predicted))
    pair_both = pair_inverted = pair_invalid = pair_same = 0
    for pair in paired.values():
        pair_invalid += int(any(p is None for _, p in pair))
        pair_both += int(len(pair) == 2 and all(right(p, r['truth']) for r, p in pair))
        pair_inverted += int(len(pair) == 2 and all(p is not None and not right(p, r['truth']) for r, p in pair))
        pair_same += int(len(pair) == 2 and pair[0][1] is not None and pair[0][1] == pair[1][1])
    utility = collections.Counter()
    for row, call in zip(rows, calls):
        utility[('called_' if call else 'skipped_')+str(row['utility'])] += 1
    return {'n': n, 'valid': valid, 'invalid': n-valid, 'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn,
            'invalid_positive': invalid_positive, 'invalid_negative': invalid_negative,
            'correct': tp+tn, 'accuracy': ratio(tp+tn, n), 'valid_only_accuracy': ratio(tp+tn, valid),
            'FNR_valid_only': ratio(fn, tp+fn), 'FPR_valid_only': ratio(fp, tn+fp),
            'FNR_strict_invalid_as_error': ratio(fn+invalid_positive, tp+fn+invalid_positive),
            'FPR_strict_invalid_as_error': ratio(fp+invalid_negative, tn+fp+invalid_negative),
            'precision_valid_only': ratio(tp, tp+fp), 'calls': sum(calls), 'call_rate': ratio(sum(calls), n),
            'paired_n': len(paired), 'pair_both_correct': pair_both,
            'pair_both_correct_rate': ratio(pair_both, len(paired)), 'pair_inverted': pair_inverted,
            'pair_same_verdict': pair_same, 'pair_with_invalid': pair_invalid,
            'called_help': utility['called_help'], 'called_harm': utility['called_harm'],
            'called_neutral': utility['called_neutral'], 'called_undefined_utility': utility['called_None'],
            'skipped_help': utility['skipped_help'], 'skipped_harm': utility['skipped_harm']}


def target(row, head):
    if head == 'three':
        return row['utility']
    if head == 'binary':
        return None if row['utility'] is None else int(row['utility'] == 'help')
    if head == 'need':
        return row['need']
    if head == 'direct':
        return int(row['truth'])
    raise ValueError(head)


def training_gate(rows, indices, head):
    labels = collections.Counter()
    groups = collections.defaultdict(set)
    for i in indices:
        label = target(rows[i], head)
        if label is not None:
            labels[label] += 1
            groups[label].add(rows[i]['group_id'])
    if head == 'three':
        passed = set(labels) == {'help', 'harm', 'neutral'} and all(labels[v] >= 20 and len(groups[v]) >= 5 for v in ('help', 'harm'))
        explanation = 'Registered help/harm count and family/evaluation-group diversity gate; all three classes present.'
    elif head == 'binary':
        passed = set(labels) == {0, 1} and all(labels[v] >= 20 and len(groups[v]) >= 5 for v in (0, 1))
        explanation = 'Registered help/non-help count and family/evaluation-group diversity gate.'
    else:
        # No additional count/diversity gate was preregistered for diagnostic heads.
        # A single class cannot fit logistic regression, so use a recorded constant.
        passed = len(labels) >= 2
        explanation = 'Diagnostic matched head: requires at least two observed training classes; a missing class is recorded, never borrowed from test data.'
    return {'passed': bool(passed), 'label_counts': {str(k): v for k, v in labels.items()},
            'groups_per_label': {str(k): len(v) for k, v in groups.items()}, 'explanation': explanation}


def outer_splits(rows, suite):
    n = len(rows)
    if suite == 'juliet':
        mechanisms = sorted({int(r['cwe']) for r in rows})
        if len(mechanisms) != 5:
            raise RuntimeError('Juliet must retain the five registered CWEs')
        return [(str(cwe), np.array([i for i, r in enumerate(rows) if int(r['cwe']) != cwe]),
                 np.array([i for i, r in enumerate(rows) if int(r['cwe']) == cwe])) for cwe in mechanisms]
    groups = np.array([r['group_id'] for r in rows])
    splitter = GroupKFold(5, shuffle=True, random_state=1701)
    return [(str(k), train, test) for k, (train, test) in enumerate(splitter.split(np.zeros((n, 1)), groups=groups))]


def inner_splits(rows, outer_train, suite):
    if suite == 'juliet':
        mechanisms = sorted({int(rows[i]['cwe']) for i in outer_train})
        return [(np.array([i for i in outer_train if int(rows[i]['cwe']) != cwe]),
                 np.array([i for i in outer_train if int(rows[i]['cwe']) == cwe])) for cwe in mechanisms]
    groups = np.array([rows[i]['group_id'] for i in outer_train])
    if len(set(groups)) < 4:
        raise RuntimeError('Insufficient outer training groups for four inner folds')
    splitter = GroupKFold(4, shuffle=True, random_state=1701)
    return [(outer_train[tr], outer_train[va]) for tr, va in splitter.split(np.zeros((len(outer_train), 1)), groups=groups)]


def fit_head(X, rows, indices, head):
    chosen = [int(i) for i in indices if target(rows[i], head) is not None]
    y = np.array([target(rows[i], head) for i in chosen])
    info = {'n_train': len(chosen), 'train_ids': [rows[i]['id'] for i in chosen],
            'training_classes': [str(v) for v in np.unique(y)] if len(chosen) else [], 'warnings': []}
    if len(chosen) < 2 or len(np.unique(y)) < 2:
        info.update(fitted=False, constant_class=(y[0].item() if len(y) and hasattr(y[0], 'item') else y[0]) if len(y) else None)
        return None, info
    ncomp = min(16, len(chosen)-1, X.shape[1])
    pipeline = Pipeline([('scale', StandardScaler()),
                         ('pca', PCA(n_components=ncomp, svd_solver='randomized', random_state=1701)),
                         ('lr', LogisticRegression(C=1, penalty='l2', solver='lbfgs', max_iter=2000,
                                                   random_state=1701, class_weight=None))])
    started = time.perf_counter()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        pipeline.fit(X[chosen], y)
    info.update(fitted=True, fit_seconds=time.perf_counter()-started, n_components=ncomp,
                scaler_n_samples_seen=int(pipeline['scale'].n_samples_seen_),
                warnings=[str(w.message) for w in caught])
    if info['scaler_n_samples_seen'] != len(chosen):
        raise RuntimeError('Preprocessing did not use exactly the selected training rows')
    return pipeline, info


def probability(pipeline, info, X, indices, head):
    indices = np.array(indices, dtype=int)
    wanted = ('help', 'harm', 'neutral') if head == 'three' else (0, 1)
    values = {str(label): np.zeros(len(indices), dtype=float) for label in wanted}
    started = time.perf_counter()
    if pipeline is None:
        constant = info.get('constant_class')
        if constant is not None and str(constant) in values:
            values[str(constant)][:] = 1
    else:
        probs = pipeline.predict_proba(X[indices])
        for j, label in enumerate(pipeline['lr'].classes_):
            values[str(label)] = probs[:, j]
    elapsed = time.perf_counter()-started
    return values, elapsed


def choose_threshold(rows, indices, probabilities, grid):
    selected, candidates = None, []
    subset = [rows[i] for i in indices]
    for t in grid:
        calls = [bool(p > t) for p in probabilities]
        preds = [row['predictions']['B' if call else 'A'] for row, call in zip(subset, calls)]
        score = metrics(subset, preds, calls)
        key = (score['correct'], -(score['FNR_strict_invalid_as_error'] or 0), -score['calls'], t)
        candidates.append({'threshold': t, 'correct': score['correct'], 'n': len(indices),
                           'FNR_strict': score['FNR_strict_invalid_as_error'], 'calls': score['calls']})
        if selected is None or key > selected[0]:
            selected = key, t
    return selected[1], candidates


def tune_threshold(rows, X, outer_train, suite, head, grid):
    p = {int(i): 0.0 for i in outer_train}
    audit = []
    for k, (train, valid) in enumerate(inner_splits(rows, outer_train, suite)):
        if {rows[i]['group_id'] for i in train} & {rows[i]['group_id'] for i in valid}:
            raise RuntimeError('Group leakage inside threshold selection')
        pipeline, fitted = fit_head(X, rows, train, head)
        probs, _ = probability(pipeline, fitted, X, valid, head)
        p.update({int(i): float(v) for i, v in zip(valid, probs['1'])})
        audit.append({'inner_fold': k, 'n_train': len(train), 'n_valid': len(valid),
                      'train_groups': len({rows[i]['group_id'] for i in train}),
                      'valid_groups': len({rows[i]['group_id'] for i in valid}),
                      'fit': fitted})
    threshold, candidates = choose_threshold(rows, outer_train, [p[int(i)] for i in outer_train], grid)
    return threshold, {'inner_folds': audit, 'candidate_scores': candidates,
                        'selected_threshold': threshold, 'outer_train_ids': [rows[i]['id'] for i in outer_train]}


def fixed_policies(rows):
    predictions, calls = {p: [] for p in POLICIES}, {p: [] for p in POLICIES}
    for row in rows:
        for name, branch in (('Never_A', 'A'), ('Always_B', 'B'), ('Review_C', 'C'), ('ScanFirst_D', 'D')):
            predictions[name].append(row['predictions'][branch])
            calls[name].append(name in ('Always_B', 'ScanFirst_D'))
        tool = row['tool']
        predictions['Tool_only'].append(tool.get('predicted_vulnerable') if tool.get('status') == 'ok' else None)
        calls['Tool_only'].append(True)
        a = row['results']['A']
        call = bool(a.get('status') == 'ok' and a['parsed'].get('request_tool') is True)
        predictions['Native_request'].append(row['predictions']['B' if call else 'A'])
        calls['Native_request'].append(call)
    for policy in LEARNED:
        predictions[policy] = [None]*len(rows)
        calls[policy] = [False]*len(rows)
    return predictions, calls


def distribution(values):
    if not values:
        return {'n': 0, 'sum': 0, 'mean': None, 'median': None, 'p95': None}
    return {'n': len(values), 'sum': float(np.sum(values)), 'mean': float(np.mean(values)),
            'median': float(np.median(values)), 'p95': float(np.quantile(values, .95))}


def policy_costs(rows, policy, calls, route_seconds, feature_required=None, review_branch='B'):
    totals, necessary_totals, extra_features, required_features, routing = [], [], [], [], []
    if feature_required is None:
        feature_required = [policy in LEARNED]*len(rows)
    for i, (row, call) in enumerate(zip(rows, calls)):
        request = lambda b: row['results'][b].get('seconds', 0)
        tool = row['tool'].get('seconds', 0)
        if policy == 'Tool_only':
            value = tool
        elif policy == 'ScanFirst_D':
            value = request('D')+tool
        elif policy == 'Review_C':
            value = request('A')+request('C')
        elif policy == 'Always_B':
            value = request('A')+request('B')+tool
        elif policy == 'Never_A':
            value = request('A')
        elif policy == 'Native_request':
            value = request('A')+(request('B')+tool if call else 0)
        elif policy == 'Direct_label_probe':
            value = row['feature_seconds']+route_seconds[i]
        else:
            # Conservative implemented cost counts the separately acquired state
            # on every view, including gate-fallback folds. Never pretend it was
            # obtained free from A's generation.
            value = request('A')+row['feature_seconds']+route_seconds[i]+(request(review_branch)+(tool if review_branch == 'B' else 0) if call else 0)
        totals.append(value)
        extra_features.append(row['feature_seconds'] if policy in LEARNED else 0)
        required_features.append(row['feature_seconds'] if feature_required[i] else 0)
        necessary_totals.append(value-(row['feature_seconds']+route_seconds[i]
                                      if policy in LEARNED and not feature_required[i] else 0))
        routing.append(route_seconds[i] if policy in LEARNED else 0)
    return {'request_plus_execution_seconds': distribution(totals),
            'deployment_necessary_composition_seconds': distribution(necessary_totals),
            'separate_feature_seconds': distribution(extra_features),
            'required_online_feature_seconds': distribution(required_features), 'routing_seconds': distribution(routing),
            'all_feature_costs_complete': all(r['feature_cost_complete'] for r in rows) if policy in LEARNED else True,
            'required_feature_costs_complete': all(r['feature_cost_complete'] for r, required in zip(rows, feature_required) if required),
            'n_constant_fallback_without_required_features': sum(not required for required in feature_required) if policy in LEARNED else 0,
            'selected_review_branch': review_branch,
            'definition': 'Offline composition of measured cached concurrent calls, not live end-to-end routing. Main request_plus_execution includes all separately acquired controller states, even gate fallbacks. deployment_necessary skips state/routing for known constant fallbacks. Trained heads always incur the extra state pass. Fixed A/B/C/D/tool-only/native baselines incur no state-forward cost. Setup/loading/logging/training/report generation excluded.'}


def bootstrap(rows, predictions, calls, suite):
    names = [('Three_class', 'Binary_LUE'), ('Three_class', 'Never_A'), ('Binary_LUE', 'Never_A'),
             ('Three_class', 'Always_B'), ('Three_class', 'ScanFirst_D'), ('Binary_LUE', 'ScanFirst_D'),
             ('LNE', 'Binary_LUE'), ('Direct_label_probe', 'Never_A')]
    groups = [str(row['cwe']) if suite == 'juliet' else row['group_id'] for row in rows]
    unique = sorted(set(groups))
    positions = {g: [i for i, k in enumerate(groups) if k == g] for g in unique}
    correct = {p: np.array([right(v, r['truth']) for r, v in zip(rows, predictions[p])], dtype=float) for p in POLICIES}
    totals = np.array([len(positions[g]) for g in unique])
    sums = {p: np.array([np.sum(correct[p][positions[g]]) for g in unique]) for p in POLICIES}
    rng = np.random.default_rng(1701)
    draws = rng.integers(0, len(unique), size=(2000, len(unique)))
    denominators = np.sum(totals[draws], axis=1)
    result = {}
    for a, b in names:
        distribution_ = np.sum((sums[a]-sums[b])[draws], axis=1)/denominators
        result[a+' minus '+b] = {'accuracy_difference': float(np.mean(correct[a])-np.mean(correct[b])),
                                 'paired_group_bootstrap_95_percentile_interval': [float(v) for v in np.quantile(distribution_, [.025, .975])],
                                 'n_resamples': 2000, 'n_groups': len(unique)}
    return {'grouping': 'held-out CWE (five only)' if suite == 'juliet' else 'repository/CVE/commit leakage-connected evaluation group',
            'seed': 1701, 'comparisons': result,
            'note': 'Conditional interval on frozen out-of-fold predictions; classifiers are not retrained inside bootstrap. Five Juliet CWEs severely limit mechanism-generalization inference.'}


def paired_accuracy_interval(rows, a, b, suite):
    groups = [str(row['cwe']) if suite == 'juliet' else row['group_id'] for row in rows]
    unique = sorted(set(groups))
    totals, differences = [], []
    for group in unique:
        indices = [i for i, value in enumerate(groups) if value == group]
        totals.append(len(indices))
        differences.append(sum(int(right(a[i], rows[i]['truth']))-int(right(b[i], rows[i]['truth'])) for i in indices))
    draws = np.random.default_rng(1701).integers(0, len(unique), size=(2000, len(unique)))
    values = np.sum(np.array(differences)[draws], axis=1)/np.sum(np.array(totals)[draws], axis=1)
    return {'B_minus_same_mask_C_accuracy': sum(differences)/len(rows),
            'paired_group_bootstrap_95_percentile_interval': [float(v) for v in np.quantile(values, [.025, .975])],
            'n_groups': len(unique), 'n_resamples': 2000, 'seed': 1701}


def same_mask_control(rows, predictions, calls, routing, auxiliary, suite):
    results, controlled_predictions = {}, {}
    for policy in ROUTED_HEADS:
        mask = list(calls[policy])
        c_predictions = [row['predictions']['C' if call else 'A'] for row, call in zip(rows, mask)]
        control_rows = []
        for row in rows:
            a, c = row['predictions']['A'], row['predictions']['C']
            utility = None if a is None or c is None else ('help' if a != row['truth'] and c == row['truth']
                      else 'harm' if a == row['truth'] and c != row['truth'] else 'neutral')
            control_rows.append({**row, 'utility': utility})
        feature_required = [a.get('trained') is True for a in auxiliary[policy]]
        results[policy] = {
            'same_call_mask': True, 'n_calls': sum(mask),
            'mask_second_review_rate': ratio(sum(mask), len(rows)), 'external_tool_calls_in_C_replacement': 0,
            'C_metrics_calls_mean_second_review_selection_not_tool_calls': True,
            'selection_and_thresholds_unchanged': True, 'no_C_based_training_or_tuning': True,
            'C_replacement_metrics': metrics(control_rows, c_predictions, mask),
            'C_replacement_cost': policy_costs(rows, policy, mask, routing[policy], feature_required, review_branch='C'),
            'paired_comparison': paired_accuracy_interval(rows, predictions[policy], c_predictions, suite)}
        controlled_predictions[policy] = c_predictions
    return {'kind': 'secondary_same_mask_response_replacement',
            'note': 'Keep each held-out A/B-trained controller call mask fixed; select C instead of B on those calls. C is never used to train the head or choose thresholds. This diagnoses extra review versus external-report contribution; it does not change primary utility labels or policy scores.',
            'policies': results}, controlled_predictions


def evaluate_suite(rows, X, suite, design, model_dir):
    predictions, calls = fixed_policies(rows)
    routing = {p: [0.0]*len(rows) for p in LEARNED}
    auxiliary = {p: [{} for _ in rows] for p in LEARNED}
    fold_details = []
    trained_coverage = collections.Counter()
    starts = time.perf_counter()
    folds = outer_splits(rows, suite)
    coverage = collections.Counter()
    for fold_name, train, test in folds:
        if {rows[i]['group_id'] for i in train} & {rows[i]['group_id'] for i in test}:
            raise RuntimeError('Outer evaluation group leakage')
        coverage.update(int(i) for i in test)
        fold = {'fold': fold_name, 'train_ids': [rows[i]['id'] for i in train],
                'test_ids': [rows[i]['id'] for i in test],
                'train_groups': sorted({rows[i]['group_id'] for i in train}),
                'test_groups': sorted({rows[i]['group_id'] for i in test}), 'heads': {}}
        for policy, head in (('Binary_LUE', 'binary'), ('Three_class', 'three'), ('LNE', 'need'), ('Direct_label_probe', 'direct')):
            gate = training_gate(rows, train, head)
            head_record = {'gate': gate, 'policy': policy, 'head': head}
            if not gate['passed']:
                for i in test:
                    if head == 'direct':
                        # Diagnostic only: empirical training majority when a
                        # two-class model cannot be fitted. Do not call it learned.
                        labels = [int(rows[j]['truth']) for j in train]
                        predicted = bool(sum(labels) > len(labels)/2)
                    else:
                        predicted = rows[i]['predictions']['A']
                    predictions[policy][i] = predicted
                    auxiliary[policy][i] = {'fold': fold_name, 'trained': False, 'fallback': 'training-majority' if head == 'direct' else 'Never_A'}
                head_record.update(trained=False, fallback='training-majority' if head == 'direct' else 'Never_A')
                fold['heads'][policy] = head_record
                continue
            threshold = 0 if head == 'three' else .5
            if head in ('binary', 'need'):
                threshold, tuning = tune_threshold(rows, X, train, suite, head, design['threshold_grid'])
                head_record['threshold_tuning'] = tuning
            pipeline, fit = fit_head(X, rows, train, head)
            if pipeline is None:
                raise RuntimeError('Training gate passed but estimator has fewer than two classes')
            probs, seconds = probability(pipeline, fit, X, test, head)
            per_case_seconds = seconds/len(test)
            trained_coverage[policy] += len(test)
            for offset, i in enumerate(test):
                record = {'fold': fold_name, 'trained': True, 'threshold': threshold,
                          'probabilities': {key: float(value[offset]) for key, value in probs.items()}}
                if head == 'direct':
                    prediction = bool(probs['1'][offset] > .5)
                    call = False
                else:
                    score = probs['help'][offset]-probs['harm'][offset] if head == 'three' else probs['1'][offset]
                    call = bool(score > threshold)
                    prediction = rows[i]['predictions']['B' if call else 'A']
                    record['call_score'] = float(score)
                predictions[policy][i], calls[policy][i] = prediction, call
                routing[policy][i] = per_case_seconds
                auxiliary[policy][i] = record
            path = model_dir/suite/('fold_'+fold_name)/(policy+'.joblib')
            path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(pipeline, path)
            head_record.update(trained=True, selected_threshold=threshold, fit=fit,
                               predict_seconds=seconds, model_path=str(path), model_sha256=file_sha(path))
            fold['heads'][policy] = head_record
        fold['test_metrics'] = {p: metrics([rows[i] for i in test], [predictions[p][i] for i in test], [calls[p][i] for i in test]) for p in POLICIES}
        fold_details.append(fold)
        print('CONTROLLER', suite, 'fold', fold_name, 'complete', flush=True)
    if coverage != collections.Counter({i: 1 for i in range(len(rows))}):
        raise RuntimeError('Every frozen view must be evaluated exactly once')
    scores = {p: metrics(rows, predictions[p], calls[p]) for p in POLICIES}
    costs = {p: policy_costs(rows, p, calls[p], routing.get(p, [0.0]*len(rows)),
                           [a.get('trained') is True for a in auxiliary[p]] if p in LEARNED else None)
             for p in POLICIES}
    control, control_predictions = same_mask_control(rows, predictions, calls, routing, auxiliary, suite)
    summary = {'n': len(rows), 'suite': suite, 'n_pairs': len({r['pair_id'] for r in rows}),
               'n_family_or_connected_groups': len({r['group_id'] for r in rows}),
               'utility_labels': dict(collections.Counter(str(r['utility']) for r in rows)),
               'n_undefined_utility': sum(r['utility'] is None for r in rows),
               'policies': scores, 'costs': costs,
               'trained_outer_test_coverage': {p: trained_coverage[p] for p in LEARNED},
               'gate_fallback_outer_test_coverage': {p: len(rows)-trained_coverage[p] for p in LEARNED},
               'all_folds_trained': {p: trained_coverage[p] == len(rows) for p in LEARNED},
               'folds': fold_details, 'uncertainty': bootstrap(rows, predictions, calls, suite),
               'feature_acquisition_seconds': distribution([r['feature_seconds'] for r in rows]),
               'same_mask_C_secondary': control,
               'training_and_evaluation_wall_seconds': time.perf_counter()-starts,
               'interpretation': 'Out-of-fold label agreement on this frozen subset; do not call a gate-fallback row a trained policy decision or an official PrimeVul test result.'}
    per_view = []
    for i, row in enumerate(rows):
        per_view.append({'id': row['id'], 'suite': suite, 'truth': row['truth'], 'pair_id': row['pair_id'],
                         'group_id': row['group_id'], 'cwe': row['cwe'], 'utility': row['utility'],
                         'A_formatted_sha256': row.get('A_formatted_sha256'), 'feature_state_sha256': row.get('feature_state_sha256'),
                         'feature_seconds': row['feature_seconds'], 'feature_cost_complete': row['feature_cost_complete'],
                         'predictions': {p: predictions[p][i] for p in POLICIES},
                         'calls': {p: calls[p][i] for p in POLICIES},
                         'same_mask_C_predictions': {p: control_predictions[p][i] for p in ROUTED_HEADS},
                         'controllers': {p: auxiliary[p][i] for p in LEARNED}})
    return summary, per_view


def write_csv(path, views):
    fields = ['suite', 'id', 'truth', 'pair_id', 'group_id', 'cwe', 'utility',
              'A_formatted_sha256', 'feature_state_sha256', 'feature_seconds', 'feature_cost_complete']
    for p in POLICIES:
        fields += [p+'_prediction', p+'_call']
        if p in LEARNED:
            fields += [p+'_outer_fold', p+'_trained', p+'_threshold', p+'_probabilities_json']
        if p in ROUTED_HEADS:
            fields += [p+'_same_mask_C_prediction']
    with Path(path).open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in views:
            record = {key: row.get(key) for key in fields if key in row}
            for p in POLICIES:
                record[p+'_prediction'] = row['predictions'][p]
                record[p+'_call'] = row['calls'][p]
                if p in LEARNED:
                    x = row['controllers'][p]
                    record[p+'_outer_fold'] = x.get('fold')
                    record[p+'_trained'] = x.get('trained')
                    record[p+'_threshold'] = x.get('threshold')
                    record[p+'_probabilities_json'] = json.dumps(x.get('probabilities'), ensure_ascii=False, sort_keys=True)
                if p in ROUTED_HEADS:
                    record[p+'_same_mask_C_prediction'] = row['same_mask_C_predictions'][p]
            writer.writerow(record)


def pct(value):
    return 'N/A' if value is None else f'{value:.1%}'


def display_report(summary):
    text = ['静态工具调用控制器：已注册的分组交叉验证', '生成时间：'+summary['created_utc'], '',
            '这是离线 held-out 策略重放：A/B/C/D 与工具报告在采集阶段已全部运行。这里的调用比例表示预测器在未参与训练的实例上会选择多少次调用，不表示采集阶段已经少调用了工具。',
            '隐藏态来自同一个 Q4_K_M Qwen 模型、精确 A 输入的最后 token、final output_norm 后/lm_head 前；单独提取是额外 forward，已计入组成成本。它不是独立语义 embedding 模型，也不是 BF16 原论文的完全复现。',
            '所有 scaler、PCA、分类器和阈值只用相应训练折。CWE、项目、家族和标签不进入特征；它们只用于训练标签或分组。Juliet 按 CWE 留出，PrimeVul 按泄漏连通组留出；PrimeVul official valid/test 未进入这轮结果。', '']
    body = ['<h1>静态工具调用控制器：分组交叉验证</h1>',
            '<p>这是离线 held-out 策略重放，使用全部真实采集的模型与工具结果；调用比例不是采集阶段已实现的节省。</p>',
            '<p>同模型最后输入 token 的 final output_norm 状态单独提取；额外 forward 计入成本。训练预处理与阈值只用训练折。</p>']
    acquisition = summary.get('research_acquisition_cost')
    if acquisition:
        note = (f'研究采集记录：模型请求时长相加 {acquisition["model_request_seconds_sum_overlapping_parallel_requests"]:.3f} 秒，'
                f'主工具进程时长相加 {acquisition["primary_tool_process_seconds_sum"]:.3f} 秒，'
                f'额外隐藏态请求时长相加 {acquisition["separate_hidden_state_request_seconds_sum"]:.3f} 秒。'
                '并发请求时间会重叠，这些相加值不是总墙钟时间；实际 run invocation 另存 JSON。')
        text += [note, '']
        body.append('<p>'+html.escape(note)+'</p>')
    translations = {'Never_A': '直接分析 A', 'Always_B': '总是二阶段 B', 'Review_C': '普通复核 C',
                    'ScanFirst_D': '总是先扫描 D', 'Tool_only': '工具单独判断', 'Native_request': '模型自报请求',
                    'Binary_LUE': '二分类收益预测', 'Three_class': '三分类收益预测', 'LNE': '需求预测 LNE',
                    'Direct_label_probe': '直接漏洞标签探针（诊断）'}
    for suite, item in summary['suites'].items():
        title = f'{suite}: {item["n"]} 个视图，{item["n_pairs"]} 个配对'
        classes = '实际效用标签：'+json.dumps(item['utility_labels'], ensure_ascii=False)+'。无效 A/B 不参与效用训练，但其测试实例仍保留。'
        text += [title, classes,
                 '策略\t严格正确/总\t严格漏报率\t严格误报率\t自然调用率\t配对两侧都对\t受训练模型覆盖\t全状态平均组成秒\t跳过常量回退特征后秒']
        body += ['<h2>'+html.escape(title)+'</h2>', '<p>'+html.escape(classes)+'</p>',
                 '<div class="table"><table><tr><th>策略</th><th>严格正确/总</th><th>漏报率</th><th>误报率</th><th>调用率</th><th>配对双对</th><th>训练覆盖</th><th>全状态组成秒</th><th>禁用回退头组成秒</th></tr>']
        for policy in POLICIES:
            m, cost = item['policies'][policy], item['costs'][policy]
            coverage = f'{item["trained_outer_test_coverage"][policy]}/{item["n"]}' if policy in LEARNED else '固定基线'
            values = [translations[policy], f'{m["correct"]}/{m["n"]} ({pct(m["accuracy"])})',
                      pct(m['FNR_strict_invalid_as_error']), pct(m['FPR_strict_invalid_as_error']),
                      pct(m['call_rate']), f'{m["pair_both_correct"]}/{m["paired_n"]}', coverage,
                      f'{cost["request_plus_execution_seconds"]["mean"]:.4f}',
                      f'{cost["deployment_necessary_composition_seconds"]["mean"]:.4f}']
            text.append('\t'.join(values))
            body.append('<tr>'+''.join('<td>'+html.escape(v)+'</td>' for v in values)+'</tr>')
        body.append('</table></div>')
        text += ['', '训练门槛与覆盖：']
        body.append('<h3>训练门槛与覆盖</h3><ul>')
        for policy in LEARNED:
            coverage = item['trained_outer_test_coverage'][policy]
            note = (f'{translations[policy]}：{coverage}/{item["n"]} 个测试实例由已训练头决策；'
                    f'{item["gate_fallback_outer_test_coverage"][policy]} 个为预先规定的回退。')
            text.append(note)
            body.append('<li>'+html.escape(note)+'</li>')
        body.append('</ul>')
        if item['trained_outer_test_coverage']['Three_class'] != item['n']:
            note = '三分类表格包含门槛失败后的 Never 回退，不能把整行都称为已训练三分类预测器的表现。'
            text.append(note)
            body.append('<p><strong>'+html.escape(note)+'</strong></p>')
        text += ['', '每个外层测试折：']
        body.append('<h3>逐折结果</h3><ul>')
        for fold in item['folds']:
            gates = {p: fold['heads'][p]['gate']['passed'] for p in LEARNED}
            note = 'fold '+fold['fold']+'；门槛通过='+json.dumps(gates, ensure_ascii=False)+'；三分类准确率='+pct(fold['test_metrics']['Three_class']['accuracy'])
            text.append(note)
            body.append('<li>'+html.escape(note)+'</li>')
        body.append('</ul>')
        text += ['', '配对分组 bootstrap（准确率差）：']
        body.append('<h3>分组 bootstrap：准确率差</h3><ul>')
        for name, comparison in item['uncertainty']['comparisons'].items():
            ci = comparison['paired_group_bootstrap_95_percentile_interval']
            note = name+f'：{comparison["accuracy_difference"]:+.3f}；95%区间 [{ci[0]:+.3f}, {ci[1]:+.3f}]；{comparison["n_groups"]} 组。'
            text.append(note)
            body.append('<li>'+html.escape(note)+'</li>')
        body.append('</ul>')
        text += [item['uncertainty']['note'], '']
        text += ['附加诊断：同一调用掩码把工具复核 B 换成普通复核 C（不重训、不调参）']
        body.append('<h3>附加诊断：同一调用掩码选择 C</h3><ul>')
        for policy in ROUTED_HEADS:
            control = item['same_mask_C_secondary']['policies'][policy]
            comparison = control['paired_comparison']
            cm = control['C_replacement_metrics']
            interval = comparison['paired_group_bootstrap_95_percentile_interval']
            cost = control['C_replacement_cost']['request_plus_execution_seconds']['mean']
            note = (translations[policy]+f'：保持同样 {control["n_calls"]} 次选择，换成 C 后正确 {cm["correct"]}/{cm["n"]}；'
                    f'原 B 准确率减 C={comparison["B_minus_same_mask_C_accuracy"]:+.3f}，'
                    f'95%区间 [{interval[0]:+.3f}, {interval[1]:+.3f}]；C 平均组成 {cost:.4f} 秒。')
            text.append(note)
            body.append('<li>'+html.escape(note)+'</li>')
        body.append('</ul>')
    notes = [
        '成本是已实测调用时长的反事实组成，不是现场执行完整路由器后的端到端延迟；源代码、报告缓存、两槽并行会影响时长。',
        '全状态组成成本保守计入全部单独隐藏态 forward/tokenization；另一列部署必要组成成本允许已知常量回退禁用路由头、跳过特征。训练头覆盖的全部测试点仍完整计额外 forward；该优化边界不是实测 live 路由收益。固定 Always/Never 等基线不需要特征提取。',
        '若 feature cost_complete=false，相关成本只是有日志记录部分的下界；不能宣称完整节省。',
        '无效模型或工具输出在严格准确率中算错，严格 FNR/FPR 把对应正/负无效样本保守算错；valid-only 指标另存 JSON。',
        '20例/5组是事前操作门槛，不代表足够统计功效；每个训练折单独判断，失败折不从测试集删除。',
        'Juliet 只有五个漏洞机制，CWE-group bootstrap 的推断能力有限；此结果不能证明能泛化到新漏洞机制。',
        'PrimeVul 是选取的长函数训练子集，函数依赖不完整、公开源码记忆和数据集标签噪声均限制结论；不是完整项目安全证明或官方测试集成绩。',
        '注册文件与门槛澄清原样保留，完整逐折训练 ID、调阈值记录、模型文件和特征哈希可追溯。',
        '直接漏洞标签探针只是诊断控制，不能称作工具收益预测器。',
    ]
    text += ['解释边界', *['- '+v for v in notes], '', '明细：summary.json、per_view.csv、per_view.json、models/。']
    body.append('<h2>解释边界</h2><ul>'+''.join('<li>'+html.escape(v)+'</li>' for v in notes)+'</ul>')
    page = ('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>静态工具调用控制器</title><style>body{max-width:1280px;margin:32px auto;padding:0 24px;font:16px/1.6 system-ui,"Microsoft YaHei",sans-serif;color:#182436}h1{font-size:27px}h2{margin-top:32px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;border-bottom:1px solid #dce2ea;padding:8px;vertical-align:top}th{background:#edf2f8;white-space:nowrap}.table{overflow:auto}p,li{max-width:1050px}</style><body>'+''.join(body)+'</body></html>')
    return '\n'.join(text)+'\n', page


def software_self_test(base):
    """Synthetic fixtures test code only; never read actual model verdicts."""
    versions = learning_imports()
    tests = []
    out = base/'controllers/software_test'
    out.mkdir(parents=True, exist_ok=True)
    with threadpool_limits(limits=1):
        rows = [{'truth': t, 'pair_id': str(i//2), 'utility': None} for i, t in enumerate([True, False, True, False])]
        score = metrics(rows, [True, False, None, True], [False]*4)
        assert score['correct'] == 2 and score['invalid_positive'] == 1 and score['FP'] == 1
        assert score['FNR_strict_invalid_as_error'] == .5
        tests.append('strict-invalid scoring and confusion counts')
        threshold_rows = [{'truth': bool(i%2), 'pair_id': str(i//2), 'utility': 'help',
                           'predictions': {'A': not bool(i%2), 'B': bool(i%2)}} for i in range(20)]
        threshold, _ = choose_threshold(threshold_rows, list(range(20)), [.25]*20, [-1]+[i/20 for i in range(21)])
        assert threshold == .2
        for row in threshold_rows:
            row['predictions']['A'] = row['truth']
        threshold, _ = choose_threshold(threshold_rows, list(range(20)), [.25]*20, [-1]+[i/20 for i in range(21)])
        assert threshold == 1
        tests.append('threshold objective and deterministic fewer-calls/larger-threshold ties')
        fixture = []
        rng = np.random.default_rng(1701)
        for cwe in (121, 122, 126, 134, 190):
            for family in range(10):
                for index in range(10):
                    truth = bool(index%2)
                    kind = ('help', 'harm', 'neutral')[(family+index)%3]
                    a = not truth if kind == 'help' else truth
                    b = not truth if kind == 'harm' else truth
                    fixture.append({'id': f'test-{cwe}-{family}-{index}', 'suite': 'juliet', 'truth': truth,
                                    'cwe': cwe, 'pair_id': f'{cwe}-{family}-{index//2}', 'group_id': f'{cwe}-{family}',
                                    'utility': kind, 'need': int(a != truth),
                                    'predictions': {'A': a, 'B': b, 'C': a, 'D': b},
                                    'results': {x: {'status': 'ok', 'parsed': {'vulnerable': v, 'request_tool': False}, 'seconds': .01}
                                                for x, v in [('A', a), ('B', b), ('C', a), ('D', b)]},
                                    'tool': {'status': 'ok', 'predicted_vulnerable': b, 'seconds': .001},
                                    'feature_seconds': .002, 'feature_cost_complete': True})
        X = rng.normal(size=(len(fixture), 32)).astype(np.float32)
        X[:, 0] += np.array([{'help': -3, 'harm': 3, 'neutral': 0}[r['utility']] for r in fixture])
        for name, train, test in outer_splits(fixture, 'juliet'):
            assert {fixture[i]['cwe'] for i in train}.isdisjoint({fixture[i]['cwe'] for i in test})
            assert {fixture[i]['group_id'] for i in train}.isdisjoint({fixture[i]['group_id'] for i in test})
            assert training_gate(fixture, train, 'three')['passed']
        tests.append('Juliet CWE isolation, family diversity gates and complete outer test partition')
        prime_fixture = [{**row, 'suite': 'primevul'} for row in fixture]
        for _, train, test in outer_splits(prime_fixture, 'primevul'):
            assert {prime_fixture[i]['group_id'] for i in train}.isdisjoint({prime_fixture[i]['group_id'] for i in test})
        tests.append('PrimeVul evaluation-group isolation')
        train = np.arange(100)
        model1, fit1 = fit_head(X, fixture, train, 'binary')
        shifted = X.copy()
        shifted[100:] += 10000
        model2, fit2 = fit_head(shifted, fixture, train, 'binary')
        assert fit1['scaler_n_samples_seen'] == 100
        assert np.array_equal(model1['scale'].mean_, model2['scale'].mean_)
        assert np.allclose(model1['pca'].components_, model2['pca'].components_)
        assert np.allclose(model1['lr'].coef_, model2['lr'].coef_)
        tests.append('held-out feature intervention cannot alter training scaler/PCA/classifier')
        no_diversity = [{**row, 'group_id': 'same-family'} for row in fixture]
        assert not training_gate(no_diversity, np.arange(len(fixture)), 'three')['passed']
        tests.append('diversity gate fails despite sufficient class counts')
        test_design = {'threshold_grid': [-1]+[i/20 for i in range(21)]}
        summary, views = evaluate_suite(fixture, X, 'juliet', test_design, out/'models')
        assert len(views) == 500 and summary['trained_outer_test_coverage']['Three_class'] == 500
        assert all(len(f['test_ids']) == 100 for f in summary['folds'])
        assert math.isclose(summary['costs']['Three_class']['separate_feature_seconds']['sum'], 1)
        assert all(v['controllers']['Three_class']['trained'] for v in views)
        for policy in ROUTED_HEADS:
            control = summary['same_mask_C_secondary']['policies'][policy]
            assert control['n_calls'] == summary['policies'][policy]['calls'] and control['same_call_mask']
            for row, original in zip(views, fixture):
                selected = original['predictions']['C' if row['calls'][policy] else 'A']
                assert row['same_mask_C_predictions'][policy] == selected
        tests.append('end-to-end synthetic nested-CV, model serialization, feature-cost accounting and 2000 group bootstrap')
        tests.append('secondary C replacement preserves every primary controller call mask without retraining')
        sparse = []
        for row in fixture:
            sparse.append({**row, 'utility': 'neutral', 'need': 0,
                           'predictions': {b: row['truth'] for b in BRANCHES}})
        sparse[0] = {**sparse[0], 'utility': None, 'need': None,
                     'predictions': {**sparse[0]['predictions'], 'A': None, 'B': None, 'C': None}}
        sparse_summary, sparse_views = evaluate_suite(sparse, X, 'juliet', test_design, out/'sparse_models')
        assert sparse_summary['n'] == 500 and sparse_summary['policies']['Three_class']['correct'] == 499
        assert sparse_summary['trained_outer_test_coverage']['Three_class'] == 0
        assert sparse_summary['trained_outer_test_coverage']['Binary_LUE'] == 0
        assert not any(v['calls']['Three_class'] for v in sparse_views)
        assert math.isclose(sparse_summary['costs']['Three_class']['deployment_necessary_composition_seconds']['sum'],
                            sparse_summary['costs']['Never_A']['request_plus_execution_seconds']['sum'])
        assert sparse_summary['costs']['Three_class']['request_plus_execution_seconds']['sum'] > sparse_summary['costs']['Never_A']['request_plus_execution_seconds']['sum']
        tests.append('sparse-class Never fallback retains invalid test views and distinguishes acquired versus unnecessary constant-route features')
        prime_summary, prime_views = evaluate_suite(prime_fixture, X, 'primevul', test_design, out/'prime_models')
        assert len(prime_views) == 500 and prime_summary['trained_outer_test_coverage']['Three_class'] == 500
        tests.append('PrimeVul nested four-inner/five-outer group CV end-to-end')
        synthetic = {'created_utc': now(), 'suites': {'SYNTHETIC_SOFTWARE_TEST_NOT_EXPERIMENT': summary}}
        text, page = display_report(synthetic)
        (out/'software_test_report.txt').write_text('SYNTHETIC SOFTWARE FIXTURE; NOT RESEARCH RESULTS\n'+text, encoding='utf-8')
        (out/'software_test_report.html').write_text(page.replace('<body>', '<body><p><strong>SYNTHETIC SOFTWARE FIXTURE; NOT RESEARCH RESULTS</strong></p>'), encoding='utf-8')
    result = {'kind': 'synthetic_software_tests_only_not_research_results', 'passed': True,
              'created_utc': now(), 'tests': tests, 'dependencies': versions,
              'actual_experiment_predictions_read': False}
    dump(out/'self_test.json', result)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def train(args):
    suites = list(SUITES) if args.suite == 'all' else [args.suite]
    state = readiness(args.base, suites, args.hidden_root)
    print(json.dumps({'progress': state}, indent=2))
    if not state['complete']:
        print('INCOMPLETE: progress only; no trained-controller report was created.')
        return
    design, registration = read_design(args.base)
    secondary_path = args.base/'controllers/secondary_same_mask_design.json'
    if not secondary_path.exists():
        raise RuntimeError('Secondary same-mask diagnostic must be registered before evaluation')
    registration.update(secondary_same_mask_path=str(secondary_path), secondary_same_mask_sha256=file_sha(secondary_path))
    proof_path = ROOT/'results/static_utility_hidden_probe_2026_11_07/probe_summary.json'
    proof = load(proof_path)
    if not all(proof.get(k) is True for k in ('last_pooling_matches_unpooled_final_token', 'causal_prefix_consistency',
                                             'same_template_on_generation_and_embedding_servers', 'identical_token_ids_on_generation_and_embedding_servers')):
        raise RuntimeError('Same-model final-input-token feature provenance probe is not verified')
    versions = learning_imports()
    output = args.output
    if (output/'summary.json').exists():
        raise RuntimeError('Controller report already exists; use a different --output to retain every run')
    data = []
    for suite in suites:
        rows, X, audit = load_experiment(args.base, suite, args.hidden_root)
        data.append((suite, rows, X, audit))
    output.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    summary = {'complete': False, 'created_utc': now(), 'mode': 'grouped_out_of_fold_offline_policy_replay',
               'registration': registration, 'design': design, 'dependency_versions': versions,
               'probe_path': str(proof_path), 'probe_sha256': file_sha(proof_path),
               'script_sha256': file_sha(Path(__file__)), 'suites': {}, 'input_audits': {},
               'feature_cost_note': 'Measured separate forward/tokenization cost is included; no free reuse of A internals. Composed deployment costs are offline counterfactual replay, not observed live end-to-end routing savings.'}
    summary['research_acquisition_cost'] = {
        'model_request_seconds_sum_overlapping_parallel_requests': sum(
            result.get('seconds', 0) for _, rows, _, _ in data for row in rows for result in row['results'].values()),
        'primary_tool_process_seconds_sum': sum(row['tool'].get('seconds', 0) for _, rows, _, _ in data for row in rows),
        'separate_hidden_state_request_seconds_sum': sum(row['feature_seconds'] for _, rows, _, _ in data for row in rows),
        'all_hidden_state_costs_complete': all(row['feature_cost_complete'] for _, rows, _, _ in data for row in rows),
        'main_invocation_records': [load(p) for p in sorted((args.base/'invocations').glob('*.json'))],
        'note': 'All branches and tool scans were actually acquired. Parallel request seconds overlap and are not wall time. Setup/loading/logging and supplementary tool scans or cold-cache controls are not included in these sums.'}
    all_views = []
    with threadpool_limits(limits=1):
        for suite, rows, X, audit in data:
            result, views = evaluate_suite(rows, X, suite, design, output/'models')
            summary['suites'][suite] = result
            summary['input_audits'][suite] = audit
            all_views.extend(views)
    summary.update(complete=True, finished_utc=now(), training_total_wall_seconds=time.perf_counter()-start)
    dump(output/'per_view.json', all_views)
    write_csv(output/'per_view.csv', all_views)
    dump(output/'summary.json', summary)
    text, page = display_report(summary)
    (output/'report_zh.txt').write_text(text, encoding='utf-8', newline='\n')
    (output/'report_zh.html').write_text(page, encoding='utf-8', newline='\n')
    print('CONTROLLERS COMPLETE:', output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', default='progress', choices=['progress', 'train', 'self-test', 'register-secondary'])
    parser.add_argument('--base', type=Path, default=BASE)
    parser.add_argument('--suite', choices=['all', *SUITES], default='all')
    parser.add_argument('--hidden-root', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    args.base = args.base.resolve()
    args.hidden_root = (args.hidden_root or args.base/'hidden_states').resolve()
    args.output = (args.output or args.base/'controllers').resolve()
    if args.action == 'progress':
        suites = SUITES if args.suite == 'all' else [args.suite]
        print(json.dumps(readiness(args.base, suites, args.hidden_root), indent=2))
    elif args.action == 'self-test':
        software_self_test(args.base)
    elif args.action == 'register-secondary':
        register_secondary(args.base)
    else:
        train(args)


if __name__ == '__main__':
    main()
