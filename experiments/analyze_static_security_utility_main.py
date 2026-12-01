"""Analyze frozen static-security tool-utility runs, without calling any model.

Default: print progress only until all 1,100 x 4 branches are terminal.
--allow-partial writes clearly marked progress and matched-cohort diagnostics
under analysis/partial; it never publishes a final full-population result.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import collections
import csv
import hashlib
import html
import io
import json
import math
import os
import random
import statistics
import sys
import zipfile
import xml.etree.ElementTree as ET
from functools import lru_cache

ROOT = Path(__file__).resolve().parent
BASE = ROOT / 'results/static_utility_main_2026_11_07'
BRANCHES = ('A', 'B', 'C', 'D')
EXPECTED = {'juliet': 500, 'primevul': 600}
TERMINAL = {'ok', 'format_error', 'skipped_due_to_A_format_error'}
RETRY = ('Return complete JSON only with the four required fields. Keep the explanation '
         'short enough to finish within the output limit.')
SUITE_NAMES = {'juliet': 'Juliet：完整选定入口／多文件合成基准',
               'primevul': 'PrimeVul：真实项目函数提取片段'}
POLICY_NAMES = {'A': 'A 直接判断', 'B': 'B 初判后读取真实报告',
                'C': 'C 普通自我复核', 'D': 'D 先扫描再独立判断',
                'tool': 'Cppcheck 单独筛查', 'self_request': 'A 自报需要报告则使用 B'}


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def exact_text(path):
    return Path(path).read_bytes().decode('utf-8')


@lru_cache(maxsize=None)
def source_line_stats(path):
    lines = Path(path).read_text(encoding='utf-8-sig').splitlines()
    return len(lines), sum(bool(line.strip()) for line in lines)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n',
                    encoding='utf-8', newline='\n')


def ratio(a, b):
    return a / b if b else None


def distribution(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return {'n': 0, 'sum': 0, 'min': None, 'median': None, 'mean': None, 'p95': None, 'max': None}
    return {'n': len(values), 'sum': sum(values), 'min': values[0],
            'median': statistics.median(values), 'mean': statistics.mean(values),
            'p95': values[math.ceil(.95 * len(values)) - 1], 'max': values[-1]}


def pct(value):
    return 'N/A' if value is None else f'{100 * value:.1f}%'


def number(value, places=3):
    return 'N/A' if value is None else f'{value:.{places}f}'


def progress():
    manifests, results, states = {}, {}, {}
    for suite, expected in EXPECTED.items():
        path = BASE / ('manifest_' + suite + '.json')
        if not path.exists():
            states[suite] = {'prepared': False, 'expected_units': expected,
                             'expected_branches': expected * 4, 'terminal_branches': 0}
            continue
        manifest = load(path)
        manifests[suite] = manifest
        counts = {b: collections.Counter() for b in BRANCHES}
        unreadable = []
        matched = 0
        for unit in manifest['units']:
            ident = unit['id']
            all_terminal = True
            for branch in BRANCHES:
                result_path = BASE / 'model_raw' / suite / ident / branch / 'result.json'
                if not result_path.exists():
                    counts[branch]['missing'] += 1
                    all_terminal = False
                    continue
                try:
                    result = load(result_path)
                    status = result.get('status', 'unknown')
                    counts[branch][status] += 1
                    if status in TERMINAL:
                        results[suite, ident, branch] = result
                    else:
                        all_terminal = False
                except (ValueError, OSError) as error:
                    counts[branch]['write_in_progress_or_unreadable'] += 1
                    unreadable.append({'id': ident, 'branch': branch, 'error': str(error)})
                    all_terminal = False
            matched += int(all_terminal)
        states[suite] = {'prepared': True, 'n_frozen_units': len(manifest['units']),
                         'expected_units': expected, 'expected_branches': expected * 4,
                         'terminal_branches': sum(sum(v[s] for s in TERMINAL) for v in counts.values()),
                         'matched_complete_units': matched,
                         'branches': {b: dict(c) for b, c in counts.items()}, 'unreadable': unreadable}
    complete = all(s.get('prepared') and s.get('n_frozen_units') == EXPECTED[name]
                   and s['terminal_branches'] == EXPECTED[name] * 4 for name, s in states.items())
    return manifests, results, {'utc': now(), 'complete': complete,
                                'expected_total_units': sum(EXPECTED.values()),
                                'expected_total_branches': sum(EXPECTED.values()) * 4,
                                'terminal_total_branches': len(results), 'suites': states}


class Audit:
    def __init__(self):
        self.checks = collections.Counter()
        self.failures = []
        self.files = {}

    def check(self, kind, condition, detail):
        self.checks[kind] += 1
        if not condition:
            self.failures.append({'kind': kind, 'detail': detail})

    def file(self, path, expected, kind):
        path = Path(path).resolve()
        if not path.is_relative_to(ROOT.resolve()):
            self.check(kind, False, 'Path outside workspace: ' + str(path))
            return b''
        if path not in self.files:
            try:
                raw = path.read_bytes()
                self.files[path] = (sha(raw), raw)
            except OSError as error:
                self.check(kind, False, str(path) + ': ' + str(error))
                return b''
        actual, raw = self.files[path]
        self.check(kind, actual == expected, {'path': str(path.relative_to(ROOT)),
                                             'expected': expected, 'actual': actual})
        return raw

    def summary(self):
        return {'all_pass': not self.failures, 'check_counts': dict(self.checks),
                'unique_files_hashed': len(self.files), 'failures': self.failures}


def neutral_paths(value):
    if isinstance(value, dict):
        return {key: (child.replace('\\', '/').rsplit('/', 1)[-1]
                      if key in ('file', 'file0') and isinstance(child, str) else neutral_paths(child))
                for key, child in value.items()}
    if isinstance(value, list):
        return [neutral_paths(child) for child in value]
    return value


def audit_raw_tool(suite, unit, audit):
    record = unit['tool_record']
    ident = suite + '/' + unit['id']
    prediction = record.get('predicted_vulnerable')
    audit.check('tool_prediction_type', prediction is None or type(prediction) is bool, ident)
    audit.check('failed_scan_not_safe', record['status'] == 'ok' or prediction is None, ident)
    if suite == 'primevul':
        path = ROOT / record['raw_paths']['stderr'].replace('\\', '/')
        raw = audit.file(path, record['raw_stderr_sha256'], 'raw_tool_xml_hash')
    else:
        path = ROOT / 'results/juliet_complex_2026_11_07/cppcheck' / unit['id'] / 'raw.xml'
        try:
            raw = path.read_bytes()
        except OSError as error:
            audit.check('raw_tool_xml_available', False, ident + ': ' + str(error))
            return
    if record['status'] in ('timeout', 'invalid_xml', 'process_error'):
        return
    try:
        xml = ET.fromstring(raw.decode('utf-8'))
        diagnostics = []
        for node in xml.findall('./errors/error'):
            locations = [dict(loc.attrib) for loc in node.findall('location')]
            if suite == 'juliet':
                for loc in locations:
                    loc['file'] = loc.get('file', '').replace('\\', '/').rsplit('/', 1)[-1]
            diagnostics.append({**node.attrib, 'locations': locations})
        audit.check('raw_tool_diagnostic_provenance', diagnostics == record['diagnostics'], ident)
    except (ValueError, ET.ParseError) as error:
        audit.check('raw_tool_diagnostic_provenance', False, ident + ': ' + str(error))


def audit_frozen(protocol, manifests, audit):
    settings = protocol['settings']
    settings_hash = sha(canonical(settings))
    audit.check('settings', settings_hash == protocol['settings_sha256'], 'Protocol settings digest')
    original_archive = None
    original_members = {}
    for suite, manifest in manifests.items():
        audit.check('manifest_size', len(manifest['units']) == EXPECTED[suite], suite)
        audit.check('manifest_settings', manifest['settings_sha256'] == settings_hash, suite)
        raw = audit.file(ROOT / manifest['source_manifest'], manifest['source_manifest_sha256'],
                         'dataset_manifest_hash')
        source_manifest = json.loads(raw.decode('utf-8-sig')) if raw else {}
        raw = audit.file(ROOT / manifest['tool_manifest'], manifest['tool_manifest_sha256'],
                         'tool_manifest_hash')
        tool_records = json.loads(raw.decode('utf-8-sig')) if raw else []
        tools = {r.get('id', r.get('unit_id')): r for r in tool_records}
        ids = [u['id'] for u in manifest['units']]
        audit.check('unique_ids', len(ids) == len(set(ids)), suite)
        if suite == 'juliet':
            archive_path = ROOT / 'data/juliet-1.3-mirror.zip'
            if source_manifest.get('source_archive_sha256'):
                audit.file(archive_path, source_manifest['source_archive_sha256'], 'original_archive_hash')
                original_archive = zipfile.ZipFile(archive_path)
                prefix = original_archive.namelist()[0].split('/')[0] + '/'
        for unit in manifest['units']:
            ident = suite + '/' + unit['id']
            audit.check('embedded_tool_record', unit['tool_record'] == tools.get(unit['id']), ident)
            audit_raw_tool(suite, unit, audit)
            metadata = unit['metadata']
            if suite == 'primevul':
                audit.file(ROOT / 'data/realworld_utility_2026_11_07' / metadata['source_path'],
                           metadata['raw_sha256'], 'original_function_hash')
            elif original_archive is not None:
                for original in metadata.get('original_files', []):
                    name = prefix + original['original_path']
                    if name not in original_members:
                        try:
                            original_members[name] = sha(original_archive.read(name))
                        except KeyError:
                            original_members[name] = None
                    audit.check('original_juliet_file_hash', original_members[name] == original['original_sha256'], name)
            prompt_dir = BASE / unit['prompt_path']
            code = audit.file(prompt_dir / 'code.txt', unit['code_prompt_sha256'], 'code_prompt_hash').decode('utf-8')
            a_user = audit.file(prompt_dir / 'A_user.txt', unit['A_user_sha256'], 'A_user_hash').decode('utf-8')
            audit.file(prompt_dir / 'A_formatted.txt', unit['A_formatted_sha256'], 'formatted_prompt_hash')
            report = audit.file(prompt_dir / 'report.txt', unit['report_sha256'], 'report_prompt_hash').decode('utf-8')
            audit.check('A_input_construction', a_user == code + '\nNo analyzer report is available. Give your initial security verdict.', ident)
            for file in unit['code_files']:
                raw_file = audit.file(ROOT / file['path'], file['sha256'], 'complete_visible_source_hash')
                language = 'cpp' if unit['language'] in ('cpp', 'c++') else 'c'
                fragment = ('\nFILE ' + file['name'] + ' (complete supplied source file)\n```' + language
                            + '\n' + raw_file.decode('utf-8-sig') + '\n```\n')
                audit.check('complete_file_present_in_prompt', fragment in code, ident + '/' + file['name'])
            if not unit.get('report_truncated'):
                expected_report = json.dumps(neutral_paths(unit['tool_record']['normalized_report']), ensure_ascii=False, indent=2)
                audit.check('genuine_complete_tool_feedback', report == expected_report, ident)
            else:
                audit.check('explicit_report_truncation', '[REPORT TRUNCATED:' in report, ident)
            audit.check('context_reserve', unit['A_prompt_tokens'] + settings['input_reserve_tokens']
                        <= settings['context_per_sequence'], ident)
    if original_archive is not None:
        original_archive.close()


def valid_parsed(value):
    return (isinstance(value, dict) and set(value) == {'vulnerable', 'confidence', 'request_tool', 'explanation'}
            and type(value['vulnerable']) is bool and type(value['request_tool']) is bool
            and type(value['confidence']) in (int, float) and 0 <= value['confidence'] <= 1
            and isinstance(value['explanation'], str))


def expected_messages(unit, branch, a, settings):
    directory = BASE / unit['prompt_path']
    initial = [{'role': 'system', 'content': settings['system']},
               {'role': 'user', 'content': exact_text(directory / 'A_user.txt')}]
    if branch == 'A':
        return initial
    report = exact_text(directory / 'report.txt')
    if branch == 'D':
        return [{'role': 'system', 'content': settings['system']}, {'role': 'user', 'content':
                 exact_text(directory / 'code.txt')
                 + '\nThe actual static-analyzer report follows. Give your security verdict:\n' + report}]
    if a is None or a.get('status') != 'ok':
        return None
    return initial + [{'role': 'assistant', 'content': a['content']},
                      {'role': 'user', 'content': settings['review_suffixes'][branch]
                       + (report if branch == 'B' else '')}]


def telemetry(unit, branch, result, a, settings, audit):
    if result['status'] == 'skipped_due_to_A_format_error':
        audit.check('valid_skip', branch in ('B', 'C') and a is not None
                    and a['status'] == 'format_error', unit['suite'] + '/' + unit['id'] + '/' + branch)
        return {'seconds': 0, 'attempts': 0, 'prompt_tokens': 0, 'completion_tokens': 0,
                'cached_tokens': 0, 'uncached_prefill_tokens': 0, 'prefill_seconds': 0,
                'decode_seconds': 0, 'non_stop_attempts': 0}
    directory = BASE / 'model_raw' / unit['suite'] / unit['id'] / branch
    expected = expected_messages(unit, branch, a, settings)
    ident = unit['suite'] + '/' + unit['id'] + '/' + branch
    audit.check('branch_has_valid_parent', expected is not None, ident)
    attempts = result.get('attempts', [])
    audit.check('format_retry_limit', 1 <= len(attempts) <= 2, ident)
    audit.check('request_signature', result.get('request_signature') == sha(canonical({
        'generation': settings['generation'], 'messages': expected})), ident)
    counters = {'seconds': result.get('seconds', 0), 'attempts': len(attempts),
                'prompt_tokens': 0, 'completion_tokens': 0, 'cached_tokens': 0,
                'uncached_prefill_tokens': 0, 'prefill_seconds': 0, 'decode_seconds': 0,
                'non_stop_attempts': 0}
    audit.check('all_attempt_times_counted', abs(counters['seconds'] - sum(x['seconds'] for x in attempts)) < 1e-6, ident)
    last_response = None
    for index, attempt in enumerate(attempts):
        request_path, response_path = directory / f'request_{index}.json', directory / f'response_{index}.json'
        try:
            request, response = load(request_path), load(response_path)
        except (ValueError, OSError) as error:
            audit.check('raw_attempt_available', False, ident + ': ' + str(error))
            continue
        last_response = response
        messages = expected if index == 0 else expected + [{'role': 'user', 'content': RETRY}]
        audit.check('exact_independent_branch_request', request == dict(settings['generation'], messages=messages), ident + f'/{index}')
        usage, timings = response.get('usage', {}), response.get('timings', {})
        audit.check('usage_matches_result', attempt.get('usage', {}) == usage, ident + f'/{index}')
        prompt_n, completion_n = usage.get('prompt_tokens', 0), usage.get('completion_tokens', 0)
        audit.check('actual_context_within_limit', 0 < prompt_n and prompt_n + completion_n
                    <= settings['context_per_sequence'], ident + f'/{index}')
        choice = response.get('choices', [{}])[0]
        audit.check('no_truncation_flag', response.get('truncated') is not True and choice.get('truncated') is not True, ident)
        counters['prompt_tokens'] += prompt_n
        counters['completion_tokens'] += completion_n
        counters['cached_tokens'] += usage.get('prompt_tokens_details', {}).get('cached_tokens', timings.get('cache_n', 0))
        counters['uncached_prefill_tokens'] += timings.get('prompt_n', 0)
        counters['prefill_seconds'] += timings.get('prompt_ms', 0) / 1000
        counters['decode_seconds'] += timings.get('predicted_ms', 0) / 1000
        counters['non_stop_attempts'] += int(choice.get('finish_reason') != 'stop')
    if result['status'] == 'ok':
        value = result.get('parsed')
        audit.check('valid_final_schema', valid_parsed(value), ident)
        if last_response is not None:
            choice = last_response['choices'][0]
            audit.check('valid_final_finish', choice.get('finish_reason') == 'stop', ident)
            audit.check('raw_final_content', choice['message']['content'] == result.get('content'), ident)
            try:
                parsed = json.loads(choice['message']['content'])
            except ValueError:
                parsed = None
            audit.check('raw_final_verdict', parsed == value, ident)
    return counters


def make_rows(manifest, results, settings, audit, require_all=False):
    rows = []
    suite = manifest['suite']
    for unit in manifest['units']:
        if not all((suite, unit['id'], b) in results for b in BRANCHES):
            if require_all:
                raise RuntimeError('Incomplete data passed to final analysis')
            continue
        branch_results = {b: results[suite, unit['id'], b] for b in BRANCHES}
        predictions = {b: (r['parsed']['vulnerable'] if r['status'] == 'ok' else None)
                       for b, r in branch_results.items()}
        tool = unit['tool_record']
        predictions['tool'] = tool.get('predicted_vulnerable')
        requested = (branch_results['A']['parsed']['request_tool']
                     if branch_results['A']['status'] == 'ok' else None)
        predictions['self_request'] = predictions['B'] if requested is True else predictions['A']
        costs = {b: telemetry(unit, b, r, branch_results['A'], settings, audit)
                 for b, r in branch_results.items()}
        rows.append({'id': unit['id'], 'suite': suite, 'truth': unit['truth'],
                     'pair_id': unit['pair_id'], 'group_id': unit['group_id'],
                     'metadata': unit['metadata'], 'predictions': predictions,
                     'statuses': {b: r['status'] for b, r in branch_results.items()},
                     'parsed': {b: r.get('parsed') for b, r in branch_results.items()},
                     'style_long': {b: bool(r.get('style_long_explanation')) for b, r in branch_results.items()},
                     'request_tool': requested, 'tool_status': tool['status'],
                     'tool_seconds': tool.get('seconds', 0), 'costs': costs,
                     'A_prompt_tokens': unit['A_prompt_tokens'],
                     'report_truncated': unit.get('report_truncated', False),
                     'raw_path': 'model_raw/' + suite + '/' + unit['id']})
    return rows


def metrics(rows, policy):
    tp = tn = fp = fn = invalid_positive = invalid_negative = 0
    pair_groups = collections.defaultdict(list)
    for row in rows:
        truth, prediction = row['truth'], row['predictions'][policy]
        pair_groups[row['pair_id']].append(row)
        if prediction is None:
            invalid_positive += int(truth)
            invalid_negative += int(not truth)
        else:
            tp += int(truth and prediction)
            tn += int(not truth and not prediction)
            fp += int(not truth and prediction)
            fn += int(truth and not prediction)
    n = len(rows)
    valid = tp + tn + fp + fn
    complete_pairs = [p for p in pair_groups.values() if len(p) == 2 and {r['truth'] for r in p} == {False, True}]
    valid_pairs = [p for p in complete_pairs if all(r['predictions'][policy] is not None for r in p)]
    both = sum(all(r['predictions'][policy] == r['truth'] for r in p) for p in complete_pairs)
    inverted = sum(all(r['predictions'][policy] != r['truth'] for r in p) for p in valid_pairs)
    return {'n': n, 'valid': valid, 'invalid': n - valid, 'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn,
            'invalid_positive': invalid_positive, 'invalid_negative': invalid_negative,
            'correct': tp + tn, 'accuracy_valid_only': ratio(tp + tn, valid),
            'accuracy_strict': ratio(tp + tn, n), 'FNR_valid_only': ratio(fn, tp + fn),
            'FPR_valid_only': ratio(fp, fp + tn), 'precision_valid_only': ratio(tp, tp + fp),
            'FNR_invalid_as_error': ratio(fn + invalid_positive, tp + fn + invalid_positive),
            'FPR_invalid_as_error': ratio(fp + invalid_negative, fp + tn + invalid_negative),
            'pairs': {'complete': len(complete_pairs), 'valid': len(valid_pairs),
                      'both_correct': both, 'inverted': inverted,
                      'strict_both_correct_rate': ratio(both, len(complete_pairs)),
                      'valid_both_correct_rate': ratio(both, len(valid_pairs)),
                      'incomplete_pair_ids': sum(len(p) != 2 for p in pair_groups.values())}}


def correct(row, policy):
    return row['predictions'][policy] is not None and row['predictions'][policy] == row['truth']


def transition(rows, branch):
    counts, help_groups, harm_groups = collections.Counter(), set(), set()
    for row in rows:
        if row['predictions']['A'] is None or row['predictions'][branch] is None:
            counts['invalid_pair'] += 1
            continue
        a, b = correct(row, 'A'), correct(row, branch)
        key = 'help' if not a and b else 'harm' if a and not b else 'neutral_correct' if a else 'neutral_wrong'
        counts[key] += 1
        if key == 'help':
            help_groups.add(row['group_id'])
        elif key == 'harm':
            harm_groups.add(row['group_id'])
    result = {k: counts[k] for k in ('help', 'harm', 'neutral_correct', 'neutral_wrong', 'invalid_pair')}
    result.update(neutral=counts['neutral_correct'] + counts['neutral_wrong'],
                  valid_pair_net=counts['help'] - counts['harm'],
                  strict_net=sum(correct(r, branch) - correct(r, 'A') for r in rows),
                  help_groups=len(help_groups), harm_groups=len(harm_groups))
    return result


def compare(rows, left, right):
    counts = collections.Counter()
    for row in rows:
        if row['predictions'][left] is None or row['predictions'][right] is None:
            counts['invalid_pair'] += 1
        else:
            a, b = correct(row, left), correct(row, right)
            counts['left_only_correct' if a and not b else 'right_only_correct' if b and not a
                   else 'both_correct' if a else 'both_wrong'] += 1
    return {**{k: counts[k] for k in ('left_only_correct', 'right_only_correct', 'both_correct', 'both_wrong', 'invalid_pair')},
            'strict_left_minus_right': sum(correct(r, left) - correct(r, right) for r in rows)}


def bootstrap_difference(rows, left, right, samples=2000):
    grouped = collections.defaultdict(lambda: [0, 0])
    for row in rows:
        grouped[row['group_id']][0] += int(correct(row, left)) - int(correct(row, right))
        grouped[row['group_id']][1] += 1
    groups = list(grouped.values())
    if len(groups) < 2:
        return {'groups': len(groups), 'samples': 0, 'interval95': None}
    rng = random.Random(1701)
    values = []
    for _ in range(samples):
        chosen = [groups[rng.randrange(len(groups))] for _ in groups]
        values.append(sum(v[0] for v in chosen) / sum(v[1] for v in chosen))
    values.sort()
    return {'groups': len(groups), 'samples': samples,
            'interval95': [values[int(.025 * (samples - 1))], values[int(.975 * (samples - 1))]],
            'scope': 'Exploratory grouped bootstrap on selected benchmark groups, not production-generalization inference.'}


def oracle(rows):
    a = sum(correct(r, 'A') for r in rows)
    b = sum(correct(r, 'B') for r in rows)
    needed = [r for r in rows if not correct(r, 'A') and correct(r, 'B')]
    maximum = sum(correct(r, 'A') or correct(r, 'B') for r in rows)
    return {'A_correct': a, 'B_correct': b, 'best_fixed_correct': max(a, b),
            'hindsight_either_correct': maximum, 'gain_over_best_fixed': maximum - max(a, b),
            'minimum_oracle_calls_for_either_accuracy': len(needed),
            'minimum_oracle_call_rate': ratio(len(needed), len(rows)),
            'minimum_calls_for_best_fixed_accuracy_only': max(0, max(a, b) - a),
            'observed_time_replay_seconds_for_either_accuracy': sum(r['costs']['A']['seconds'] for r in rows)
                + sum(r['tool_seconds'] + r['costs']['B']['seconds'] for r in needed),
            'note': 'Uses reference answers to choose calls; not a trained policy. Accuracy-only call lower bounds do not guarantee identical FNR/FPR. Cached request-time replay is not a measured deployed-router run.'}


def extra_review_control(rows):
    valid = [r for r in rows if all(r['predictions'][b] is not None for b in ('A', 'B', 'C'))]
    ac = sum(correct(r, 'A') or correct(r, 'C') for r in rows)
    abc = sum(any(correct(r, b) for b in ('A', 'B', 'C')) for r in rows)
    return {'valid_A_B_C_triples': len(valid),
            'B_unique_correction_A_and_C_wrong_valid': sum(not correct(r, 'A') and not correct(r, 'C') and correct(r, 'B') for r in valid),
            'C_unique_correction_A_and_B_wrong_valid': sum(not correct(r, 'A') and not correct(r, 'B') and correct(r, 'C') for r in valid),
            'strict_oracle_A_C_correct': ac, 'strict_oracle_A_B_C_correct': abc,
            'strict_extra_oracle_correct_from_B': abc - ac,
            'note': 'Secondary descriptive control for an extra reasoning round. It does not alter A/B utility labels, controller training targets or sample selection; one greedy paired comparison is not a universal causal attribution.'}


def policy_cost(row, policy):
    costs, tool = row['costs'], row['tool_seconds']
    if policy == 'tool':
        return {'request_seconds': 0, 'tool_seconds': tool, 'prompt_tokens': 0, 'completion_tokens': 0}
    branches = ['A'] if policy == 'A' else ['A', policy] if policy in ('B', 'C') else ['D']
    if policy == 'self_request':
        branches = ['A', 'B'] if row['request_tool'] is True else ['A']
    tool_cost = tool if policy in ('B', 'D') or (policy == 'self_request' and row['request_tool'] is True) else 0
    return {'request_seconds': sum(costs[b]['seconds'] for b in branches), 'tool_seconds': tool_cost,
            'prompt_tokens': sum(costs[b]['prompt_tokens'] for b in branches),
            'completion_tokens': sum(costs[b]['completion_tokens'] for b in branches)}


def cost_summary(rows):
    result = {'incremental_branches': {}, 'policies_observed_cost_replay': {}}
    fields = ('seconds', 'attempts', 'prompt_tokens', 'completion_tokens', 'cached_tokens',
              'uncached_prefill_tokens', 'prefill_seconds', 'decode_seconds', 'non_stop_attempts')
    for branch in BRANCHES:
        result['incremental_branches'][branch] = {f: distribution([r['costs'][branch][f] for r in rows]) for f in fields}
    for policy in POLICY_NAMES:
        values = [policy_cost(row, policy) for row in rows]
        result['policies_observed_cost_replay'][policy] = {
            field: distribution([v[field] for v in values]) for field in ('request_seconds', 'tool_seconds', 'prompt_tokens', 'completion_tokens')}
        result['policies_observed_cost_replay'][policy]['request_plus_tool_seconds'] = distribution([
            v['request_seconds'] + v['tool_seconds'] for v in values])
    result['model_request_seconds_sum'] = sum(r['costs'][b]['seconds'] for r in rows for b in BRANCHES)
    result['note'] = ('Two concurrent slots share a GPU. Request seconds include scheduling/queue wait; their sum is NOT wall time. '
                      'Online policy values replay observed cached requests, exclude model loading, dataset preparation, compilation, logging and routing overhead. '
                      'B is A+one scan+B, C is A+C, D is one scan+D; source/report acquisition for all branches is counted separately. '
                      'D is a fresh conversation but is measured after A and can reuse source-prefix cache warmed by A. Its D-only replay is warm-cache cost, not an independently measured cold scan-first deployment latency.')
    return result


def dataset_scope(manifest):
    units, suite = manifest['units'], manifest['suite']
    scope = {'n_frozen_units': len(units), 'n_pairs': len({u['pair_id'] for u in units}),
             'n_evaluation_groups': len({u['group_id'] for u in units}),
             'positive_labels': sum(u['truth'] for u in units),
             'A_full_prompt_tokens': distribution([u['A_prompt_tokens'] for u in units]),
             'report_tokens_before_clipping': distribution([u['raw_report_tokens'] for u in units]),
             'truncated_reports': sum(bool(u['report_truncated']) for u in units)}
    if suite == 'juliet':
        case_lines, support_lines, case_nonblank = [], [], []
        for unit in units:
            metadata = unit['metadata']
            case_paths = {file['path'] for file in metadata['code_files']}
            case_lines.append(metadata['case_lines'])
            support_lines.append(sum(source_line_stats(ROOT / file['path'])[0]
                                     for file in unit['code_files'] if file['path'] not in case_paths))
            case_nonblank.append(sum(source_line_stats(ROOT / file['path'])[1]
                                     for file in metadata['code_files']))
        source_summary = ROOT / 'results/juliet_complex_2026_11_07/dataset_summary.json'
        scope.update({'families': len({u['metadata']['family'] for u in units}),
                      'flows': dict(collections.Counter(u['metadata']['flow'] for u in units)),
                      'cwes': dict(collections.Counter(str(u['metadata']['cwe']) for u in units)),
                      'case_lines': distribution(case_lines), 'case_nonblank_lines': distribution(case_nonblank),
                      'shared_support_lines_per_view': distribution(support_lines),
                      'n_multifile_case_views': sum(u['metadata']['n_case_files'] > 1 for u in units),
                      'reported_structure_summary': load(source_summary) if source_summary.exists() else None,
                      'scope_note': 'Selected complete synthetic entry paths. Shared support LOC is reported separately and must not be represented as target-case complexity.'})
    else:
        cwe_counts = collections.Counter()
        for unit in units:
            value = unit['metadata'].get('cwe', [])
            cwe_counts.update(str(x) for x in (value if isinstance(value, list) else [value]))
        scope.update({'selection_project_names': len({u['metadata']['project'] for u in units}),
                      'canonical_repository_keys_including_unknown': len({u['metadata']['project_group'] for u in units}),
                      'original_function_lines': distribution([u['metadata']['original_lines'] for u in units]),
                      'official_extracted_snippet_lines': distribution([u['metadata']['original_lines'] for u in units]),
                      'visible_nonblank_code_lines': distribution([u['metadata']['nonblank_code_lines'] for u in units]),
                      'function_tokens': distribution([u['metadata']['token_count'] for u in units]),
                      'languages': dict(collections.Counter(u['language'] for u in units)),
                      'official_splits': dict(collections.Counter(u['metadata']['official_split'] for u in units)),
                      'cwe_counts': dict(sorted(cwe_counts.items())),
                      'cwe_count_note': 'A view may have several CWE tags; these categories are not disjoint. Small categories are count-only.',
                      'scope_note': 'Length-conditioned official-training-split function extracts with pre-registered comment/identifier blinding, preserving the as-provided declaration scope. Some official extracts omit upstream declaration-specifier/return-type lines; snippet LOC is not full upstream function-definition LOC. Not complete projects. Public code/pretraining and benchmark-label uncertainty remain.'})
    return scope


def full_tool_rows(manifest):
    return [{'truth': u['truth'], 'pair_id': u['pair_id'], 'predictions': {
        'tool': u['tool_record'].get('predicted_vulnerable')}} for u in manifest['units']]


def tool_metadata(suite, manifest):
    records = [u['tool_record'] for u in manifest['units']]
    result = {'full_population_metrics': metrics(full_tool_rows(manifest), 'tool'),
              'status_counts': dict(collections.Counter(r['status'] for r in records)),
              'process_seconds_sum': sum(r.get('seconds', 0) for r in records),
              'scope': 'Juliet case-file screening, support-only diagnostics excluded.' if suite == 'juliet'
                       else 'Standalone function screening without repository context; failures are invalid, not safe.'}
    if suite == 'primevul':
        primary = ROOT / 'results/primevul_utility_cppcheck_exhaustive_2026_11_07'
        initial = load(primary / 'summary_initial_scan.json')
        result.update({'primary_profile': 'exhaustive',
                       'complete_primary_scan_wall_seconds': initial['current_invocation_wall_seconds'],
                       'coverage_flags': dict(collections.Counter(x for r in records for x in r.get('coverage_flags', []))),
                       'exact_target_cwe_positive_views': sum(r.get('exact_cwe_flag') is True for r in records)})
        normal_path = ROOT / 'results/primevul_utility_cppcheck_2026_11_07/records.json'
        if normal_path.exists():
            normal = load(normal_path)
            by_id = {r['id']: r for r in normal}
            normal_rows = [{'truth': u['truth'], 'pair_id': u['pair_id'],
                            'predictions': {'tool': by_id[u['id']].get('predicted_vulnerable')}}
                           for u in manifest['units']]
            result['normal_supplement'] = {
                'records_sha256': sha(normal_path.read_bytes()), 'metrics': metrics(normal_rows, 'tool'),
                'process_seconds_sum': sum(r['seconds'] for r in normal),
                'complete_scan_wall_seconds': None,
                'wall_note': 'Initial run and one directory-permission retry were resumed; no single complete normal wall time is claimed.',
                'coverage_flags': dict(collections.Counter(x for r in normal for x in r.get('coverage_flags', []))),
                'prediction_differences_vs_exhaustive': sum(by_id[r['id']]['predicted_vulnerable'] != r['predicted_vulnerable'] for r in records)}
    else:
        compiles = load(ROOT / 'results/juliet_complex_2026_11_07/compile_records.json')
        result['compile_validation'] = {'n': len(compiles), 'successful': sum(r['status'] == 'ok' for r in compiles),
                                        'process_seconds_sum': sum(r['seconds'] for r in compiles),
                                        'source_executed_count': sum(bool(r.get('executed')) for r in compiles)}
        result['complete_primary_scan_wall_seconds'] = None
        result['wall_note'] = 'Per-process scan times recorded; no full wall time is inferred from their sum.'
    return result


def suite_summary(manifest, rows, complete, bootstrap_samples):
    policies = {p: metrics(rows, p) for p in POLICY_NAMES}
    effect = {branch: transition(rows, branch) for branch in ('B', 'C')}
    b = effect['B']
    constant_rows = [{'truth': u['truth'], 'pair_id': u['pair_id'],
                      'predictions': {'always_safe': False, 'always_vulnerable': True}}
                     for u in manifest['units']]
    current_constant_rows = [{'truth': r['truth'], 'pair_id': r['pair_id'],
                              'predictions': {'always_safe': False, 'always_vulnerable': True}} for r in rows]
    return {'name': SUITE_NAMES[manifest['suite']], 'suite': manifest['suite'],
            'cohort_scope': 'all_frozen_units' if complete else 'matched_completed_four_branch_subset_NOT_population_estimate',
            'n_evaluated': len(rows), 'evaluated_ids': [r['id'] for r in rows],
            'dataset': dataset_scope(manifest), 'policies': policies,
            'constant_baselines_full_frozen_population': {p: metrics(constant_rows, p) for p in ('always_safe', 'always_vulnerable')},
            'constant_baselines_evaluated_cohort': {p: metrics(current_constant_rows, p) for p in ('always_safe', 'always_vulnerable')},
            'A_to_review': effect, 'B_vs_C': compare(rows, 'B', 'C'),
            'extra_review_control_secondary': extra_review_control(rows),
            'hindsight_A_B': oracle(rows), 'costs': cost_summary(rows),
            'tool_full_frozen_population': tool_metadata(manifest['suite'], manifest),
            'style_long_explanation_counts': {branch: sum(r['style_long'][branch] for r in rows) for branch in BRANCHES},
            'self_request_calls': sum(r['request_tool'] is True for r in rows),
            'self_request_decision_unavailable': sum(r['request_tool'] is None for r in rows),
            'three_class_collection_gate': {'help': b['help'], 'harm': b['harm'],
                'help_groups': b['help_groups'], 'harm_groups': b['harm_groups'],
                'operational_gate_pass': b['help'] >= 20 and b['harm'] >= 20 and b['help_groups'] >= 5 and b['harm_groups'] >= 5,
                'note': 'Descriptive collection gate only; passing does not prove predictability or train any controller.'},
            'grouped_bootstrap_strict_accuracy_differences': {
                left + '_minus_' + right: bootstrap_difference(rows, left, right, bootstrap_samples)
                for left, right in (('B', 'A'), ('B', 'C'), ('D', 'A'))} if complete else {},
            'secondary_slice_note': 'Descriptive, non-causal slices only; never used as controller features or sample-selection criteria. Multi-CWE categories overlap; CWE groups below n=10 show counts only.',
            'breakdowns': {
                field: {str(value): ({'n': len(sub), 'performance_omitted_due_small_group': True}
                                     if field == 'cwe' and len(sub) < 10 else
                                     {'n': len(sub), 'policies': {p: metrics(sub, p) for p in POLICY_NAMES},
                                      'A_to_B': transition(sub, 'B')})
                        for value, sub in groups_by(rows, field).items()}
                for field in (('flow', 'n_case_files', 'cwe', 'tool_status', 'analysis_support')
                              if manifest['suite'] == 'juliet' else
                              ('original_loc_band', 'prompt_token_band', 'language', 'tool_status', 'analysis_support', 'cwe'))}}


def groups_by(rows, field):
    groups = collections.defaultdict(list)
    for row in rows:
        if field == 'original_loc_band':
            n = row['metadata']['original_lines']
            value = '80-149' if n < 150 else '150-299' if n < 300 else '300-599' if n < 600 else '>=600'
        elif field == 'prompt_token_band':
            n = row['A_prompt_tokens']
            value = '<=2000' if n <= 2000 else '2001-4000' if n <= 4000 else '4001-8000' if n <= 8000 else '>8000'
        elif field == 'analysis_support':
            value = 'usable_standalone_scan' if row['predictions']['tool'] is not None else 'failed_or_context_incomplete'
        else:
            value = row[field] if field == 'tool_status' else row['metadata'].get(field, 'unknown')
        for category in value if isinstance(value, list) else [value]:
            groups[str(category)].append(row)
    return dict(sorted(groups.items()))


def invocation_metadata():
    invocations = [load(p) for p in sorted((BASE / 'invocations').glob('*.json'))]
    return {'invocations': invocations,
            'recorded_invocation_wall_seconds_sum': sum(v.get('wall_seconds', 0) for v in invocations),
            'invocations_without_end_record': sum('wall_seconds' not in v for v in invocations),
            'note': 'Recorded invocation wall times are distinct from concurrent request-time sums. Open invocations have no completed wall duration; interrupted records may omit final cleanup.'}


def per_case_csv(rows):
    stream = io.StringIO(newline='')
    fields = ['suite', 'id', 'pair_id', 'group_id', 'truth', 'tool_status', 'request_tool', 'report_truncated']
    for p in POLICY_NAMES:
        fields += [p + '_prediction', p + '_correct']
    fields += ['B_effect', 'C_effect']
    for b in BRANCHES:
        fields += [b + '_status', b + '_seconds', b + '_prompt_tokens', b + '_completion_tokens', b + '_raw']
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        values = {k: row[k] for k in fields[:8]}
        for p in POLICY_NAMES:
            values[p + '_prediction'] = row['predictions'][p]
            values[p + '_correct'] = correct(row, p)
        for b in ('B', 'C'):
            a, prediction = row['predictions']['A'], row['predictions'][b]
            values[b + '_effect'] = ('invalid_pair' if a is None or prediction is None else
                                    'help' if not correct(row, 'A') and correct(row, b) else
                                    'harm' if correct(row, 'A') and not correct(row, b) else 'neutral')
        for b in BRANCHES:
            values[b + '_status'] = row['statuses'][b]
            values[b + '_seconds'] = row['costs'][b]['seconds']
            values[b + '_prompt_tokens'] = row['costs'][b]['prompt_tokens']
            values[b + '_completion_tokens'] = row['costs'][b]['completion_tokens']
            values[b + '_raw'] = row['raw_path'] + '/' + b + '/result.json'
        writer.writerow(values)
    return stream.getvalue()


def html_table(heads, rows):
    return ('<div class="scroll"><table><thead><tr>' + ''.join('<th>' + html.escape(str(x)) + '</th>' for x in heads)
            + '</tr></thead><tbody>' + ''.join('<tr>' + ''.join('<td>' + html.escape(str(x)) + '</td>' for x in row)
                                              + '</tr>' for row in rows) + '</tbody></table></div>')


def findings(s):
    p, b, c = s['policies'], s['A_to_review']['B'], s['A_to_review']['C']
    n, bounds = s['n_evaluated'], s['hindsight_A_B']
    if not n:
        return ['尚无四条分支共同完成的实例；本页不比较不同完成子集。']
    costs = s['costs']['policies_observed_cost_replay']
    return [
        f'真实报告 B 相对初判 A：帮助 {b["help"]}、损害 {b["harm"]}、无效配对 {b["invalid_pair"]}；全体严格净增量 {b["strict_net"]:+d}/{n}。普通复核 C 的严格净增量为 {c["strict_net"]:+d}/{n}。应结合 B/C 同例比较，不能把 B-A 的全部变化归因于工具证据。',
        f'先扫描再独立判断 D 的严格正确率 {pct(p["D"]["accuracy_strict"])}，两阶段 B 为 {pct(p["B"]["accuracy_strict"])}；缓存条件下请求加扫描的平均值分别为 {number(costs["D"]["request_plus_tool_seconds"]["mean"])} 和 {number(costs["B"]["request_plus_tool_seconds"]["mean"])} 秒。D 是部署基线，不能仅和较昂贵的两阶段工作流比较。',
        f'A/B 事后择优可答对 {bounds["hindsight_either_correct"]}/{n}，比最佳固定 A/B 多 {bounds["gain_over_best_fixed"]} 例；达到该上限至少需要 {bounds["minimum_oracle_calls_for_either_accuracy"]} 次事后已知有益调用。这只是可达上限，尚未训练或验证收益预测器。']


def render(summary, all_rows, partial=False):
    title = 'PARTIAL：静态安全工具效用实验进度' if partial else '静态安全工具效用：正式配对实验结果'
    text = [title, '生成时间：' + summary['analysis_utc'], '']
    body = ['<h1>' + title + '</h1>', '<p class="small">生成时间：' + summary['analysis_utc'] + '</p>']
    warnings = [
        '成绩表示与基准漏洞标签的一致性，不是漏洞存在/不存在的形式证明。Juliet 与 PrimeVul 独立报告，不混池算总准确率。',
        'PrimeVul 保留官方函数提取边界并统一盲化；部分片段缺上游返回类型/声明前缀，也缺项目调用者、类型、宏和实现上下文。解析失败不能当成安全。Juliet 的共享支持库行数单独列出，不能冒充目标案例复杂度。',
        '本分析器没有训练任何预测器，也没有声称已实现 hidden-state LUE。已注册的二分类／三分类策略比较须读取独立控制器产物；事后 oracle、自报 request_tool 与 confidence 都不能替代它。']
    if partial:
        warnings.insert(0, '本页为未完成实验的临时进度。以下模型成绩仅使用四条分支都达到终态的同一批实例；计算耗时和调度会影响纳入，不能用于总体结论或代表完整冻结样本。')
    for warning in warnings:
        text += [warning]
        body.append('<p class="notice">' + html.escape(warning) + '</p>')
    text += ['']
    progress_rows = [[suite, state.get('n_frozen_units', 0), state['terminal_branches'], state['expected_branches'],
                      state.get('matched_complete_units', 0)] for suite, state in summary['progress']['suites'].items()]
    body.append('<h2>覆盖进度</h2>' + html_table(['层', '冻结实例', '终态分支', '预期分支', '四分支共同完成实例'], progress_rows))
    text += ['覆盖进度', *['\t'.join(map(str, r)) for r in progress_rows], '']
    for suite in ('primevul', 'juliet'):
        if suite not in summary['suites']:
            continue
        s = summary['suites'][suite]
        text += [s['name'], '']
        body.append('<h2>' + html.escape(s['name']) + '</h2>')
        for finding in findings(s):
            text.append(finding)
            body.append('<p>' + html.escape(finding) + '</p>')
        ds = s['dataset']
        desc = (f'冻结 {ds["n_frozen_units"]} 个view／{ds["n_pairs"]} 对，{ds["n_evaluation_groups"]} 个实际评估组；本表模型共同完成子集 {s["n_evaluated"]} 例。'
                + ('目标案例行数 min/median/max=' + '/'.join(str(ds['case_lines'][x]) for x in ('min', 'median', 'max'))
                   + '；共享支持行数中位数=' + str(ds['shared_support_lines_per_view']['median']) + '，不并入目标行数。'
                   if suite == 'juliet' else '官方提取片段行数 min/median/max='
                   + '/'.join(str(ds['original_function_lines'][x]) for x in ('min', 'median', 'max'))
                   + '；可见非空代码行中位数=' + str(ds['visible_nonblank_code_lines']['median']) + '。')
                + '完整初始提示 tokens min/median/max=' + '/'.join(str(ds['A_full_prompt_tokens'][x]) for x in ('min', 'median', 'max')) + '。')
        text += [desc, '']
        body.append('<p class="small">' + html.escape(desc) + '</p>')
        constants = s['constant_baselines_full_frozen_population']
        baseline_note = (f'全冻结数据的标签基线：始终猜安全与始终猜有漏洞分别得到 {pct(constants["always_safe"]["accuracy_strict"])}、'
                         f'{pct(constants["always_vulnerable"]["accuracy_strict"])} 标签准确率，配对双对均为0。始终猜安全漏掉全部漏洞（FNR=100%），'
                         '始终猜有漏洞误报全部修复／安全片段（FPR=100%）；约50%的平衡标签准确率本身不是有效检测的证据。')
        if partial:
            cohort_constants = s['constant_baselines_evaluated_cohort']
            baseline_note += (f'当前四分支共同完成子集可能不平衡，其相应常数基线分别为 {pct(cohort_constants["always_safe"]["accuracy_strict"])}、'
                              f'{pct(cohort_constants["always_vulnerable"]["accuracy_strict"])}；临时表应与同子集基线比较，不能用全体50%替代。')
        text += [baseline_note, '']
        body.append('<p class="notice">' + html.escape(baseline_note) + '</p>')
        heads = ['策略', '严格正确/总', '有效准确率', '无效', 'TP', 'FN', 'FP', 'TN', 'FNR有效', 'FPR有效', '配对双对', '倒置对']
        values = []
        for policy, p in s['policies'].items():
            pairs = p['pairs']
            values.append([POLICY_NAMES[policy], f'{p["correct"]}/{p["n"]} ({pct(p["accuracy_strict"])})',
                           pct(p['accuracy_valid_only']), p['invalid'], p['TP'], p['FN'], p['FP'], p['TN'],
                           pct(p['FNR_valid_only']), pct(p['FPR_valid_only']),
                           f'{pairs["both_correct"]}/{pairs["complete"]}', pairs['inverted']])
        body.append(html_table(heads, values))
        text += ['\t'.join(heads), *['\t'.join(map(str, row)) for row in values], '']
        heads = ['复核', '帮助', '损害', '均对', '均错', '无效配对', '有效配对净增量', '全体严格净增量', '帮助/损害组数']
        values = [[b, v['help'], v['harm'], v['neutral_correct'], v['neutral_wrong'], v['invalid_pair'],
                   v['valid_pair_net'], v['strict_net'], str(v['help_groups']) + '/' + str(v['harm_groups'])]
                  for b, v in s['A_to_review'].items()]
        body.append('<h3>与初判逐例比较</h3>' + html_table(heads, values))
        text += ['与初判逐例比较', '\t'.join(heads), *['\t'.join(map(str, row)) for row in values], '']
        bc = s['B_vs_C']
        compare_text = (f'B/C 有效配对中：B对C错 {bc["left_only_correct"]}，C对B错 {bc["right_only_correct"]}，均对 {bc["both_correct"]}，均错 {bc["both_wrong"]}，无效配对 {bc["invalid_pair"]}。'
                        f'A 自报请求工具 {s["self_request_calls"]}/{s["n_evaluated"]}，决策不可用 {s["self_request_decision_unavailable"]}。')
        text += [compare_text, '']
        body.append('<p>' + html.escape(compare_text) + '</p>')
        control = s['extra_review_control_secondary']
        control_text = (f'额外思考次要诊断：在 {control["valid_A_B_C_triples"]} 个有效 A/B/C 配对中，A/C均错而B对 {control["B_unique_correction_A_and_C_wrong_valid"]} 例；'
                        f'A/B均错而C对 {control["C_unique_correction_A_and_B_wrong_valid"]} 例。全体严格事后上限 oracle(A,C)={control["strict_oracle_A_C_correct"]}，'
                        f'oracle(A,B,C)={control["strict_oracle_A_B_C_correct"]}；B额外覆盖 {control["strict_extra_oracle_correct_from_B"]} 例。该诊断不改变正式效用标签或训练目标。')
        text += [control_text, '']
        body.append('<p>' + html.escape(control_text) + '</p>')
        heads = ['策略', '请求+扫描平均秒', '请求+扫描中位秒', '输入token合计(含缓存)', '输出token合计']
        values = [[POLICY_NAMES[p], number(v['request_plus_tool_seconds']['mean']),
                   number(v['request_plus_tool_seconds']['median']), v['prompt_tokens']['sum'], v['completion_tokens']['sum']]
                  for p, v in s['costs']['policies_observed_cost_replay'].items()]
        body.append('<h3>已加载模型、既定缓存条件下的成本回放</h3>' + html_table(heads, values))
        text += ['成本回放', '\t'.join(heads), *['\t'.join(map(str, row)) for row in values], s['costs']['note'], '']
        body.append('<p class="small">' + html.escape(s['costs']['note']) + '</p>')
        tool = s['tool_full_frozen_population']
        tool_text = (f'全冻结数据的真实工具基线：{tool["status_counts"]}；进程时间合计 {number(tool["process_seconds_sum"])} 秒。'
                     + (f'独立记录的完整扫描 wall={number(tool["complete_primary_scan_wall_seconds"])} 秒。' if tool.get('complete_primary_scan_wall_seconds') is not None else '没有从进程时间合计推断扫描wall。'))
        text += [tool_text, tool['scope'], '']
        body.append('<p>' + html.escape(tool_text + tool['scope']) + '</p>')
        if suite == 'primevul' and 'normal_supplement' in tool:
            note = ('normal 的分支上限提示与 exhaustive 全量复扫均保留；两配置预测不同实例数='
                    + str(tool['normal_supplement']['prediction_differences_vs_exhaustive']) + '。该配置调整依据实际覆盖诊断，在正式模型运行前固定，没有按模型收益挑选样本。')
            text += [note, '']
            body.append('<p>' + html.escape(note) + '</p>')
        body.append('<details><summary>描述性分层结果：长度／结构／工具支持状态／CWE</summary><p class="small">'
                    + html.escape(s['secondary_slice_note']) + '</p>')
        text += ['描述性分层结果', s['secondary_slice_note']]
        slice_heads = ['分层', '类别', 'n', 'A严格准确率', 'B严格准确率', 'C严格准确率', 'D严格准确率', '工具严格准确率', '帮助/损害']
        slice_values = []
        for field, values in s['breakdowns'].items():
            for label, v in values.items():
                if 'policies' not in v:
                    slice_values.append([field, label, v['n'], '仅计数：n<10', '', '', '', '', ''])
                else:
                    slice_values.append([field, label, v['n'],
                                         *[pct(v['policies'][p]['accuracy_strict']) for p in ('A', 'B', 'C', 'D', 'tool')],
                                         str(v['A_to_B']['help']) + '/' + str(v['A_to_B']['harm'])])
        body.append(html_table(slice_heads, slice_values) + '</details>')
        text += ['\t'.join(slice_heads), *['\t'.join(map(str, row)) for row in slice_values], '']
        examples = [r for r in all_rows if r['suite'] == suite and r['predictions']['A'] is not None
                    and r['predictions']['B'] is not None and correct(r, 'A') != correct(r, 'B')][:12]
        if examples:
            body.append('<details><summary>查看部分帮助／损害实例（只作定性追溯）</summary><ul>')
            for row in examples:
                effect = '帮助' if correct(row, 'B') else '损害'
                relative = '../' if not partial else '../../'
                link = relative + row['raw_path']
                body.append('<li>' + html.escape(row['id'] + '：' + effect) + ' — '
                            + ' / '.join('<a href="' + html.escape(link + '/' + b + '/result.json', quote=True) + '">' + b + '原始结果</a>' for b in BRANCHES) + '</li>')
            body.append('</ul></details>')
    audit = summary['integrity']
    conclusion = ('哈希、请求与上下文审计全部通过=' + str(audit['all_pass']) + '；检查项=' + str(audit['check_counts'])
                  + '。所有原始模型请求/响应、报告和源码均可追溯。')
    body.append('<h2>审计与计时边界</h2><p>' + html.escape(conclusion) + '</p>')
    text += [conclusion, '']
    costs = summary['model_invocations']
    wall = '记录到的运行调用wall合计=' + number(costs['recorded_invocation_wall_seconds_sum']) + '秒，尚未结束记录的调用=' + str(costs['invocations_without_end_record']) + '。并行请求秒数不能当作wall或GPU小时。'
    body.append('<p>' + html.escape(wall) + '</p>')
    text += [wall, '', '指标说明', *['- ' + v for v in summary['metric_notes']], '', '限制', *['- ' + v for v in summary['limitations']]]
    for title_, values in [('指标说明', summary['metric_notes']), ('限制', summary['limitations'])]:
        body.append('<h2>' + title_ + '</h2><ul>' + ''.join('<li>' + html.escape(v) + '</li>' for v in values) + '</ul>')
    if summary['external_controller_results']:
        body.append('<h2>外部提供的控制器结果</h2><p>以下是独立文件，训练过程未由本分析器核验，不混入上述固定策略成绩。</p><pre>'
                    + html.escape(json.dumps(summary['external_controller_results'], ensure_ascii=False, indent=2)) + '</pre>')
        text += ['', '外部控制器结果（独立、训练过程未由本分析器核验）', json.dumps(summary['external_controller_results'], ensure_ascii=False, indent=2)]
    if summary['cost_control_artifact']:
        body.append('<details><summary>独立冷prompt／工作流内缓存成本校准（不重标主结果）</summary><pre>'
                    + html.escape(json.dumps(summary['cost_control_artifact'], ensure_ascii=False, indent=2)) + '</pre></details>')
        text += ['', '独立成本校准附件（按其自身状态；不改主accuracy或效用标签）',
                 json.dumps(summary['cost_control_artifact'], ensure_ascii=False, indent=2)]
    if summary['controller_registration']:
        body.append('<h2>二分类／三分类学习策略注册</h2><p>主要学习策略比较的注册和门槛澄清如下；本页固定策略与事后上限不替代正式控制器验证。</p><ul>')
        text += ['', '二分类／三分类学习策略注册']
        for item in summary['controller_registration']:
            relative = '../../' if partial else '../'
            body.append('<li><a href="' + relative + html.escape(item['path'], quote=True) + '">'
                        + html.escape(item['path']) + '</a> — SHA256 ' + item['sha256'] + '</li>')
            text.append(item['path'] + ' SHA256 ' + item['sha256'])
        body.append('</ul>')
    if summary['realworld_pair_audit']:
        relative = '../../' if partial else '../'
        audit_info = summary['realworld_pair_audit']
        note = ('10组预先按LOC分层抽取的配对已独立做来源/语义审计；这不是总体标签准确率估计。'
                '部分官方片段省略上游声明前缀。主实验输入曾沿用supplied-in-full表述，实际仅保证给定的官方提取片段未再裁剪；'
                '完整声明或项目上下文不在该保证内。冻结输入、工具结果和参考标签均保持原样。')
        body.append('<h2>真实代码配对的独立数据审计</h2><p>' + html.escape(note) + '</p><p><a href="'
                    + relative + 'realworld_pair_audit/report_zh.txt">10组配对审计报告</a> / <a href="'
                    + relative + 'realworld_pair_audit/audit_summary.json">机器可读审计与来源证据</a>'
                    + (' / <a href="' + relative + 'source_scope_amendment.json">主输入材料边界澄清</a>'
                       if (BASE / 'source_scope_amendment.json').exists() else '') + '</p>')
        text += ['', note, '配对审计：realworld_pair_audit/report_zh.txt；SHA256 ' + audit_info['sha256']]
    if summary.get('error_case_audit'):
        relative = '../../' if partial else '../'
        note = ('help/harm是按固定benchmark标签的一次回答变化，不自动等于真实目标漏洞的收益/损害：'
                '正确布尔值可能引用无关告警，修复侧仍可能有其它问题，分析失败后的低置信度false也不能称为确认安全。'
                '8个定性选例保留完整报告、源码定位、配对差异和四分支解释，不估计总体原因比例。')
        body.append('<h2>标签收益与真实安全收益的边界</h2><p>' + html.escape(note) + '</p><p><a href="'
                    + relative + 'error_case_audit/report_zh.txt">8例源码与解释审计</a> / <a href="'
                    + relative + 'error_case_audit/audit_summary.json">完整结构化证据</a></p>')
        text += ['', note, '错误案例审计：error_case_audit/report_zh.txt']
    body.append('<p class="small">机器可读汇总：summary.json（进度页为progress_summary.json）；逐例结果：per_case.csv。无网络脚本依赖。</p>')
    css = ('body{max-width:1400px;margin:32px auto;padding:0 24px;font:16px/1.7 system-ui,"Microsoft YaHei",sans-serif;color:#172638;background:#f8fafc}'
           'h1{font-size:30px}h2{margin-top:34px;font-size:23px}h3{font-size:17px}p,li{max-width:1150px}.small{font-size:13px;color:#57687a}'
           '.notice{padding:10px 14px;background:#fff8e6;border-left:4px solid #c58b18}.scroll{overflow:auto;background:white;border:1px solid #dce3eb;border-radius:8px}'
           'table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:9px 10px;border-bottom:1px solid #e5ebf1;text-align:left;vertical-align:top}th{white-space:nowrap;background:#edf3f8}'
           'pre{white-space:pre-wrap;font-size:12px}details{margin-top:14px}@media print{body{margin:0;padding:0;font-size:11px}.scroll{overflow:visible}th,td{padding:4px}h2,h3{break-after:avoid}}')
    page = ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'
            + html.escape(title) + '</title><style>' + css + '</style></head><body>' + ''.join(body) + '</body></html>')
    return '\n'.join(text) + '\n', page


def main():
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-partial', action='store_true')
    parser.add_argument('--bootstrap', type=int, default=2000)
    parser.add_argument('--controller-json', type=Path, action='append', default=[])
    args = parser.parse_args()
    if args.bootstrap < 100:
        raise SystemExit('--bootstrap must be at least 100')
    manifests, results, state = progress()
    print(json.dumps(state, ensure_ascii=False, indent=2), flush=True)
    if not state['complete'] and not args.allow_partial:
        print('INCOMPLETE: progress only; no final or partial report written.', flush=True)
        return
    if not manifests:
        print('NOT PREPARED: no frozen manifests, no report written.', flush=True)
        return
    protocol = load(BASE / 'protocol.json')
    audit = Audit()
    audit_frozen(protocol, manifests, audit)
    suites, all_rows = {}, []
    for suite, manifest in manifests.items():
        rows = make_rows(manifest, results, protocol['settings'], audit, state['complete'])
        suites[suite] = suite_summary(manifest, rows, state['complete'], args.bootstrap)
        all_rows.extend(rows)
    integrity = audit.summary()
    if not integrity['all_pass']:
        print(json.dumps({'AUDIT_FAILED': integrity}, ensure_ascii=False, indent=2), flush=True)
        raise SystemExit('Refusing to publish results: frozen source/tool/request integrity failed. No data were modified.')
    external = [{'path': str(p.resolve()), 'sha256': sha(p.read_bytes()), 'result': load(p)} for p in args.controller_json]
    control_path = BASE / 'cost_control/summary.json'
    pair_audit_path = BASE / 'realworld_pair_audit/audit_summary.json'
    error_audit_path = BASE / 'error_case_audit/audit_summary.json'
    summary = {
        'analysis_utc': now(), 'complete': state['complete'],
        'status': 'COMPLETE' if state['complete'] else 'PARTIAL_NOT_FINAL',
        'progress': state, 'protocol': protocol, 'integrity': integrity,
        'suites': suites, 'model_invocations': invocation_metadata(),
        'predictor_trained_by_this_analyzer': False, 'external_controller_results': external,
        'cost_control_artifact': ({'path': 'cost_control/summary.json', 'sha256': sha(control_path.read_bytes()),
                                  'result': load(control_path)} if control_path.exists() else None),
        'realworld_pair_audit': ({'path': 'realworld_pair_audit/audit_summary.json',
                                  'sha256': sha(pair_audit_path.read_bytes()),
                                  'source_provenance': load(pair_audit_path)['source_provenance'],
                                  'reference_labels_changed': False} if pair_audit_path.exists() else None),
        'error_case_audit': ({'path': 'error_case_audit/audit_summary.json',
                             'sha256': sha(error_audit_path.read_bytes()), 'n_qualitative_cases': 8,
                             'metric_level_harm_not_automatically_real_security_harm': True}
                            if error_audit_path.exists() else None),
        'controller_registration': [{'path': p.name, 'sha256': sha(p.read_bytes()), 'registration': load(p)}
                                    for p in (BASE / 'controller_preregistration.json', BASE / 'controller_gate_clarification.json') if p.exists()],
        'metric_notes': [
            'Accuracy is agreement with benchmark binary vulnerability labels. Valid-only excludes unusable outputs; strict accuracy counts them as errors.',
            'TP/TN/FP/FN refer only to usable boolean predictions. Invalid-positive/negative cases are separate; invalid-as-error FNR/FPR are operational error rates, not extra observed boolean predictions.',
            'A pair is correct only when both vulnerability and fix/safe views are correct; inverted means both valid predictions are reversed. Partial cohorts may contain incomplete pairs.',
            'Help/harm/neutral uses valid A/B or A/C pairs only. Valid-pair net=help-harm; strict net=all-case correct-count change with invalid counted as wrong.',
            'Self-request means A self-reports needing a static report, then uses B if requested, otherwise A. A was not given Cppcheck-specific capability or cost information; this is neither a sufficiently optimized native-agent router nor a trained utility controller. Invalid A supplies no decision.',
            'Grouped bootstrap uses Juliet family / PrimeVul evaluation-group resampling; intervals are exploratory for this selected dataset. No pooling of the two suites.',
            'Tool-only means qualifying security-warning screening in the target code scope. It is not verified CWE/localization identification. PrimeVul parse/context errors are invalid, not safe.',
            'Observed online costs replay cached concurrent request times and one tool process per required call. Compilation, model load, logging, environment setup and eventual controller overhead are separate.'],
        'limitations': [v.replace('PrimeVul complete natural functions', 'PrimeVul official function extracts (some omit upstream declaration prefixes)')
                        for v in protocol['settings']['limitations']] + [
            'A completed view count is not an independent project count; related pairs and variants remain grouped.',
            'Frozen main prompts used supplied-in-full wording for the supplied files. Independent audit found some official PrimeVul extracts omit an upstream return-type/declaration-prefix line. Inputs and labels remain as-provided; the report makes no complete-declaration or complete-project claim.',
            'The tool normal/exhaustive comparison was decided from actual coverage diagnostics before formal model inference; unchanged outcomes remain a substantive negative finding.',
            'An oracle uses reference answers to select calls. Neither oracle correctness nor replayed call savings establishes an achievable learned policy.',
            'Help/harm labels describe one greedy answer under this fixed model, prompt and tool configuration; they are not intrinsic code properties or universal tool-need labels. Formal multi-seed utility stability was not measured.',
            'Metric-level help/harm is not automatically real security help/harm: correct benchmark labels can rest on unrelated warnings, fixed functions can contain additional issues, and low-confidence unknown explanations can be forced into a boolean verdict. See the qualitative source/report audit.',
            'CUDA kernels and continuous batching do not guarantee byte-for-byte cross-hardware generation reproducibility. Independent cost-control repeat outputs remain cost-only by default and do not retune or relabel main outcomes.',
            'Long explanations are style flags only. The analysis never modifies source, tool outputs or model results.'],
    }
    directory = BASE / 'analysis' if state['complete'] else BASE / 'analysis/partial'
    directory.mkdir(parents=True, exist_ok=True)
    stem = 'summary' if state['complete'] else 'progress_summary'
    dump(directory / (stem + '.json'), summary)
    (directory / 'per_case.csv').write_text(per_case_csv(all_rows), encoding='utf-8-sig', newline='')
    text, page = render(summary, all_rows, not state['complete'])
    (directory / 'report_zh.txt').write_text(text, encoding='utf-8', newline='\n')
    (directory / 'report_zh.html').write_text(page, encoding='utf-8', newline='\n')
    print(('COMPLETE' if state['complete'] else 'PARTIAL ONLY') + ': ' + str(directory), flush=True)


if __name__ == '__main__':
    main()
