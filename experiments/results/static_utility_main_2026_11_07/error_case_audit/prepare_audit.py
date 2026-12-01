"""Freeze eight qualitative main-run error cases, then collect existing evidence.

Selection uses utility/report-type strata, not explanation quality. This is a
deliberately selected diagnostic audit, never a population-rate estimator.
"""
from pathlib import Path
import collections
import csv
import hashlib
import json
import random
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'results/static_utility_main_2026_11_07'
OUT = Path(__file__).resolve().parent


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')


def category(unit):
    tool = unit['tool_record']
    report = tool['normalized_report']
    if tool['status'] != 'ok':
        return 'failure_or_context_incomplete'
    if report.get('findings'):
        return 'target_scope_findings'
    if report.get('support_only_findings'):
        return 'no_target_finding_support_only'
    return 'no_qualified_finding'


def main():
    summary = load(BASE / 'analysis/summary.json')
    if not summary['complete']:
        raise RuntimeError('Complete main-run analysis required')
    rows = {(r['suite'], r['id']): r for r in csv.DictReader((BASE / 'analysis/per_case.csv').open(encoding='utf-8-sig', newline=''))}
    manifests = {suite: load(BASE / ('manifest_' + suite + '.json')) for suite in ('juliet', 'primevul')}
    units = {(suite, u['id']): u for suite, manifest in manifests.items() for u in manifest['units']}
    pools = collections.defaultdict(list)
    counts = collections.Counter()
    for key, unit in units.items():
        effect = rows[key]['B_effect']
        counts[(unit['suite'], effect, category(unit))] += 1
        if effect in ('help', 'harm'):
            pools[unit['suite'], effect, category(unit)].append(unit)
    rng = random.Random(1701)
    chosen, used = [], set()
    def take(suite, effect, report_category, avoid_group=None, avoid_flow=None):
        candidates = sorted(pools[suite, effect, report_category], key=lambda u: u['id'])
        rng.shuffle(candidates)
        candidates = [u for u in candidates if (suite, u['id']) not in used]
        diverse = [u for u in candidates if u['group_id'] != avoid_group and u['metadata'].get('flow') != avoid_flow]
        if avoid_group is not None and diverse:
            candidates = diverse
        if not candidates:
            raise RuntimeError('Predefined qualitative stratum is empty')
        unit = candidates[0]
        used.add((suite, unit['id']))
        chosen.append({'suite': suite, 'id': unit['id'], 'effect': effect,
                       'report_category': report_category, 'group_id': unit['group_id'],
                       'flow': unit['metadata'].get('flow')})
        return unit
    take('juliet', 'help', 'target_scope_findings')
    take('juliet', 'help', 'no_target_finding_support_only')
    first = take('juliet', 'harm', 'no_target_finding_support_only')
    take('juliet', 'harm', 'no_target_finding_support_only', first['group_id'], first['metadata']['flow'])
    take('primevul', 'help', 'target_scope_findings')
    take('primevul', 'help', 'no_qualified_finding')
    take('primevul', 'harm', 'target_scope_findings')
    take('primevul', 'harm', 'failure_or_context_incomplete')
    selection = {
        'created_utc': datetime.now(timezone.utc).isoformat(), 'seed': 1701, 'n': 8,
        'purpose': 'Two help and two harm cases per suite; deliberately varied report types, not representative sampling.',
        'selection_before_reading_case_explanations': True,
        'rule': 'Sort IDs within fixed utility/report strata, shuffle using Random(1701); Juliet second harm prefers another family and flow. No selection by how persuasive explanations look.',
        'main_summary_sha256': sha((BASE / 'analysis/summary.json').read_bytes()),
        'selected': chosen,
        'full_population_utility_report_type_counts': [dict(suite=s, effect=e, report_category=c, n=n)
                                                        for (s, e, c), n in sorted(counts.items())],
        'labels_or_main_results_modified': False,
    }
    selection_path = OUT / 'selection.json'
    if selection_path.exists():
        old = load(selection_path)
        for k, v in selection.items():
            if k not in ('created_utc', 'main_summary_sha256') and old.get(k) != v:
                raise RuntimeError('Refusing to change qualitative selection')
        selection = old
    else:
        dump(selection_path, selection)
    evidence = []
    for item in selection['selected']:
        unit = units[item['suite'], item['id']]
        branch_results = {}
        for branch in ('A', 'B', 'C', 'D'):
            path = BASE / 'model_raw' / item['suite'] / item['id'] / branch / 'result.json'
            raw = path.read_bytes()
            result = json.loads(raw)
            branch_results[branch] = {'result_path': path.relative_to(ROOT).as_posix(),
                                      'result_sha256': sha(raw), 'status': result['status'],
                                      'parsed': result.get('parsed')}
        files = []
        for file in unit['code_files']:
            raw = (ROOT / file['path']).read_bytes()
            if sha(raw) != file['sha256']:
                raise RuntimeError('Source changed')
            files.append({'path': file['path'], 'name': file['name'], 'sha256': file['sha256'],
                          'lines': len(raw.decode('utf-8-sig').splitlines())})
        report_path = BASE / unit['prompt_path'] / 'report.txt'
        raw = report_path.read_bytes()
        if sha(raw) != unit['report_sha256']:
            raise RuntimeError('Frozen report changed')
        evidence.append({**item, 'truth': unit['truth'], 'pair_id': unit['pair_id'],
                         'metadata': unit['metadata'], 'source_files': files,
                         'tool_status': unit['tool_record']['status'],
                         'tool_report_supplied_path': report_path.relative_to(ROOT).as_posix(),
                         'tool_report_supplied_sha256': sha(raw),
                         'tool_report_supplied_text': raw.decode('utf-8'),
                         'tool_record': unit['tool_record'], 'branches': branch_results})
    dump(OUT / 'evidence_private.json', evidence)
    print(json.dumps({'selection': selection['selected'], 'n': len(evidence)}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
