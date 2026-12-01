"""Secondary declaration-completeness sensitivity test, separate from main data.

The 10 audit pairs were selected without model scores. All 40 original/restored
inputs receive identical task wording and zero source-prefix-cache requests.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import collections
import json
import random
import time
import static_security_utility_main as engine

ROOT = Path(__file__).resolve().parent
MAIN = ROOT/'results/static_utility_main_2026_11_07'
DATA = ROOT/'data/realworld_declaration_control_2026_11_07'
OUT = MAIN/'declaration_model_control'
TOOL = MAIN/'realworld_pair_audit/declaration_control/records.json'
INTRO = (
    'Assess the target function-level source extract below from a real C/C++ project. '
    'The surrounding project, headers and callers are not supplied. The extract may '
    'omit declaration context; do not invent validation or dependencies. Judge concrete '
    'security behavior in the target based on the evidence shown.\n'
)


def setup(url):
    cfg = engine.load(MAIN/'protocol.json')['settings']
    engine.URL = url
    engine.OUT = OUT
    engine.SYSTEM = cfg['system']
    engine.SUFFIXES = cfg['review_suffixes']
    engine.GEN = dict(cfg['generation'], cache_prompt=False)
    return cfg


def scrub_report(report, name):
    if isinstance(report, dict):
        return {k: (name if k in ('file', 'file0', 'source_file') and isinstance(v, str)
                    else scrub_report(v, name)) for k, v in report.items()}
    if isinstance(report, list):
        return [scrub_report(v, name) for v in report]
    return report


def prepare(args):
    cfg = setup(args.url)
    target = OUT/'manifest.json'
    if target.exists():
        print('Declaration control already frozen:', engine.load(target)['n'])
        return
    manifest_path = DATA/'manifest.json'
    manifest = engine.load(manifest_path)
    tool_records = {r['id']: r for r in engine.load(TOOL)}
    units = manifest['units']
    if len(units) != 40:
        raise RuntimeError('Expected all 20 original and 20 restored audit inputs')
    rng = random.Random(1701)
    rows = []
    for unit in units:
        ident = unit['id']
        source = DATA/unit['view_path']
        raw = source.read_bytes()
        if engine.sha(raw) != unit['view_sha256']:
            raise RuntimeError('Control source changed: '+ident)
        lang = unit['language']
        name = 'unit.cpp' if lang in ('cpp', 'c++') else 'unit.c'
        files = [{'name': name, 'path': source.relative_to(ROOT).as_posix(), 'sha256': unit['view_sha256']}]
        body = INTRO+'\nFILE '+name+'\n```'+('cpp' if lang in ('cpp', 'c++') else 'c')+'\n'+raw.decode('utf-8-sig')+'\n```\n'
        tool = dict(tool_records[ident])
        tool['normalized_report'] = scrub_report(tool['normalized_report'], name)
        report, clipped, report_n = engine.report_text({'tool_record': tool})
        a_user = body+'\nNo analyzer report is available. Give your initial security verdict.'
        prompt = engine.formatted([{'role': 'system', 'content': engine.SYSTEM}, {'role': 'user', 'content': a_user}])
        count = len(engine.tokens(prompt))
        if count+6500 > 32768:
            raise RuntimeError('Complete control input too long; refusing truncation')
        path = OUT/'prompts'/ident
        path.mkdir(parents=True, exist_ok=True)
        for filename, value in [('code.txt', body), ('A_user.txt', a_user), ('A_formatted.txt', prompt), ('report.txt', report)]:
            (path/filename).write_text(value, encoding='utf-8', newline='\n')
        order = ['B', 'C', 'D']
        rng.shuffle(order)
        rows.append({'id': ident, 'suite': 'declaration', 'truth': bool(unit.get('vulnerable', unit.get('label', unit.get('truth')))),
                     'pair_id': unit['pair_id'], 'base_unit_id': unit['base_unit_id'], 'variant': unit['variant'],
                     'restoration_applied': bool(unit['restoration_applied']), 'code_files': files,
                     'prompt_path': path.relative_to(OUT).as_posix(), 'code_prompt_sha256': engine.sha(body.encode()),
                     'A_user_sha256': engine.sha(a_user.encode()), 'A_formatted_sha256': engine.sha(prompt.encode()),
                     'report_sha256': engine.sha(report.encode()), 'report_truncated': clipped,
                     'raw_report_tokens': report_n, 'A_prompt_tokens': count, 'review_order': order,
                     'tool_record': tool, 'metadata': unit})
    grouped = collections.defaultdict(list)
    for row in rows:
        grouped[row['base_unit_id']].append(row)
    unchanged = []
    for ident, pair in grouped.items():
        if len(pair) != 2:
            raise RuntimeError('Every audit input must retain both variants')
        if pair[0]['code_files'][0]['sha256'] == pair[1]['code_files'][0]['sha256']:
            if pair[0]['A_user_sha256'] != pair[1]['A_user_sha256'] or pair[0]['report_sha256'] != pair[1]['report_sha256']:
                raise RuntimeError('Unchanged negative controls contain variant metadata in model inputs: '+ident)
            unchanged.append(ident)
    rng.shuffle(rows)
    engine.dump(target, {'frozen_utc': engine.now(), 'n': len(rows), 'units': rows,
                         'main_protocol_sha256': engine.sha((MAIN/'protocol.json').read_bytes()),
                         'source_manifest_sha256': engine.sha(manifest_path.read_bytes()),
                         'tool_manifest_sha256': engine.sha(TOOL.read_bytes()),
                         'system': engine.SYSTEM, 'generation': engine.GEN,
                         'task_intro': INTRO, 'unchanged_base_units': unchanged,
                         'limits': ['Secondary audit-driven sensitivity study on ten preselected pairs, not the 1100-view primary cohort.',
                                    'Declaration prefixes are recovered from verified upstream source; other project context remains missing.',
                                    'Every branch uses zero source-prefix cache on a dedicated single-slot same-model server.',
                                    'Unchanged source/report variants are negative controls for greedy-repeat stability.',
                                    'No input, label, controller feature or main outcome is changed by this study.']})
    print('FROZEN declaration sensitivity:', len(rows), 'inputs;', len(unchanged), 'unchanged negative-control inputs')


def verify_server(args):
    if not args.server_record:
        raise RuntimeError('--run requires the actual dedicated cost server record')
    record = engine.load(args.server_record)
    if int(record['port']) != 18085 or not args.url.endswith(':18085'):
        raise RuntimeError('Use the dedicated same-model single-slot server, never the ongoing main server')
    props = engine.http('/props')
    if props.get('total_slots') != 1 or int(props['default_generation_settings']['n_ctx']) < 32768:
        raise RuntimeError('Expected one slot with a full 32768 context')
    if '11756' not in str(props.get('build_info', '')):
        raise RuntimeError('Different runtime build')
    engine.dump(OUT/'actual_server_props.json', props)
    engine.dump(OUT/'actual_server_record.json', record)


def run(args):
    setup(args.url)
    verify_server(args)
    frozen = engine.load(OUT/'manifest.json')
    if engine.sha((DATA/'manifest.json').read_bytes()) != frozen['source_manifest_sha256']:
        raise RuntimeError('Control source manifest changed')
    if engine.sha(TOOL.read_bytes()) != frozen['tool_manifest_sha256']:
        raise RuntimeError('Control tool results changed')
    start = time.perf_counter()
    for index, row in enumerate(frozen['units'], 1):
        engine.run_case(row)
        for branch in engine.BRANCHES:
            result = engine.load(OUT/'model_raw/declaration'/row['id']/branch/'result.json')
            for attempt in result.get('attempts', []):
                cache = attempt.get('timings', {}).get('cache_n', attempt.get('usage', {}).get('prompt_tokens_details', {}).get('cached_tokens', 0))
                if cache:
                    raise RuntimeError('Unexpected prefix caching in declaration sensitivity control')
        if index % 5 == 0:
            print('declaration inputs', index, '/', len(frozen['units']), flush=True)
    engine.dump(OUT/'run_record.json', {'completed_utc': engine.now(), 'n_inputs': len(frozen['units']),
                                      'wall_seconds': time.perf_counter()-start})
    analyze()


def metrics(rows, predictions):
    tp = tn = fp = fn = invalid = 0
    for row, prediction in zip(rows, predictions):
        truth = row['truth']
        if prediction is None:
            invalid += 1
        else:
            tp += int(truth and prediction)
            tn += int(not truth and not prediction)
            fp += int(not truth and prediction)
            fn += int(truth and not prediction)
    return {'n': len(rows), 'correct': tp+tn, 'accuracy_strict': (tp+tn)/len(rows),
            'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn, 'invalid': invalid}


def analyze():
    manifest = engine.load(OUT/'manifest.json')
    rows = manifest['units']
    for row in rows:
        row['results'] = {}
        for branch in engine.BRANCHES:
            path = OUT/'model_raw/declaration'/row['id']/branch/'result.json'
            if not path.exists():
                print('INCOMPLETE declaration control; no final sensitivity report')
                return
            result = engine.load(path)
            row['results'][branch] = result
    variants = sorted({r['variant'] for r in rows})
    summary = {'complete': True, 'analysis_utc': engine.now(), 'n_inputs': len(rows), 'n_base_units': 20,
               'scope': manifest['limits'], 'variants': {}, 'same_input_negative_control': {}}
    for variant in variants:
        subset = [r for r in rows if r['variant'] == variant]
        def pred(row, branch):
            result = row['results'][branch]
            return result.get('parsed', {}).get('vulnerable') if result['status'] == 'ok' else None
        summary['variants'][variant] = {
            'n': len(subset), 'prefix_additions': sum(r['restoration_applied'] for r in subset),
            'branches': {b: metrics(subset, [pred(r, b) for r in subset]) for b in engine.BRANCHES},
            'tool': metrics(subset, [r['tool_record']['predicted_vulnerable'] for r in subset])}
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row['base_unit_id']].append(row)
    for branch in engine.BRANCHES:
        identical = [p for ident, p in groups.items() if ident in manifest['unchanged_base_units']]
        summary['same_input_negative_control'][branch] = {
            'n_pairs': len(identical),
            'identical_final_content': sum(all(r['results'][branch]['status'] == 'ok' for r in p) and
                                           p[0]['results'][branch].get('content') == p[1]['results'][branch].get('content') for p in identical),
            'identical_valid_verdict': sum(all(r['results'][branch]['status'] == 'ok' for r in p) and
                                            p[0]['results'][branch]['parsed']['vulnerable'] == p[1]['results'][branch]['parsed']['vulnerable'] for p in identical)}
    engine.dump(OUT/'summary.json', summary)
    lines = ['声明完整性敏感性对照（独立于主实验）', json.dumps(summary, ensure_ascii=False, indent=2),
             '输入来自无模型成绩参与选择的十组上游源码审计配对。只恢复经核验的原始声明前缀，未补造依赖或更改函数体。',
             '主1100实例与所有控制器训练保持不变；这里不能用于推断总体标签准确率或真实项目漏洞覆盖。']
    (OUT/'report_zh.txt').write_text('\n'.join(lines)+'\n', encoding='utf-8')
    print('DECLARATION CONTROL COMPLETE:', OUT/'summary.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'run', 'analyze'])
    parser.add_argument('--url', default='http://127.0.0.1:18085')
    parser.add_argument('--server-record', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        prepare(args)
    elif args.action == 'run':
        run(args)
    else:
        analyze()
