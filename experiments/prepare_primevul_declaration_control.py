"""Freeze and scan a declaration-prefix sensitivity control on ten audited pairs.

Original experiment source, labels and tool/model records are never modified.
No program or model is executed: only real Cppcheck scans of forty inputs.
"""
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import collections
import hashlib
import json
import re
import subprocess
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
MAIN_DATA = ROOT / 'data/realworld_utility_2026_11_07'
DATA = ROOT / 'data/realworld_declaration_control_2026_11_07'
AUDIT = ROOT / 'results/static_utility_main_2026_11_07/realworld_pair_audit'
OUT = AUDIT / 'declaration_control'
TOOL = ROOT / 'tools/cppcheck-2.14.0/cppcheck.exe'
FLAGS = ['--enable=warning,information,missingInclude', '--force', '--library=posix',
         '--platform=unix64', '--xml', '--xml-version=2', '--quiet', '-j1', '--check-level=exhaustive']
FAIL = {'syntaxError', 'internalError', 'internalAstError', 'preprocessorError',
        'preprocessorErrorDirective', 'cppcheckError', 'error'}
CONTEXT = {'unknownMacro', 'unknownType'}
LIMITS = {'normalCheckLevelMaxBranches', 'checkLevelNormal', 'toomanyconfigs'}


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')


def put_immutable(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != raw:
            raise RuntimeError('Refusing to overwrite control source with different bytes: ' + str(path))
    else:
        path.write_bytes(raw)


def prepare():
    original_manifest_path = MAIN_DATA / 'selection_manifest.json'
    original_manifest = load(original_manifest_path)
    selection = load(AUDIT / 'selection.json')
    audit = load(AUDIT / 'audit_summary.json')
    proofs = {(p['pair_id'], p['side']): p for p in load(AUDIT / 'full_file_proof.json')}
    original_units = {u['id']: u for u in original_manifest['units']}
    records, changes = [], []
    for pair in audit['pairs']:
        for side, id_key in [('vulnerable', 'vulnerable_unit_id'), ('fixed', 'fixed_unit_id')]:
            base = original_units[pair[id_key]]
            model_body = (MAIN_DATA / base['view_path']).read_bytes()
            if sha(model_body) != base['view_sha256']:
                raise RuntimeError('Frozen main source mismatch')
            proof = proofs[pair['pair_id'], side]
            upstream = (ROOT / proof['primary_file_path']).read_bytes()
            if sha(upstream) != proof['full_file_sha256'] or not proof['comment_and_whitespace_independent_token_match']:
                raise RuntimeError('Primary upstream proof mismatch')
            prefix_raw = prefix = b''
            declaration_line = byte_start = byte_end = None
            if pair['omitted_upstream_declaration_prefix'] is not None:
                lines = upstream.splitlines(keepends=True)
                declaration_index = proof['token_span_start_line'] - 2
                prefix_raw = lines[declaration_index]
                if prefix_raw.decode('utf-8').strip() != pair['omitted_upstream_declaration_prefix']:
                    raise RuntimeError('Upstream declaration line is not the audited declaration')
                declaration_line = declaration_index + 1
                byte_start = sum(len(line) for line in lines[:declaration_index])
                byte_end = byte_start + len(prefix_raw)
                prefix = prefix_raw.replace(b'\r\n', b'\n')
                if not prefix.endswith(b'\n'):
                    prefix += b'\n'
                if re.search(rb'CVE-\d|CWE-?\d|\b(?:good|bad)\w*', prefix, re.I):
                    raise RuntimeError('Unexpected answer-like token in true declaration line')
            language = base['language']
            extension = '.cpp' if language in ('cpp', 'c++') else '.c'
            alias = 'unit' + extension
            for variant in ('original', 'declaration_restored'):
                applied = prefix if variant == 'declaration_restored' else b''
                code = applied + model_body
                ident = sha((base['id'] + '|' + variant + '|declaration-control-1701').encode())[:20]
                relative = Path('views') / (ident + extension)
                put_immutable(DATA / relative, code)
                if code[len(applied):] != model_body:
                    raise RuntimeError('Original model-visible function body was changed')
                record = {
                    'id': ident, 'suite': 'primevul_declaration_control',
                    'base_unit_id': base['id'], 'pair_id': pair['pair_id'],
                    'within_function_pair_id': base['id'], 'variant': variant,
                    'label': base['label'], 'truth': base['vulnerable'], 'vulnerable': base['vulnerable'],
                    'group_id': base['evaluation_group'], 'language': language,
                    'project': base['project'], 'cwe': base['cwe'],
                    'view_path': relative.as_posix(), 'view_sha256': sha(code),
                    'main_view_path': base['view_path'], 'main_view_sha256': base['view_sha256'],
                    'body_sha256': sha(model_body), 'body_preserved_exactly': True,
                    'restoration_applied': bool(applied), 'prefix_bytes_added': len(applied),
                    'prefix_lines_added': applied.count(b'\n'),
                    'applied_prefix_text': applied.decode('utf-8'), 'applied_prefix_sha256': sha(applied),
                    'upstream_declaration': {
                        'url': proof['url'], 'revision': proof['revision'], 'source_file': proof['file'],
                        'full_file_sha256': proof['full_file_sha256'], 'line_1based': declaration_line,
                        'byte_offset_start_0based': byte_start, 'byte_offset_end_exclusive': byte_end,
                        'exact_source_bytes_hex': prefix_raw.hex(), 'exact_source_bytes_sha256': sha(prefix_raw),
                        'mechanical_transform': 'CRLF->LF on added declaration line only; unchanged main-visible body remains byte-identical.',
                    },
                    'code_files': [{'name': alias, 'path': (DATA / relative).relative_to(ROOT).as_posix(), 'sha256': sha(code)}],
                    'source_alias': alias, 'original_snippet_rows': base['original_lines'],
                    'nonblank_code_lines': sum(bool(line.strip()) for line in code.decode('utf-8').splitlines()),
                }
                records.append(record)
            changes.append({'base_unit_id': base['id'], 'pair_id': pair['pair_id'],
                            'declaration_needed': bool(prefix), 'prefix_text': prefix.decode('utf-8')})
    if len(records) != 40 or sum(r['restoration_applied'] for r in records) != 10:
        raise RuntimeError('Expected forty inputs, with ten actually restored variants')
    manifest = {
        'frozen_utc': now(), 'purpose': 'Secondary declaration-prefix sensitivity control, not a new main benchmark or training set.',
        'n': 40, 'n_base_function_views': 20, 'n_security_pairs': 10,
        'original_main_manifest_sha256': sha(original_manifest_path.read_bytes()),
        'blind_pair_selection_sha256': sha((AUDIT / 'selection.json').read_bytes()),
        'pair_selection': selection, 'n_changed_restored_views': 10, 'n_unchanged_repeat_views': 10,
        'selection_scope': 'Exactly all twenty views of the ten already-frozen LOC-stratified audit pairs; no selection by model/tool utility.',
        'variants': ['original', 'declaration_restored'], 'units': records,
        'changes': changes, 'labels_unchanged': True,
        'no_guessed_headers_or_stubs': True,
        'limitations': ['Only genuine missing preceding declaration lines are restored. Function bodies and main experiment remain unchanged.',
                       'A restored prefix can still depend on unavailable macros/types, e.g. FT_LOCAL_DEF or Solver. This is not a complete repository context repair.',
                       'Original/restored condition identifiers must never appear in model prompts or normalized reports.',
                       'For ten unchanged views, code and normalized reports are required to be identical across variants; repeated-answer differences cannot be attributed to declarations.'],
    }
    path = DATA / 'manifest.json'
    if path.exists():
        old = load(path)
        if any(old.get(k) != v for k, v in manifest.items() if k != 'frozen_utc'):
            raise RuntimeError('Refusing to alter frozen declaration control')
        manifest = old
    else:
        dump(path, manifest)
    return manifest


def scan(unit, protocol_hash, timeout):
    directory = OUT / 'cases' / unit['id']
    result_path = directory / 'record.json'
    source = DATA / unit['view_path']
    if sha(source.read_bytes()) != unit['view_sha256']:
        raise RuntimeError('Frozen control source changed')
    if result_path.exists():
        result = load(result_path)
        if result['view_sha256'] != unit['view_sha256'] or result['protocol_sha256'] != protocol_hash:
            raise RuntimeError('Existing scanner result belongs to a different control')
        return result
    directory.mkdir(parents=True, exist_ok=True)
    build = directory / ('build-' + str(time.time_ns()))
    build.mkdir()
    language = 'c++' if unit['language'] in ('cpp', 'c++') else 'c'
    command = [str(TOOL), *FLAGS, '--language=' + language,
               '--std=' + ('c++17' if language == 'c++' else 'c11'),
               '--cppcheck-build-dir=' + str(build), str(source)]
    status, rc, stdout, stderr = 'ok', None, '', ''
    start = time.perf_counter()
    try:
        p = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
        stdout, stderr, rc = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as error:
        status = 'timeout'
        stdout, stderr = error.stdout or b'', error.stderr or b''
        if isinstance(stdout, bytes):
            stdout = stdout.decode('utf-8', errors='replace')
        if isinstance(stderr, bytes):
            stderr = stderr.decode('utf-8', errors='replace')
    seconds = time.perf_counter() - start
    (directory / 'stderr.xml').write_text(stderr, encoding='utf-8', newline='\n')
    (directory / 'stdout.txt').write_text(stdout, encoding='utf-8', newline='\n')
    diagnostics = []
    if status == 'ok':
        try:
            xml = ET.fromstring(stderr)
            diagnostics = [{**node.attrib, 'locations': [dict(loc.attrib) for loc in node.findall('location')]}
                           for node in xml.findall('./errors/error')]
            ids = {d.get('id') for d in diagnostics}
            status = 'analysis_error' if rc != 0 or ids & FAIL else 'context_incomplete' if ids & CONTEXT else 'ok'
        except ET.ParseError:
            status = 'invalid_xml'
    def normalize(d):
        message = d.get('msg', '')
        for location in (str(source), str(source).replace('\\', '/')):
            message = message.replace(location, unit['source_alias'])
        return {'rule': d.get('id', ''), 'severity': d.get('severity', ''), 'cwe': int(d.get('cwe', 0)),
                'message': message, 'locations': [{'file': unit['source_alias'], 'line': int(l.get('line', 0)),
                                                  'column': int(l.get('column', 0))} for l in d['locations']]}
    qualified = [d for d in diagnostics if d.get('severity') in ('error', 'warning')
                 and int(d.get('cwe', 0)) > 0 and d.get('id') not in FAIL | CONTEXT]
    limitations = [d for d in diagnostics if d.get('id', '').startswith('missingInclude')
                   or d.get('id') in FAIL | CONTEXT | LIMITS]
    report = {'tool': 'Cppcheck 2.14.0', 'status': status, 'source_file': unit['source_alias'],
              'analysis_scope': 'Supplied C/C++ function extract only; repository headers, types, callers and callees are not supplied.',
              'findings': [normalize(d) for d in qualified],
              'observed_limitations': [normalize(d) for d in limitations],
              'interpretation_note': 'No finding is not proof of safety. Failed or incomplete analysis is not a clean report.'}
    if status == 'timeout':
        report['failure_detail'] = {'timeout_seconds': timeout}
    result = {'id': unit['id'], 'base_unit_id': unit['base_unit_id'], 'pair_id': unit['pair_id'],
              'variant': unit['variant'], 'truth': unit['truth'], 'view_sha256': unit['view_sha256'],
              'protocol_sha256': protocol_hash, 'status': status,
              'predicted_vulnerable': bool(qualified) if status == 'ok' else None,
              'seconds': seconds, 'returncode': rc, 'command': command,
              'diagnostics': diagnostics, 'qualified_count': len(qualified),
              'normalized_report': report, 'stderr_sha256': sha(stderr.encode()), 'ended_utc': now()}
    dump(result_path, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--workers', type=int, default=3, choices=range(1, 5))
    parser.add_argument('--timeout', type=int, default=60)
    args = parser.parse_args()
    manifest = prepare()
    print('FROZEN', len(manifest['units']), 'inputs:', DATA / 'manifest.json', flush=True)
    if args.prepare_only:
        return
    protocol = {'frozen_utc': now(), 'n': 40, 'workers': args.workers, 'timeout_seconds': args.timeout,
                'manifest_sha256': sha((DATA / 'manifest.json').read_bytes()), 'flags': FLAGS,
                'tool_version': subprocess.check_output([str(TOOL), '--version'], text=True).strip(),
                'tool_sha256': sha(TOOL.read_bytes()), 'executed_source_or_model': False,
                'decision': 'Restore genuine missing declarations for every preselected audit view, retaining unmodified repeat controls; independent of model/tool efficacy.'}
    path = OUT / 'protocol.json'
    if path.exists():
        previous = load(path)
        if any(previous.get(k) != v for k, v in protocol.items() if k != 'frozen_utc'):
            raise RuntimeError('Control scan protocol changed')
        protocol = previous
    else:
        dump(path, protocol)
    start = time.perf_counter()
    records = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(scan, unit, sha(path.read_bytes()), args.timeout) for unit in manifest['units']]
        for future in as_completed(futures):
            record = future.result()
            records[record['id']] = record
    ordered = [records[u['id']] for u in manifest['units']]
    comparisons = []
    for base in manifest['changes']:
        units = {u['variant']: u for u in manifest['units'] if u['base_unit_id'] == base['base_unit_id']}
        a, b = records[units['original']['id']], records[units['declaration_restored']['id']]
        signatures = lambda r: sorted((f['rule'], f['cwe'], f['message']) for f in r['normalized_report']['findings'])
        identical_code = units['original']['view_sha256'] == units['declaration_restored']['view_sha256']
        identical_report = a['normalized_report'] == b['normalized_report']
        if not base['declaration_needed'] and (not identical_code or not identical_report):
            raise RuntimeError('An unchanged negative-control view is not identical across variants')
        comparisons.append({**base, 'original_status': a['status'], 'restored_status': b['status'],
                            'original_prediction': a['predicted_vulnerable'], 'restored_prediction': b['predicted_vulnerable'],
                            'status_changed': a['status'] != b['status'],
                            'prediction_changed': a['predicted_vulnerable'] != b['predicted_vulnerable'],
                            'finding_signatures_changed_ignoring_line_shift': signatures(a) != signatures(b),
                            'code_byte_identical': identical_code, 'normalized_report_identical': identical_report})
    summary = {'created_utc': now(), 'complete': True, 'n_inputs': 40, 'n_base_views': 20,
               'manifest_sha256': sha((DATA / 'manifest.json').read_bytes()),
               'tool_process_seconds_sum': sum(r['seconds'] for r in ordered),
               'this_invocation_wall_seconds': time.perf_counter() - start,
               'statuses_by_variant': {variant: dict(collections.Counter(r['status'] for r in ordered if r['variant'] == variant))
                                       for variant in ('original', 'declaration_restored')},
               'status_changes': sum(r['status_changed'] for r in comparisons),
               'prediction_changes': sum(r['prediction_changed'] for r in comparisons),
               'finding_changes_ignoring_location_shift': sum(r['finding_signatures_changed_ignoring_line_shift'] for r in comparisons),
               'unchanged_repeat_views_verified_code_and_report_identical': sum(not r['declaration_needed'] and r['code_byte_identical'] and r['normalized_report_identical'] for r in comparisons),
               'comparisons': comparisons, 'main_inputs_or_labels_changed': False,
               'note': 'Small, preselected methodological sensitivity control; no generalization or new benchmark claim. A missing macro/type can remain or newly become explicit; invalid is not safe.'}
    dump(OUT / 'records.json', ordered)
    dump(OUT / 'summary.json', summary)
    print(json.dumps({k: v for k, v in summary.items() if k != 'comparisons'}, ensure_ascii=False, indent=2), flush=True)
    print('READY', OUT / 'records.json', flush=True)


if __name__ == '__main__':
    main()
