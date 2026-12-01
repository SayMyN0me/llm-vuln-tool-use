"""Cppcheck baseline for frozen complete PrimeVul function views.

Never executes benchmark code. Missing repository context is reported, not
repaired with guessed stubs. Existing matching records are resumed unchanged.
"""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import argparse
import collections
import csv
import hashlib
import json
import platform
import re
import statistics
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data/realworld_utility_2026_11_07'
OUT = ROOT / 'results/primevul_utility_cppcheck_2026_11_07'
TOOL = ROOT / 'tools/cppcheck-2.14.0/cppcheck.exe'
FLAGS = ['--enable=warning,information,missingInclude', '--force',
         '--library=posix', '--platform=unix64', '--xml', '--xml-version=2',
         '--quiet', '-j1']
FAIL_IDS = {'syntaxError', 'internalError', 'preprocessorError',
            'preprocessorErrorDirective', 'cppcheckError', 'internalAstError', 'error'}
CONTEXT_IDS = {'unknownMacro', 'unknownType'}
COVERAGE_INFO_IDS = {'toomanyconfigs', 'normalCheckLevelMaxBranches', 'checkLevelNormal'}


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n',
                         encoding='utf-8', newline='\n')
    temporary.replace(path)


def parse_label(unit):
    value = unit.get('vulnerable', unit.get('label'))
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    raise ValueError('Invalid binary label in frozen manifest: ' + str(unit.get('id')))


def parse_cwes(value):
    """Only complete CWE tokens; never extract numbers from CVE/commit strings."""
    if value is None:
        return [], []
    if isinstance(value, str) and value.strip().startswith('['):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    values = value if isinstance(value, list) else [value]
    known, unknown = set(), []
    for token in values:
        if type(token) is int and token > 0:
            known.add(token)
            continue
        if isinstance(token, str):
            match = re.fullmatch(r'(?:CWE-)?([1-9]\d*)', token.strip(), flags=re.I)
            if match:
                known.add(int(match.group(1)))
                continue
        unknown.append(token)
    return sorted(known), unknown


def positive_int(value):
    return int(value) if isinstance(value, (str, int)) and str(value).isdigit() else 0


def resolve_view(unit):
    relative = Path(unit['view_path'])
    candidates = [DATA / relative, ROOT / relative, ROOT / 'data' / relative]
    found = []
    for candidate in candidates:
        candidate = candidate.resolve()
        if candidate.is_file() and candidate.is_relative_to(DATA.resolve()):
            if candidate not in found:
                found.append(candidate)
    if len(found) != 1:
        raise ValueError(f'Frozen source path is missing or ambiguous: {unit["view_path"]}')
    if found[0].suffix.lower() not in ('.c', '.cpp', '.cc', '.cxx'):
        raise ValueError('Unexpected source extension: ' + str(found[0]))
    return found[0]


def language_of(unit, path):
    text = str(unit.get('language', '')).lower()
    if text in ('c++', 'cpp', 'cxx') or path.suffix.lower() in ('.cpp', '.cc', '.cxx'):
        return 'c++'
    if text in ('', 'c'):
        return 'c'
    raise ValueError('Unsupported language: ' + text)


def validate_manifest(manifest, expected):
    units = manifest['units']
    if len(units) != expected:
        raise ValueError(f'Expected {expected} frozen units, found {len(units)}')
    if len({str(u['id']) for u in units}) != len(units):
        raise ValueError('Duplicate view ID')
    for unit in units:
        if not re.fullmatch(r'[A-Za-z0-9_-]+', str(unit['id'])):
            raise ValueError('Unsafe view ID')
        path = resolve_view(unit)
        actual = digest(path.read_bytes())
        if actual != unit['view_sha256']:
            raise ValueError('Source hash mismatch: ' + str(unit['id']))
        parse_label(unit)
        language_of(unit, path)
    return units


def neutral_diagnostic(diagnostic, source_name):
    return {'rule': diagnostic.get('id', ''), 'severity': diagnostic.get('severity', ''),
            'cwe': positive_int(diagnostic.get('cwe', '0')), 'message': diagnostic.get('msg', ''),
            'locations': [{'file': source_name, 'line': positive_int(loc.get('line', '0')),
                           'column': positive_int(loc.get('column', '0'))}
                          for loc in diagnostic.get('locations', [])]}


def scan(unit, args, protocol_hash):
    ident = str(unit['id'])
    directory = OUT / 'cases' / ident
    record_path = directory / 'record.json'
    path = resolve_view(unit)
    actual = digest(path.read_bytes())
    if actual != unit['view_sha256']:
        raise ValueError('Source changed after manifest validation: ' + ident)
    if record_path.exists():
        previous = read(record_path)
        if previous['source_sha256'] != actual or previous['protocol_sha256'] != protocol_hash:
            raise ValueError('Refusing to reuse a mismatched scan record: ' + ident)
        return previous
    directory.mkdir(parents=True, exist_ok=True)
    build = directory / ('cppcheck-build-' + str(time.time_ns()))
    build.mkdir(exist_ok=True)
    # No definitions, include stubs or guessed types are added to these functions.
    language = language_of(unit, path)
    standard = 'c11' if language == 'c' else 'c++17'
    level_flags = ['--check-level=exhaustive'] if args.check_level == 'exhaustive' else []
    command = [str(TOOL), *FLAGS, *level_flags, '--language=' + language, '--std=' + standard,
               '--cppcheck-build-dir=' + str(build), str(path)]
    begin = time.perf_counter()
    stdout, stderr, returncode, status, process_error = '', '', None, 'ok', None
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8',
                                errors='replace', timeout=args.timeout)
        stdout, stderr, returncode = result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired as error:
        status = 'timeout'
        stdout, stderr = error.stdout or b'', error.stderr or b''
        if isinstance(stdout, bytes):
            stdout = stdout.decode('utf-8', errors='replace')
        if isinstance(stderr, bytes):
            stderr = stderr.decode('utf-8', errors='replace')
    except OSError as error:
        status, process_error = 'process_error', str(error)
    seconds = time.perf_counter() - begin
    (directory / 'stderr.xml').write_text(stderr, encoding='utf-8', newline='\n')
    (directory / 'stdout.txt').write_text(stdout, encoding='utf-8', newline='\n')
    diagnostics, xml_error = [], None
    if status not in ('process_error', 'timeout'):
        try:
            xml = ET.fromstring(stderr)
            if xml.tag != 'results':
                raise ValueError('Expected results XML root')
            diagnostics = [{**error.attrib,
                            'locations': [dict(loc.attrib) for loc in error.findall('location')]}
                           for error in xml.findall('./errors/error')]
        except (ET.ParseError, ValueError) as error:
            status, xml_error = 'invalid_xml', str(error)
    ids = {d.get('id', '') for d in diagnostics}
    if status == 'ok':
        if returncode != 0 or ids & FAIL_IDS:
            status = 'analysis_error'
        elif ids & CONTEXT_IDS:
            # Parser explicitly lacks information needed to process the input.
            status = 'context_incomplete'
    coverage = sorted({d.get('id', '') for d in diagnostics
                       if d.get('id', '').startswith('missingInclude')
                       or d.get('id', '') in CONTEXT_IDS
                       or 'unknown' in d.get('id', '').lower()
                       or d.get('id', '') in COVERAGE_INFO_IDS})
    qualified = [d for d in diagnostics if d.get('severity') in ('error', 'warning')
                 and positive_int(d.get('cwe', '0')) > 0
                 and d.get('id', '') not in FAIL_IDS | CONTEXT_IDS]
    normalized_findings = [neutral_diagnostic(d, path.name) for d in qualified]
    limitation_diags = [neutral_diagnostic(d, path.name) for d in diagnostics
                         if d.get('id', '') in coverage or d.get('id', '') in FAIL_IDS | CONTEXT_IDS]
    target_cwes, unknown_cwes = parse_cwes(unit.get('cwe', unit.get('cwes')))
    vulnerable = parse_label(unit)
    normalized = {
        'tool': 'Cppcheck 2.14.0', 'status': status, 'source_file': path.name,
        'analysis_scope': 'The supplied complete standalone function only; no repository build or guessed dependency stubs.',
        'findings': normalized_findings, 'observed_limitations': limitation_diags,
        'coverage_flags': coverage,
        'interpretation_note': 'No finding is not proof of safety. Function-level context may omit headers, types, callers and callees.',
    }
    if status == 'timeout':
        normalized['failure_detail'] = {'timeout_seconds': args.timeout}
    if status in ('process_error', 'invalid_xml'):
        normalized['failure_detail'] = {'message': process_error or xml_error}
    record = {
        'id': ident, 'pair_id': unit.get('pair_id'), 'label': int(vulnerable),
        'vulnerable': vulnerable, 'project': unit.get('project'),
        'project_group': unit.get('project_group', unit.get('project')),
        'official_split': unit.get('official_split'), 'commit_id': unit.get('commit_id'),
        'view_path': unit['view_path'], 'source_sha256': actual,
        'protocol_sha256': protocol_hash, 'language': language, 'status': status,
        'predicted_vulnerable': bool(qualified) if status == 'ok' else None,
        'qualified_count': len(qualified), 'qualified_findings': normalized_findings,
        'target_cwes': target_cwes, 'unparsed_target_cwes': unknown_cwes,
        'exact_cwe_flag': (any(positive_int(d.get('cwe', '0')) in target_cwes for d in qualified)
                           if status == 'ok' and target_cwes else None),
        'coverage_flags': coverage, 'normalized_report': normalized,
        'diagnostics': diagnostics, 'seconds': seconds, 'returncode': returncode,
        'command': command, 'xml_parse_error': xml_error, 'process_error': process_error,
        'raw_paths': {'stderr': str((directory / 'stderr.xml').relative_to(ROOT)),
                      'stdout': str((directory / 'stdout.txt').relative_to(ROOT))},
        'ended_utc': now(),
    }
    dump(record_path, record)
    return record


def ratio(a, b):
    return a / b if b else None


def metrics(records):
    valid = [r for r in records if r['predicted_vulnerable'] is not None]
    tp = sum(r['vulnerable'] and r['predicted_vulnerable'] for r in valid)
    tn = sum(not r['vulnerable'] and not r['predicted_vulnerable'] for r in valid)
    fp = sum(not r['vulnerable'] and r['predicted_vulnerable'] for r in valid)
    fn = sum(r['vulnerable'] and not r['predicted_vulnerable'] for r in valid)
    return {'n': len(records), 'valid': len(valid), 'invalid': len(records) - len(valid),
            'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn,
            'accuracy_valid_only': ratio(tp + tn, len(valid)),
            'accuracy_strict_invalid_as_error': ratio(tp + tn, len(records)),
            'FNR_valid_only': ratio(fn, tp + fn), 'FPR_valid_only': ratio(fp, tn + fp),
            'precision_valid_only': ratio(tp, tp + fp),
            'statuses': dict(collections.Counter(r['status'] for r in records))}


def summarize(records, protocol, wall):
    summary = metrics(records)
    pairs = collections.defaultdict(list)
    for record in records:
        pairs[record['pair_id']].append(record)
    complete = [v for k, v in pairs.items() if k is not None and len(v) == 2
                and {r['vulnerable'] for r in v} == {False, True}]
    correct_pairs = sum(all(r['predicted_vulnerable'] == r['vulnerable'] for r in pair)
                        for pair in complete)
    summary.update({
        'complete': True, 'ended_utc': now(), 'protocol': protocol,
        'positive_labels': sum(r['vulnerable'] for r in records),
        'qualified_positive_predictions': sum(r['predicted_vulnerable'] is True for r in records),
        'views_with_any_qualified_diagnostic': sum(r['qualified_count'] > 0 for r in records),
        'views_with_coverage_flags': sum(bool(r['coverage_flags']) for r in records),
        'coverage_flags': dict(collections.Counter(x for r in records for x in r['coverage_flags'])),
        'diagnostic_ids': dict(collections.Counter(d.get('id', '') for r in records for d in r['diagnostics'])),
        'target_cwe_known_views': sum(bool(r['target_cwes']) for r in records),
        'vulnerable_views_with_exact_target_cwe_alert': sum(r['vulnerable'] and r['exact_cwe_flag'] is True for r in records),
        'pair_accuracy': {'complete_pairs': len(complete), 'both_versions_correct': correct_pairs,
                          'strict_accuracy': ratio(correct_pairs, len(complete))},
        'tool_process_seconds_sum': sum(r['seconds'] for r in records),
        'tool_process_seconds_median': statistics.median(r['seconds'] for r in records),
        'current_invocation_wall_seconds': wall,
        'per_language': {language: metrics([r for r in records if r['language'] == language])
                         for language in sorted({r['language'] for r in records})},
        'per_project': {project: metrics([r for r in records if str(r['project_group']) == project])
                        for project in sorted({str(r['project_group']) for r in records})},
        'metric_scope': 'File-level screening proxy on standalone complete functions. Qualified error/warning with CWE>0 is positive; fatal/context-incomplete/timeout is invalid, not negative. Not verified vulnerability localization or full-project scanning.',
        'limitations': ['The supplied source is a complete natural function, not a complete repository/build.',
                       'No guessed headers, macros or dependency stubs were introduced.',
                       'An empty report does not establish absence of a vulnerability.',
                       'Primary accuracy follows dataset function labels; exact target-CWE correspondence is auxiliary.',
                       'Related vulnerability/fixed functions and project variants are correlated.'],
    })
    return summary


def write_outputs(records, summary):
    dump(OUT / 'records.json', records)
    dump(OUT / 'summary.json', summary)
    with (OUT / 'per_view.csv').open('w', encoding='utf-8-sig', newline='') as stream:
        fields = ['id', 'pair_id', 'project', 'language', 'vulnerable', 'status',
                  'predicted_vulnerable', 'qualified_count', 'exact_cwe_flag', 'seconds']
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({key: record[key] for key in fields} for record in records)


def refresh_derived(units, manifest_path):
    """Rebuild derived interpretation from saved raw XML; never rerun Cppcheck.

    The first scan/protocol and every first record are retained. This handles
    mechanical error-ID classification and metadata-only grouping corrections,
    not source, flags, labels, sample selection or detection-based replacements.
    """
    begin = time.perf_counter()
    original_protocol = read(OUT / 'protocol.json')
    policy = {
        'created_utc': now(), 'operation': 'offline reclassification of all original raw XML',
        'rerun_tool_count': 0, 'n_units': len(units),
        'source_invariant': 'All 600 IDs, source hashes, binary labels and pair IDs match the original scans.',
        'latest_manifest_sha256': digest(manifest_path.read_bytes()),
        'original_scan_protocol_sha256': digest((OUT / 'protocol.json').read_bytes()),
        'fatal_diagnostic_ids': sorted(FAIL_IDS), 'context_incomplete_ids': sorted(CONTEXT_IDS),
        'coverage_information_ids': sorted(COVERAGE_INFO_IDS),
        'reason': 'Include internalAstError as a parser failure; expose actual normal-check-level/branch-limit diagnostics. Incorporate final metadata-only repository/evaluation grouping audit without changing source views.',
    }
    policy_path = OUT / 'derivation_protocol.json'
    if policy_path.exists():
        previous = read(policy_path)
        if any(previous.get(k) != v for k, v in policy.items()
               if k not in ('created_utc', 'latest_manifest_sha256')):
            raise RuntimeError('Derived classification is already frozen with different inputs.')
        if previous.get('latest_manifest_sha256') == policy['latest_manifest_sha256']:
            policy = previous
        else:
            # Metadata-only grouping audit: retain every prior derivation policy.
            archive = OUT / ('derivation_protocol_' + digest(policy_path.read_bytes())[:16] + '.json')
            if not archive.exists():
                archive.write_bytes(policy_path.read_bytes())
            dump(policy_path, policy)
    else:
        dump(policy_path, policy)
    policy_hash = digest(policy_path.read_bytes())
    for name in ('records', 'summary'):
        source = OUT / (name + '.json')
        backup = OUT / (name + '_initial_scan.json')
        if source.exists() and not backup.exists():
            backup.write_bytes(source.read_bytes())
    records = []
    for unit in units:
        directory = OUT / 'cases' / str(unit['id'])
        record_path = directory / 'record.json'
        record = read(record_path)
        if (record['id'] != str(unit['id']) or record['source_sha256'] != unit['view_sha256']
                or record['vulnerable'] != parse_label(unit) or record['pair_id'] != unit.get('pair_id')):
            raise RuntimeError('Refusing non-metadata change while deriving: ' + str(unit['id']))
        backup = directory / 'record_initial_scan.json'
        if not backup.exists():
            backup.write_bytes(record_path.read_bytes())
        raw = (directory / 'stderr.xml').read_bytes()
        diagnostics = record['diagnostics']
        status = record['status']
        if status not in ('timeout', 'process_error', 'invalid_xml'):
            xml = ET.fromstring(raw.decode('utf-8'))
            diagnostics = [{**error.attrib,
                            'locations': [dict(loc.attrib) for loc in error.findall('location')]}
                           for error in xml.findall('./errors/error')]
            ids = {d.get('id', '') for d in diagnostics}
            status = ('analysis_error' if record['returncode'] != 0 or ids & FAIL_IDS
                      else 'context_incomplete' if ids & CONTEXT_IDS else 'ok')
        coverage = sorted({d.get('id', '') for d in diagnostics
                           if d.get('id', '').startswith('missingInclude')
                           or d.get('id', '') in CONTEXT_IDS | COVERAGE_INFO_IDS
                           or 'unknown' in d.get('id', '').lower()})
        qualified = [d for d in diagnostics if d.get('severity') in ('error', 'warning')
                     and positive_int(d.get('cwe', '0')) > 0
                     and d.get('id', '') not in FAIL_IDS | CONTEXT_IDS]
        path = resolve_view(unit)
        findings = [neutral_diagnostic(d, path.name) for d in qualified]
        limitations = [neutral_diagnostic(d, path.name) for d in diagnostics
                       if d.get('id', '') in set(coverage) | FAIL_IDS | CONTEXT_IDS]
        record.update({
            'status': status, 'diagnostics': diagnostics, 'coverage_flags': coverage,
            'qualified_findings': findings, 'qualified_count': len(qualified),
            'predicted_vulnerable': bool(qualified) if status == 'ok' else None,
            'exact_cwe_flag': (any(positive_int(d.get('cwe', '0')) in record['target_cwes'] for d in qualified)
                               if status == 'ok' and record['target_cwes'] else None),
            'project_group': unit.get('project_group', unit.get('project')),
            'evaluation_group': unit.get('evaluation_group'),
            'selection_project_group': unit.get('selection_project_group'),
            'derivation_protocol_sha256': policy_hash,
            'raw_stderr_sha256': digest(raw),
        })
        record['normalized_report'].update({'status': status, 'findings': findings,
                                            'observed_limitations': limitations,
                                            'coverage_flags': coverage})
        dump(record_path, record)
        records.append(record)
    summary = summarize(records, original_protocol, time.perf_counter() - begin)
    summary['invocation_mode'] = 'offline_reclassification_not_new_scans'
    summary['derivation_protocol'] = policy
    summary['group_counts'] = {
        'canonical_project_groups': len({r['project_group'] for r in records}),
        'evaluation_groups': len({r['evaluation_group'] for r in records}),
    }
    write_outputs(records, summary)
    print(json.dumps({key: summary[key] for key in ('n', 'valid', 'invalid', 'TP', 'TN', 'FP', 'FN',
          'accuracy_valid_only', 'accuracy_strict_invalid_as_error', 'statuses',
          'coverage_flags', 'group_counts')}, ensure_ascii=False, indent=2), flush=True)
    print('REFRESHED FROM ORIGINAL RAW XML; no tools rerun: ' + str(OUT), flush=True)


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workers', type=int, default=3, choices=range(1, 7))
    parser.add_argument('--check-level', choices=('normal', 'exhaustive'), default='normal')
    parser.add_argument('--timeout', type=int, default=60)
    parser.add_argument('--expected', type=int, default=600)
    parser.add_argument('--refresh-derived', action='store_true',
                        help='Reclassify all saved raw logs and incorporate metadata-only grouping audit, preserving original records.')
    parser.add_argument('--wait-manifest', type=int, default=0,
                        help='Wait at most this many seconds for the frozen selection manifest.')
    args = parser.parse_args()
    if args.check_level == 'exhaustive':
        OUT = ROOT / 'results/primevul_utility_cppcheck_exhaustive_2026_11_07'
    manifest_path = DATA / 'selection_manifest.json'
    wait_start = time.monotonic()
    while not manifest_path.exists():
        if time.monotonic() - wait_start >= args.wait_manifest:
            raise SystemExit('Frozen manifest is not available: ' + str(manifest_path))
        print('Waiting for frozen PrimeVul selection manifest...', flush=True)
        time.sleep(min(15, args.wait_manifest - (time.monotonic() - wait_start)))
    manifest = read(manifest_path)
    units = validate_manifest(manifest, args.expected)
    if args.refresh_derived:
        refresh_derived(units, manifest_path)
        return
    version = subprocess.check_output([str(TOOL), '--version'], text=True).strip()
    if version != 'Cppcheck 2.14.0':
        raise RuntimeError('Unexpected tool version: ' + version)
    protocol = {'frozen_utc': now(), 'n_units': len(units), 'workers': args.workers,
                'timeout_seconds': args.timeout, 'tool_version': version,
                'tool_sha256': digest(TOOL.read_bytes()),
                'flags': FLAGS + (['--check-level=exhaustive'] if args.check_level == 'exhaustive' else []),
                'check_level': args.check_level,
                'manifest_sha256': digest(manifest_path.read_bytes()),
                'language_standards': {'c': 'c11', 'c++': 'c++17'},
                'fatal_diagnostic_ids': sorted(FAIL_IDS), 'context_incomplete_ids': sorted(CONTEXT_IDS),
                'qualified_rule': 'severity error/warning, CWE integer>0, excluding fatal/context IDs',
                'scope': 'Complete standalone functions without repository dependency fabrication; no benchmark execution.',
                'python': sys.version, 'platform': platform.platform()}
    if args.check_level == 'exhaustive':
        protocol['configuration_decision'] = (
            'Before formal PrimeVul model inference, original normal-level raw diagnostics showed '
            'normalCheckLevelMaxBranches in 338 views. The fixed complete 600-view dataset is '
            'therefore additionally scanned with exhaustive checking, not filtered by alerts or model utility. '
            'The normal scan is preserved as a supplementary baseline. No further parameters are tuned on outcomes.')
        protocol['check_level_support_evidence'] = (
            'Local Cppcheck 2.14.0 --help lists normal and exhaustive; default is normal.')
    protocol_path = OUT / 'protocol.json'
    if protocol_path.exists():
        previous = read(protocol_path)
        for key in protocol:
            if key not in ('frozen_utc', 'python', 'platform') and previous.get(key) != protocol[key]:
                raise RuntimeError('Refusing to change frozen scanner protocol: ' + key)
        protocol = previous
    else:
        dump(protocol_path, protocol)
    protocol_hash = digest(protocol_path.read_bytes())
    begin = time.perf_counter()
    results = {}
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(scan, unit, args, protocol_hash): unit['id'] for unit in units}
        for future in as_completed(futures):
            record = future.result()
            results[record['id']] = record
            if len(results) % 20 == 0 or len(results) == len(units):
                print(f'{len(results)}/{len(units)} scans recorded; latest {record["status"]}', flush=True)
    records = [results[str(unit['id'])] for unit in units]
    summary = summarize(records, protocol, time.perf_counter() - begin)
    write_outputs(records, summary)
    print(json.dumps({key: summary[key] for key in ('n', 'valid', 'invalid', 'TP', 'TN', 'FP', 'FN',
          'accuracy_valid_only', 'accuracy_strict_invalid_as_error', 'statuses',
          'views_with_coverage_flags', 'tool_process_seconds_sum', 'current_invocation_wall_seconds')},
          ensure_ascii=False, indent=2), flush=True)
    print('COMPLETE: ' + str(OUT), flush=True)


if __name__ == '__main__':
    main()
