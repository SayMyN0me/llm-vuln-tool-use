"""Package only completed, measured static-tool utility experiment materials.

This program never runs models, scanners, training, compilation or source code.
If required stages are incomplete, it prints status and creates no archive.
"""
from pathlib import Path
from datetime import datetime, timezone
from importlib import metadata
import argparse
import collections
import hashlib
import json
import os
import zipfile

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results/static_utility_main_2026_11_07'
TARGET = ROOT/'output/experiments/static_utility_main_2026_11_07.zip'
SCRIPTS = [
    'static_security_utility_main.py', 'analyze_static_security_utility_main.py',
    'analyze_static_guard_rules.py',
    'prepare_realworld_utility.py', 'prepare_juliet_extension.py',
    'prepare_juliet_complex_experiment.py', 'run_primevul_utility_cppcheck.py',
    'freeze_static_controller_design.py', 'clarify_static_controller_gate.py',
    'record_static_source_scope_amendment.py', 'extract_static_utility_hidden_states.py',
    'train_static_utility_controllers.py', 'static_utility_cost_control.py',
    'audit_primevul_pairs.py', 'prepare_primevul_declaration_control.py',
    'run_static_declaration_control.py', 'plot_static_utility_experiment.py',
    'build_static_midpoint_brief.py', 'package_static_utility_experiment.py',
    'start_static_utility_server.ps1', 'start_static_hidden_state_server.ps1',
    'start_static_cost_server.ps1', 'stop_owned_static_server.ps1',
    'complete_static_utility_run.ps1',
]
SUITES = {'juliet': 500, 'primevul': 600}
TERMINAL = {'ok', 'format_error', 'skipped_due_to_A_format_error'}
ALLOW = {'.py', '.ps1', '.json', '.jsonl', '.xml', '.txt', '.log', '.c', '.h',
         '.cpp', '.cc', '.cxx', '.hpp', '.csv', '.html', '.md', '.npy', '.joblib',
         '.png', '.svg'}
SKIP_DIRS = {'software_test', 'selftest', 'self-test', 'partial', '__pycache__',
             'runtime', 'cpu_runtime', 'build', '.git'}


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(path):
    path = Path(path).resolve()
    if not path.is_relative_to(ROOT.resolve()):
        raise RuntimeError('Refusing to include a path outside the workspace: '+str(path))
    return path


def guard_provenance():
    """Resolve the guard's actual inputs, allowing preserved older analysis snapshots."""
    folder = BASE/'post_call_guard_diagnostics'
    summary_path = folder/'summary.json'
    if not summary_path.is_file():
        return {}, ['Post-call guard summary is missing']
    summary = read(summary_path)
    defaults = {'audited_main_summary': BASE/'analysis/summary.json',
                'audited_per_case_csv': BASE/'analysis/per_case.csv',
                'manifest_juliet': BASE/'manifest_juliet.json',
                'manifest_primevul': BASE/'manifest_primevul.json'}
    snapshots = folder/'input_snapshots'
    candidates = list(snapshots.rglob('*')) if snapshots.is_dir() else []
    resolved, problems = {}, []
    for name, expected in summary.get('source_hashes', {}).items():
        choices = ([defaults[name]] if name in defaults else [])+candidates
        match = next((p for p in choices if p.is_file() and sha(p.read_bytes()) == expected), None)
        if match is None:
            problems.append('Guard input hash has no current file or preserved snapshot: '+name)
        else:
            resolved[name] = {'path': str(safe_path(match).relative_to(ROOT)), 'sha256': expected}
    for name, path, key in [('design', folder/'design.json', 'design_sha256'),
                             ('script', ROOT/'analyze_static_guard_rules.py', 'script_sha256')]:
        expected = summary.get(key)
        choices = [path]+candidates
        match = next((p for p in choices if p.is_file() and sha(p.read_bytes()) == expected), None)
        if match is None:
            problems.append('Guard '+name+' has no current file or preserved snapshot matching its recorded hash')
        else:
            resolved[name] = {'path': str(safe_path(match).relative_to(ROOT)), 'sha256': expected,
                              'resolved_from_snapshot': match.resolve() != path.resolve(),
                              'role': 'recorded_calculation_script' if name == 'script' else 'recorded_rule_design'}
    return resolved, problems


def readiness():
    missing, warnings, artifacts = [], [], {}
    tests = {
        'main_analysis': (BASE/'analysis/summary.json', 'complete'),
        'hidden_states': (BASE/'hidden_states/extraction_manifest.json', 'complete'),
        'controllers': (BASE/'controllers/summary.json', 'complete'),
        'cold_cost_calibration': (BASE/'cost_control/summary.json', 'calibration_complete'),
        'declaration_sensitivity': (BASE/'declaration_model_control/summary.json', 'complete'),
        'post_call_guard_diagnostics': (BASE/'post_call_guard_diagnostics/summary.json', 'complete'),
    }
    for name, (path, flag) in tests.items():
        if not path.is_file():
            missing.append(str(path.relative_to(ROOT)))
            continue
        try:
            data = read(path)
        except (ValueError, OSError) as error:
            missing.append(str(path.relative_to(ROOT))+' (unreadable: '+str(error)+')')
            continue
        artifacts[name] = {'path': str(path.relative_to(ROOT)), 'sha256': sha(path.read_bytes())}
        if data.get(flag) is not True:
            missing.append(str(path.relative_to(ROOT))+' ('+flag+' is not true)')
        if name == 'main_analysis' and data.get('integrity', {}).get('all_pass') is not True:
            missing.append('Main frozen-data/request integrity audit did not pass')
        if name == 'hidden_states' and data.get('n') != 1100:
            missing.append('Expected 1100 extracted same-model states')
        if name == 'controllers':
            for suite, n in SUITES.items():
                if data.get('suites', {}).get(suite, {}).get('n') != n:
                    missing.append('Controller evaluation did not retain all '+suite+' views')
        if name == 'cold_cost_calibration':
            if data.get('n_selected') != 100 or data.get('n_complete') != 100:
                missing.append('Expected all 100 preselected cost-control units')
            if data.get('cost_observation_complete') is not True:
                warnings.append('Cost controls retain unresolved request-cost observations; do not claim exact total cost.')
        if name == 'declaration_sensitivity' and data.get('n_inputs') != 40:
            missing.append('Expected all 40 independent declaration-control inputs')
        if name == 'post_call_guard_diagnostics':
            resolved, problems = guard_provenance()
            missing.extend(problems)
            artifacts[name]['resolved_provenance'] = resolved
            if data.get('confirmatory') is not False or data.get('registered_after_main_baseline_inspection') is not True:
                warnings.append('Post-call guards must retain their post-hoc exploratory status, not be presented as confirmatory pre-call routing.')
    branch_counts = {}
    state_counts = {}
    for suite, n in SUITES.items():
        path = BASE/('manifest_'+suite+'.json')
        if not path.is_file():
            missing.append(str(path.relative_to(ROOT)))
            continue
        units = read(path)['units']
        if len(units) != n:
            missing.append('Unexpected '+suite+' frozen-cohort size')
        states = collections.Counter()
        vector_counts = collections.Counter()
        for unit in units:
            vector = BASE/'hidden_states'/suite/(unit['id']+'.npy')
            meta = vector.with_suffix('.json')
            vector_counts['present' if vector.is_file() and meta.is_file() else 'missing'] += 1
            for branch in ('A', 'B', 'C', 'D'):
                result = BASE/'model_raw'/suite/unit['id']/branch/'result.json'
                if not result.is_file():
                    states['missing'] += 1
                else:
                    try:
                        states[read(result).get('status', 'unknown')] += 1
                    except (ValueError, OSError):
                        states['unreadable'] += 1
        branch_counts[suite] = dict(states)
        state_counts[suite] = dict(vector_counts)
        if sum(states[s] for s in TERMINAL) != n*4:
            missing.append(suite+' does not yet have '+str(n*4)+' terminal branch results')
        if vector_counts['present'] != n:
            missing.append(suite+' does not yet have all '+str(n)+' state vectors and metadata files')
    required = [BASE/'REPRODUCE_zh.txt',
                ROOT/'output/reports/static_utility_midpoint_2026_11_07.html',
                ROOT/'output/reports/static_utility_midpoint_2026_11_07.txt']
    required += [BASE/'post_call_guard_diagnostics'/name
                 for name in ('design.json', 'per_view.csv', 'report_zh.txt', 'report_zh.html')]
    required += [BASE/'source_scope_amendment.json', BASE/'controllers/IMPLEMENTATION_zh.txt']
    required += [ROOT/'output/figures/static_utility_main_2026_11_07'/(s+'.png')
                 for s in ('dataset_characteristics', 'measured_baselines', 'heldout_utility_policies')]
    required += [ROOT/script for script in SCRIPTS]
    for path in required:
        if not path.is_file():
            missing.append(str(path.relative_to(ROOT)))
    return {'ready': not missing, 'checked_utc': datetime.now(timezone.utc).isoformat(),
            'missing_or_incomplete': missing, 'warnings': warnings,
            'main_terminal_branch_counts': branch_counts, 'hidden_state_file_counts': state_counts,
            'stage_artifacts': artifacts}


def allowed(path, base):
    relative = path.relative_to(base)
    return not any(part.casefold() in SKIP_DIRS for part in relative.parts[:-1]) and path.suffix.lower() in ALLOW


def collect_files():
    files = {safe_path(ROOT/name) for name in SCRIPTS}
    def add(path, required=True):
        path = safe_path(path)
        if path.is_file():
            files.add(path)
        elif required:
            raise RuntimeError('Required package member missing: '+str(path))
    def tree(base, exclude=()):
        base = safe_path(base)
        if not base.is_dir():
            raise RuntimeError('Package input directory missing: '+str(base))
        for directory, subdirs, names in os.walk(base):
            subdirs[:] = [s for s in subdirs if s.casefold() not in SKIP_DIRS and s not in exclude]
            for name in names:
                path = Path(directory)/name
                if allowed(path, base):
                    add(path)
    tree(BASE)
    prime = ROOT/'data/realworld_utility_2026_11_07'
    tree(prime, exclude=('raw',))
    juliet = ROOT/'data/juliet_complex_2026_11_07'
    tree(juliet)
    tree(ROOT/'data/realworld_declaration_control_2026_11_07')
    for root in ('results/juliet_complex_2026_11_07',
                 'results/primevul_utility_cppcheck_2026_11_07',
                 'results/primevul_utility_cppcheck_exhaustive_2026_11_07',
                 'results/static_utility_hidden_probe_2026_11_07',
                 'output/figures/static_utility_main_2026_11_07'):
        tree(ROOT/root)
    # The published Juliet preparation references the old source selection;
    # include its exact manifest plus the selected original source files.
    add(ROOT/'results/juliet_feasibility_2026_10_20/selection_manifest.json')
    add(ROOT/'data/juliet_download_manifest.json')
    manifest = read(juliet/'manifest.json')
    for unit in manifest['units']:
        for original in unit.get('original_files', []):
            add(ROOT/'data/juliet_subset'/original['original_path'])
    support = ROOT/'data/juliet_subset/testcasesupport'
    for path in support.rglob('*'):
        if path.is_file() and path.suffix.lower() in {'.c', '.h'}:
            add(path)
    reports = ROOT/'output/reports'
    for path in reports.glob('static_utility_midpoint_2026_11_07*'):
        if path.is_file() and path.suffix.lower() in ALLOW:
            add(path)
    return sorted(files, key=lambda p: p.relative_to(ROOT).as_posix())


def expected_input_hashes():
    expected = {}
    def remember(path, value):
        name = safe_path(path).relative_to(ROOT).as_posix()
        if name in expected and expected[name] != value:
            raise RuntimeError('Conflicting frozen hashes for '+name)
        expected[name] = value
    for suite in SUITES:
        manifest = read(BASE/('manifest_'+suite+'.json'))
        remember(ROOT/manifest['source_manifest'], manifest['source_manifest_sha256'])
        remember(ROOT/manifest['tool_manifest'], manifest['tool_manifest_sha256'])
        for unit in manifest['units']:
            for file in unit['code_files']:
                remember(ROOT/file['path'], file['sha256'])
            folder = BASE/unit['prompt_path']
            for filename, key in [('code.txt', 'code_prompt_sha256'), ('A_user.txt', 'A_user_sha256'),
                                  ('A_formatted.txt', 'A_formatted_sha256'), ('report.txt', 'report_sha256')]:
                remember(folder/filename, unit[key])
            state = BASE/'hidden_states'/suite/(unit['id']+'.npy')
            meta = read(state.with_suffix('.json'))
            if meta['formatted_sha256'] != unit['A_formatted_sha256']:
                raise RuntimeError('State no longer refers to the frozen pre-call prompt: '+unit['id'])
            remember(state, meta['state_sha256'])
    prime = ROOT/'data/realworld_utility_2026_11_07'
    for unit in read(prime/'selection_manifest.json')['units']:
        remember(prime/unit['source_path'], unit['raw_sha256'])
        remember(prime/unit['view_path'], unit['view_sha256'])
    controller = read(BASE/'controllers/summary.json')
    for suite in controller['suites'].values():
        for fold in suite['folds']:
            for head in fold['heads'].values():
                if head.get('trained') is True:
                    remember(Path(head['model_path']), head['model_sha256'])
    guards, problems = guard_provenance()
    if problems:
        raise RuntimeError('Guard provenance was not preserved: '+str(problems))
    for item in guards.values():
        remember(ROOT/item['path'], item['sha256'])
    return expected


def dependencies():
    result = {}
    for name in ('static_utility_learning', 'static_utility_plots'):
        path = ROOT/'vendor'/name
        result[name] = sorted([{'name': d.metadata['Name'], 'version': d.version}
                               for d in metadata.distributions(path=[str(path)])], key=lambda x: x['name'].casefold())
    return result


def residency():
    phases = []
    for name, root, stem in [('main_generation', BASE, 'server_process'),
                             ('state_extraction', BASE, 'server_embedding_process'),
                             ('independent_cost_and_declaration', BASE/'cost_control', 'server_process')]:
        start_path = root/(stem+'.json')
        stop_path = root/(stem+'_stopped.json')
        record = {'phase': name, 'start_record': str(start_path.relative_to(ROOT)),
                  'stop_record': str(stop_path.relative_to(ROOT))}
        if start_path.exists() and stop_path.exists():
            start, stop = read(start_path), read(stop_path)
            a = datetime.fromisoformat(stop.get('actualStartUtc', start['startedUtc']).replace('Z', '+00:00'))
            b = datetime.fromisoformat(stop['stoppedUtc'].replace('Z', '+00:00'))
            record.update(pid=start['pid'], process_resident_wall_seconds=(b-a).total_seconds(),
                          includes_loading_idle_and_preparation=True)
        else:
            record['process_resident_wall_seconds'] = None
        phases.append(record)
    complete = all(p['process_resident_wall_seconds'] is not None for p in phases)
    return {'phases': phases, 'all_stop_records_present': complete,
            'process_resident_GPU_hours': sum(p['process_resident_wall_seconds'] for p in phases)/3600 if complete else None,
            'note': 'Recorded GPU-server process residency, not utilization-weighted GPU time or energy. Main invocation wall records remain separate; overlapping request seconds must not be summed as GPU hours.'}


def verify_archive(path):
    with zipfile.ZipFile(path) as archive:
        bad = archive.testzip()
        if bad:
            raise RuntimeError('ZIP CRC failed: '+bad)
        manifest = json.loads(archive.read('PACKAGE_MANIFEST.json'))
        if len({e['path'] for e in manifest}) != len(manifest):
            raise RuntimeError('ZIP manifest contains duplicate member names')
        for entry in manifest:
            data = archive.read(entry['path'])
            if len(data) != entry['bytes'] or sha(data) != entry['sha256']:
                raise RuntimeError('ZIP member hash failed: '+entry['path'])
        names = set(archive.namelist())
        if len(names) != len(archive.namelist()):
            raise RuntimeError('ZIP contains duplicate member names')
        if not {'PACKAGE_SUMMARY.json', 'PACKAGE_DEPENDENCIES.json'}.issubset(names):
            raise RuntimeError('ZIP package metadata is missing')
        declared = {e['path'] for e in manifest} | {'PACKAGE_MANIFEST.json'}
        if names != declared:
            raise RuntimeError('ZIP contains missing or undeclared members')
    return len(manifest)


def package(args, state):
    target = safe_path(TARGET)
    if target.exists() and not args.replace:
        raise RuntimeError('Final archive already exists; use --verify or explicitly --replace this generated ZIP')
    files = collect_files()
    expected = expected_input_hashes()
    names = {p.relative_to(ROOT).as_posix() for p in files}
    if not set(expected).issubset(names):
        raise RuntimeError('Frozen inputs omitted from planned package: '+str(sorted(set(expected)-names)))
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.stem+'.building-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.zip')
    manifest = []
    summary = {'created_utc': datetime.now(timezone.utc).isoformat(), 'readiness': state,
               'scope': 'Local course-research material, no public publication or upstream relicensing.',
               'source_scope': 'PrimeVul official long function extracts are preserved, but some omit upstream declaration-prefix lines. They are not complete projects or guaranteed compilable functions. See source_scope_amendment.json and the independent audit.',
               'external_API_and_GPU_rental_dollars': 0,
               'compute_residency': residency(),
               'excluded_materials': ['4.7 GB model weights', 'inference/scanner binaries and vendor dependencies',
                                      'compiled benchmark binaries and object files', 'unselected full raw dataset splits',
                                      'analysis/partial', 'software_test and synthetic/mock responses'],
               'failure_policy': 'Actual main, tool, feature, calibration and declaration-control attempts remain in their original records. Invalid/skipped outputs are not invented successful calls.',
               'interpretation': 'Controllers use grouped held-out offline replay. They did not reduce calls already performed during full acquisition. Additional hidden-state forwards incur measured costs.'}
    summary['post_call_guard_diagnostics'] = {
        'scope': 'Actual no-new-call offline diagnostics proposed after main baseline inspection; exploratory only, not confirmatory or pre-call learned routing.',
        'static_tool_call_rate': 1.0, 'source_provenance': guard_provenance()[0]}
    with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for index, path in enumerate(files, 1):
            before = path.stat()
            data = path.read_bytes()
            after = path.stat()
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise RuntimeError('Input changed during packaging; partial ZIP retained: '+str(path))
            name = path.relative_to(ROOT).as_posix()
            checksum = sha(data)
            if name in expected and checksum != expected[name]:
                raise RuntimeError('Frozen hash mismatch while packaging: '+name)
            archive.writestr(name, data)
            manifest.append({'path': name, 'bytes': len(data), 'sha256': checksum})
            if index % 2000 == 0:
                print('Packaged', index, '/', len(files), 'files', flush=True)
        for name, value in [('PACKAGE_SUMMARY.json', summary), ('PACKAGE_DEPENDENCIES.json', dependencies())]:
            data = json.dumps(value, ensure_ascii=False, indent=2).encode('utf-8')
            archive.writestr(name, data)
            manifest.append({'path': name, 'bytes': len(data), 'sha256': sha(data)})
        archive.writestr('PACKAGE_MANIFEST.json', json.dumps(manifest, ensure_ascii=False, indent=2))
    verified = verify_archive(temporary)
    temporary.replace(target)
    print(json.dumps({'archive': str(target), 'files': verified, 'bytes': target.stat().st_size,
                      'sha256': sha(target.read_bytes()), 'compute_residency': summary['compute_residency']},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--status-only', action='store_true')
    parser.add_argument('--replace', action='store_true', help='Replace only the specifically named generated final ZIP')
    parser.add_argument('--verify', type=Path, help='Verify an existing package CRC and every declared member SHA256')
    args = parser.parse_args()
    if args.verify:
        print(json.dumps({'verified_archive': str(args.verify.resolve()), 'verified_files': verify_archive(args.verify)}, indent=2))
    else:
        state = readiness()
        print(json.dumps(state, ensure_ascii=False, indent=2), flush=True)
        if state['ready'] and not args.status_only:
            package(args, state)
        elif not state['ready']:
            print('INCOMPLETE: status only. No archive was created or changed.', flush=True)
