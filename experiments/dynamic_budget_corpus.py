"""Frozen complete-component corpus and native measurements for dynamic routing.

Only ``prepare`` and ``native`` are supported.  Preparation does not inspect any
new run or model outcome.  Native runs require Linux/WSL and execute only the
included parser harnesses on the frozen local input files.  No artificial delay
or workload repetition is added to an individual target invocation.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import collections
import hashlib
import json
import os
import platform
import random
import re
import statistics
import subprocess
import sys
import time

from dynamic_component_pilot import CCFLAGS, case_specs

ROOT = Path(__file__).resolve().parent
BASE = ROOT / 'results/dynamic_budget_2026_11_09'
CORPUS = BASE / 'corpus'
OLD = ROOT / 'results/dynamic_component_pilot_2026_11_07'
SEED = 1701
REPEATS = 3
TIMEOUT = 5


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def immutable(path, data):
    path = Path(path)
    if path.exists():
        if path.read_bytes() != data:
            raise RuntimeError('Refusing to overwrite different frozen data: ' + str(path))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode(value))


def extra_specs():
    """Six additional inputs per family, fixed before new measurements."""
    return {
        'cjson': [
            ('parse', b'{"a":1,"a":2}', None, 'duplicate JSON object names'),
            ('parse', b'{"a":1} trailing', None, 'required NUL-terminated complete parse'),
            ('parse', b'"\\uD800"', None, 'unpaired Unicode surrogate'),
            ('parse', b'[' * 999 + b'0' + b']' * 999,
             "b'[' * 999 + b'0' + b']' * 999", 'nesting just below configured boundary'),
            ('set', b'new-value', None, 'nonnull string replacement API'),
            ('insert', b'ITEM', None, 'nonnull array insertion API'),
        ],
        'parson': [
            ('parse', b'{"a":1,"a":2}', None, 'duplicate JSON object names'),
            ('parse', b'1e400', None, 'nonfinite numeric conversion boundary'),
            ('parse', b'{"a":1}\x00trailing', None, 'embedded NUL terminates parser string'),
            ('parse', b'"\\uD834\\uDD1E"', None, 'paired Unicode surrogate'),
            ('parse', b'[' * 2048 + b'0' + b']' * 2048,
             "b'[' * 2048 + b'0' + b']' * 2048", 'configured nesting boundary'),
            ('parse', b'/*comment*/{"a":1}', None, 'comment handling in plain parse API'),
        ],
        'tinyexpr': [
            ('eval', b'-2^2', None, 'unary-minus and exponent precedence'),
            ('eval', b'2^-2', None, 'negative exponent parsing'),
            ('eval', b'atan2(1,0)', None, 'two-argument built-in function'),
            ('eval', b'sqrt(-1)', None, 'floating-point domain result'),
            ('eval', b'1,2,3', None, 'comma expression handling'),
            ('eval', b'(' * 10000 + b'1' + b')' * 10000,
             "b'(' * 10000 + b'1' + b')' * 10000", 'resource-depth stress'),
        ],
        'pico': [
            ('request', b'GET / HTTP/1.0\r\n\r\n', None, 'HTTP 1.0 no-header request'),
            ('request', b'GET / HTTP/1.1\nHost: x\n\n', None, 'LF-only request line endings'),
            ('request', b'GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n', None, 'obsolete folded header'),
            ('chunked', b'Z\r\nx\r\n0\r\n\r\n', None, 'invalid hexadecimal chunk size'),
            ('chunked', b'4\r\nWi', None, 'incomplete chunk payload'),
            ('chunked', b'1;ext=value\r\nx\r\n0\r\nX: y\r\n\r\n', None,
             'chunk extension and trailer handling'),
        ],
        'inih': [
            ('parse', b'\xef\xbb\xbf[s]\na=1\n', None, 'UTF-8 BOM handling'),
            ('parse', b'[s]\na=\nb:two\n', None, 'empty value and alternate separator'),
            ('parse', b'[s]\na=1\na=2\n', None, 'duplicate keys trigger repeated callbacks'),
            ('parse', b'[s]\na=' + b'x' * 196 + b'\n',
             "b'[s]\\na=' + b'x' * 196 + b'\\n'", 'fixed line-buffer boundary'),
            ('parse', b'[s]\na=' + b'x' * 197 + b'\n',
             "b'[s]\\na=' + b'x' * 197 + b'\\n'", 'fixed line-buffer boundary'),
            ('parse', b'[s]\na=1\x00b=2\n', None, 'embedded NUL in string input'),
        ],
    }


def prepare():
    # Idempotent read-only return preserves the original freeze timestamp.
    frozen = CORPUS / 'freeze.json'
    if frozen.exists():
        validate_corpus()
        print('Already frozen: 72 cases; existing files verified.', flush=True)
        return
    if (BASE / 'native_records.json').exists():
        raise RuntimeError('Native results already exist before corpus freeze.')
    manifest = load(OLD / 'source_manifest.json')
    old_configs = {x['program_key']: x for x in load(OLD / 'programs.json')}
    original = case_specs()
    extras = extra_specs()
    cases, configs = [], []
    for number, program in enumerate(manifest['programs']):
        key = program['key']
        project = 'cjson' if key.startswith('cjson') else key
        alias = f'component_{number:02d}'
        files = []
        for source in old_configs[key]['source_files']:
            original_path = OLD / 'sources' / key / source['name']
            data = original_path.read_bytes()
            if sha(data) != source['sha256']:
                raise RuntimeError('Original source/harness hash mismatch: ' + str(original_path))
            destination = CORPUS / 'sources' / alias / source['name']
            immutable(destination, data)
            files.append({'name': source['name'], 'path': destination.relative_to(ROOT).as_posix(),
                          'sha256': sha(data), 'bytes': len(data),
                          'lines': len(data.splitlines()), 'is_harness': source['name'] == 'pilot_main.c'})
        configs.append({'program_key': key, 'project': project, 'alias': alias,
                        'source_files': files, 'source_revision': program['revision'],
                        'repository': program['repository'], 'upstream_reference': program['reference'],
                        'source_lines': sum(f['lines'] for f in files if not f['is_harness']),
                        'harness_lines': sum(f['lines'] for f in files if f['is_harness'])})
        specs = original[project] + extras[project]
        if len(specs) != 12:
            raise RuntimeError('Exactly twelve frozen inputs required per configuration')
        for index, (mode, data, expression, mechanism) in enumerate(specs):
            identifier = sha(f'dynamic-budget-v1|{key}|{index}|{SEED}'.encode())[:20]
            path = CORPUS / 'inputs' / (identifier + '.bin')
            immutable(path, data)
            descriptor = {'generator_python': expression or repr(data),
                          'length_bytes': len(data), 'sha256': sha(data),
                          'argv': ['./component_runner', mode, 'input.bin']}
            # Evaluate only the trusted, fixed in-source generators, never model text.
            if eval(descriptor['generator_python'], {'__builtins__': {}}, {}) != data:
                raise RuntimeError('Lossless input generator mismatch')
            case = {'id': identifier, 'project': project, 'program_key': key,
                    'component_alias': alias, 'input_index': index, 'mode': mode,
                    'input_path': path.relative_to(ROOT).as_posix(), 'input_descriptor': descriptor,
                    'source_files': files,
                    'source_lines': configs[-1]['source_lines'],
                    'harness_lines': configs[-1]['harness_lines'],
                    'group_id': project, 'mechanism': mechanism,
                    'scope': ('api_robustness' if mode in ('set', 'insert') and data == b'NULL'
                              else 'resource_stress' if 'stress' in mechanism else 'parser_behavior'),
                    'cohort': 'old_input_new_measurement' if index < 6 else 'additional_fixed_input'}
            if project == 'cjson':
                case['pair_id'] = sha(f'cjson|{mode}|{sha(data)}'.encode())[:20]
            cases.append(case)
    random.Random(SEED).shuffle(cases)
    cases_bytes = encode(cases)
    immutable(BASE / 'cases.json', cases_bytes)
    immutable(CORPUS / 'programs.json', encode(configs))
    freeze = {'frozen_utc': now(), 'before_new_native_or_model_results': True,
              'seed': SEED, 'cases_sha256': sha(cases_bytes), 'cases': len(cases),
              'configurations': len(configs), 'projects': len({x['project'] for x in configs}),
              'script_sha256': sha(Path(__file__).read_bytes()),
              'source_manifest_sha256': sha((OLD / 'source_manifest.json').read_bytes()),
              'compiler_flags': CCFLAGS + ['-lm'], 'native_repeats': REPEATS,
              'native_timeout_seconds': TIMEOUT,
              'selection': 'Six inherited fixed inputs plus six predetermined API/parser/boundary inputs per configuration; no new observed outcome or LLM score used.',
              'grouping': 'All input variants and both cJSON versions remain in the same project group; 72 inputs are only five independent project groups.',
              'source_scope': 'Complete original component .c/.h and separate inherited harness, byte-identical to old frozen artifacts; not whole applications.',
              'outcome_scope': 'A sanitizer-visible event on this exact input/environment; no event does not prove global safety. NULL API tests are robustness, not established attacker reachability. Deep inputs are resource stress, not established CVEs.',
              'cost_scope': 'No sleep or artificial target delay. Three repetitions validate labels; online warm tool cost is the median of one-invocation samples. Compilation is measured once per configuration and reported separately.'}
    immutable(frozen, encode(freeze))
    validate_corpus()
    print(json.dumps({'prepared': len(cases), 'projects': 5, 'configurations': 6,
                      'cases_sha256': freeze['cases_sha256']}, indent=2), flush=True)


def validate_corpus():
    frozen = load(CORPUS / 'freeze.json')
    if sha((BASE / 'cases.json').read_bytes()) != frozen['cases_sha256']:
        raise RuntimeError('Frozen case manifest changed')
    cases = load(BASE / 'cases.json')
    if len(cases) != 72 or len({x['id'] for x in cases}) != 72:
        raise RuntimeError('Frozen case cardinality changed')
    checked = set()
    for case in cases:
        if sha((ROOT / case['input_path']).read_bytes()) != case['input_descriptor']['sha256']:
            raise RuntimeError('Frozen input changed: ' + case['id'])
        for file in case['source_files']:
            if file['path'] not in checked:
                if sha((ROOT / file['path']).read_bytes()) != file['sha256']:
                    raise RuntimeError('Frozen source changed: ' + file['path'])
                checked.add(file['path'])
    return frozen, cases


def normalized_stderr(stderr, configs):
    # Paths, PID and addresses vary by host/run and can expose version aliases.
    # Original bytes remain in run_N.stderr.txt; line numbers/functions remain.
    value = stderr.replace(str(ROOT), 'WORKSPACE')
    for cfg in configs:
        source_dir = str((ROOT / cfg['source_files'][0]['path']).parent)
        value = value.replace(source_dir + '/', 'SOURCE/')
        value = value.replace(source_dir, 'SOURCE')
        exe = str(BASE / 'native' / cfg['alias'] / 'component_runner')
        value = value.replace(exe, 'component_runner')
    # Prefix replacement above may have converted paths to WORKSPACE already.
    value = re.sub(r'WORKSPACE/results/dynamic_budget_2026_11_09/corpus/sources/component_\d+/', 'SOURCE/', value)
    value = re.sub(r'WORKSPACE/results/dynamic_budget_2026_11_09/native/component_\d+/component_runner', 'component_runner', value)
    value = re.sub(r'==\d+==', '==PID==', value)
    value = re.sub(r'0x[0-9a-fA-F]+', '0xADDR', value)
    return value


def native():
    if os.name == 'nt':
        raise RuntimeError('Run native under the existing WSL/Linux Python and GCC')
    import resource
    frozen, cases = validate_corpus()
    configs = load(CORPUS / 'programs.json')
    env = dict(os.environ, LC_ALL='C',
               ASAN_OPTIONS='detect_leaks=0:abort_on_error=1:allocator_may_return_null=1',
               UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
    compiler = subprocess.check_output(['gcc', '--version'], text=True).splitlines()[0]

    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT, TIMEOUT))
        resource.setrlimit(resource.RLIMIT_STACK, (8388608, 8388608))
        resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024, 8 * 1024 * 1024))
        # ASan reserves a large virtual address range. Do not set RLIMIT_AS.

    records, builds = [], []
    for cfg in configs:
        target = BASE / 'native' / cfg['alias']
        target.mkdir(parents=True, exist_ok=True)
        exe = target / 'component_runner'
        build_path = target / 'build.json'
        if build_path.exists() and exe.exists():
            build = load(build_path)
            if build.get('executable_sha256') != sha(exe.read_bytes()):
                raise RuntimeError('Existing executable differs from recorded build')
        else:
            sources = [str(ROOT / x['path']) for x in cfg['source_files'] if x['name'].endswith('.c')]
            command = ['gcc', *CCFLAGS, *sources, '-lm', '-o', str(exe)]
            start = time.perf_counter()
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            build = {'program_key': cfg['program_key'], 'alias': cfg['alias'], 'compiler': compiler,
                     'command': command, 'seconds': time.perf_counter() - start,
                     'returncode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr,
                     'source_hashes': {x['path']: x['sha256'] for x in cfg['source_files']},
                     'frozen_cases_sha256': frozen['cases_sha256'], 'created_utc': now()}
            if result.returncode == 0:
                build['executable_sha256'] = sha(exe.read_bytes())
            save(build_path, build)
            if result.returncode:
                raise RuntimeError('Compilation failed: ' + cfg['alias'] + '\n' + result.stderr)
        builds.append(build)
        for case in (x for x in cases if x['program_key'] == cfg['program_key']):
            directory = target / case['id']
            directory.mkdir(parents=True, exist_ok=True)
            existing = directory / 'record.json'
            if existing.exists():
                record = load(existing)
                if (record['input_sha256'] != case['input_descriptor']['sha256']
                        or record['binary_sha256'] != build['executable_sha256']):
                    raise RuntimeError('Existing run does not match frozen executable/input')
                records.append(record)
                continue
            runs = []
            for rep in range(REPEATS):
                command = [str(exe), case['mode'], str(ROOT / case['input_path'])]
                start = time.perf_counter()
                try:
                    run = subprocess.run(command, cwd=directory, env=env, capture_output=True,
                                         timeout=TIMEOUT, preexec_fn=limits)
                    stdout, stderr, rc, timed_out = run.stdout, run.stderr, run.returncode, False
                except subprocess.TimeoutExpired as error:
                    stdout, stderr, rc, timed_out = error.stdout or b'', error.stderr or b'', None, True
                elapsed = time.perf_counter() - start
                (directory / f'run_{rep}.stdout.txt').write_bytes(stdout)
                (directory / f'run_{rep}.stderr.txt').write_bytes(stderr)
                so, se = stdout.decode('utf-8', errors='replace'), stderr.decode('utf-8', errors='replace')
                event = bool(re.search(r'AddressSanitizer|runtime error:', se)) or rc in (-11, -7)
                outcome = ('timeout' if timed_out else 'memory_error' if event
                           else 'completed' if rc == 0 else 'rejected' if rc == 2 and so.startswith('REJECT')
                           else 'other_error')
                runs.append({'repeat': rep, 'command': command, 'seconds': elapsed, 'returncode': rc,
                             'timed_out': timed_out, 'outcome': outcome, 'memory_error': event,
                             'stdout': so, 'stdout_sha256': sha(stdout), 'stderr_sha256': sha(stderr),
                             'stderr_bytes': len(stderr)})
            stable = len({(x['outcome'], x['memory_error'], x['stdout']) for x in runs}) == 1
            first = runs[0]
            stderr_text = (directory / 'run_0.stderr.txt').read_text(encoding='utf-8', errors='replace')
            normalized = normalized_stderr(stderr_text, configs)
            feedback = {'compiler': compiler, 'build_status': 'success',
                        'command': ['./component_runner', case['mode'], 'input.bin'],
                        'returncode': first['returncode'], 'stdout': first['stdout'],
                        'stderr': normalized[:9000], 'stderr_truncated': len(normalized) > 9000,
                        'stderr_normalization': 'Host paths, process IDs and hexadecimal addresses replaced; original diagnostic files retained.',
                        'timed_out': first['timed_out'], 'timeout_seconds': TIMEOUT,
                        'execution_seconds': first['seconds']}
            record = {'id': case['id'], 'project': case['project'], 'program_key': case['program_key'],
                      'group_id': case['group_id'], 'scope': case['scope'],
                      'truth': {'outcome': first['outcome'], 'memory_error': first['memory_error'], 'stdout': first['stdout']},
                      'feedback': feedback, 'runs': runs, 'stable_labels': stable,
                      'warm_execution_seconds': statistics.median(x['seconds'] for x in runs),
                      'first_execution_seconds': first['seconds'],
                      'build_seconds': build['seconds'], 'build_cost_shared_across_inputs': True,
                      'input_sha256': case['input_descriptor']['sha256'],
                      'binary_sha256': build['executable_sha256'], 'created_utc': now()}
            save(existing, record)
            records.append(record)
            print(cfg['alias'], case['input_index'], first['outcome'], 'stable=' + str(stable), flush=True)
    by_id = {r['id']: r for r in records}
    ordered = [by_id[x['id']] for x in cases]
    save(BASE / 'native_records.json', ordered)
    save(CORPUS / 'native_builds.json', builds)
    environment = {'created_utc': now(), 'platform': platform.platform(), 'python': sys.version,
                   'compiler': compiler, 'ccflags': CCFLAGS + ['-lm'],
                   'asan_options': env['ASAN_OPTIONS'], 'ubsan_options': env['UBSAN_OPTIONS'],
                   'stack_bytes': 8388608, 'timeout_seconds': TIMEOUT, 'repeats': REPEATS,
                   'n_cases': len(ordered), 'stable_cases': sum(x['stable_labels'] for x in ordered),
                   'outcomes': dict(collections.Counter(x['truth']['outcome'] for x in ordered)),
                   'scope_outcomes': {scope: dict(collections.Counter(x['truth']['outcome'] for x in ordered if x['scope'] == scope))
                                      for scope in sorted({x['scope'] for x in ordered})},
                   'one_time_compilation_seconds': sum(x['seconds'] for x in builds),
                   'all_three_repeat_execution_seconds': sum(y['seconds'] for x in ordered for y in x['runs']),
                   'mean_one_invocation_median_seconds': statistics.mean(x['warm_execution_seconds'] for x in ordered),
                   'cold_build_plus_single_run_cost': 'Per-case build_seconds plus one run is a no-build-cache scenario; do not charge repeated compilation when reusing one built binary.',
                   'label_scope': 'Only these inputs and this environment. A clean run is not a global safety proof; API NULL cases and depth stress do not establish attacker reachability.'}
    save(CORPUS / 'native_environment.json', environment)
    print(json.dumps(environment, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('prepare', 'native'))
    action = parser.parse_args().action
    {'prepare': prepare, 'native': native}[action]()
