"""Independently audit the frozen H2/C2 extension using files only.

No collector is imported, model is contacted, source is executed, or verdict is
scored. A default run requires all 100 selected cases to be terminal. Use
--completed-only for an explicitly partial integrity audit during collection.
"""
from __future__ import annotations
import argparse
import ast
import collections
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parent
MAIN = ROOT / 'results/dynamic_vulnerability_2026_11_09'
BASE = MAIN / 'decomposed_extension'
BRANCHES = ('H2', 'C2')
PRIVATE = {'truth', 'label', 'labels', 'vulnerable', 'cwe', 'cve', 'family', 'expected', 'oracle'}
BLOCK_FIELDS = {'id', 'name', 'dependencies', 'source_facts', 'predicted_inputs',
                'predicted_transitions', 'predicted_outputs_or_conditions'}
TOKEN_FIELDS = ('prompt_tokens', 'completion_tokens')


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def exact_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def close(left, right):
    return exact_number(left) and exact_number(right) and math.isclose(left, right, rel_tol=1e-10, abs_tol=1e-8)


def utc(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError('Expected timezone-aware UTC receipt')
    return parsed


def validate_dag(value):
    """Independent DFS/index checks; never calls the collector's sorter."""
    if not isinstance(value, dict) or set(value) != {'blocks'}:
        raise ValueError('Expected blocks only')
    blocks = value['blocks']
    if not isinstance(blocks, list) or not 2 <= len(blocks) <= 6:
        raise ValueError('Expected 2..6 blocks')
    by_id = {}
    for block in blocks:
        if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
            raise ValueError('Wrong block fields')
        for field in ('id', 'name'):
            if not isinstance(block[field], str) or not block[field].strip():
                raise ValueError('Empty block identifier/name')
        if block['id'] in by_id:
            raise ValueError('Repeated block ID')
        for field in BLOCK_FIELDS - {'id', 'name'}:
            items = block[field]
            if not isinstance(items, list) or any(not isinstance(x, str) or not x.strip() for x in items):
                raise ValueError('Invalid state/dependency strings')
            if field != 'dependencies' and not items:
                raise ValueError('Empty state array')
        deps = block['dependencies']
        if len(deps) > 5 or len(deps) != len(set(deps)):
            raise ValueError('Repeated or excessive dependencies')
        by_id[block['id']] = block
    edges = sum(len(x['dependencies']) for x in blocks)
    if not edges:
        raise ValueError('At least one edge required')
    for ident, block in by_id.items():
        if any(dep not in by_id or dep == ident for dep in block['dependencies']):
            raise ValueError('Missing/self dependency')
    active, visited = set(), set()
    def visit(ident):
        if ident in active:
            raise ValueError('Cycle')
        if ident in visited:
            return
        active.add(ident)
        for dep in by_id[ident]['dependencies']:
            visit(dep)
        active.remove(ident)
        visited.add(ident)
    for ident in by_id:
        visit(ident)
    return by_id, edges


def validate_order(original, ordered):
    by_id, edges = validate_dag(original)
    if not isinstance(ordered, list) or len(ordered) != len(by_id):
        raise ValueError('Lost/added blocks')
    ids = [block['id'] for block in ordered]
    if len(ids) != len(set(ids)) or set(ids) != set(by_id):
        raise ValueError('Lost/duplicated IDs')
    index = {ident: number for number, ident in enumerate(ids)}
    for block in ordered:
        if block != by_id[block['id']]:
            raise ValueError('Host changed block state/fact strings or fields')
        if any(index[dep] >= index[block['id']] for dep in block['dependencies']):
            raise ValueError('Dependency is not before its consumer')
    return ids, edges


def validate_stage1(value, branch):
    if branch == 'H2':
        validate_dag(value)
    else:
        if not isinstance(value, dict) or set(value) != {'findings'}:
            raise ValueError('Expected findings only')
        items = value['findings']
        if not isinstance(items, list) or not 2 <= len(items) <= 10 or any(
                not isinstance(x, str) or not x.strip() for x in items):
            raise ValueError('Invalid findings')
    return value


def validate_verdict(value):
    fields = {'vulnerable', 'confidence', 'request_dynamic', 'explanation'}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError('Invalid final schema')
    if value['vulnerable'] is not None and type(value['vulnerable']) is not bool:
        raise ValueError('Invalid verdict type')
    confidence = value['confidence']
    if confidence is not None and (not exact_number(confidence) or not 0 <= confidence <= 1):
        raise ValueError('Invalid confidence')
    if value['vulnerable'] is None and confidence is not None:
        raise ValueError('Unknown verdict requires null confidence')
    if type(value['request_dynamic']) is not bool or not isinstance(value['explanation'], str):
        raise ValueError('Invalid final fields')
    return value


def response_value(response, branch, stage):
    choice = response['choices'][0]
    if choice.get('finish_reason') != 'stop':
        raise ValueError('Incomplete response')
    message = choice['message']
    if message.get('tool_calls') or message.get('function_call'):
        raise ValueError('Model requested unavailable tool')
    value = json.loads(message['content'])
    return validate_stage1(value, branch) if stage == 1 else validate_verdict(value)


def generation(protocol, branch, stage):
    schema = protocol[branch + '_stage1_schema'] if stage == 1 else protocol['stage2_schema']
    return {'model': protocol['model'], 'temperature': protocol['temperature'],
            'top_p': protocol['top_p'], 'seed': protocol['seed'],
            'max_tokens': protocol['stage1_max_tokens' if stage == 1 else 'stage2_max_tokens'],
            'cache_prompt': protocol['cache_prompt'],
            'response_format': {'type': 'json_schema', 'json_schema': {
                'name': branch.lower() + '_stage1' if stage == 1 else 'vulnerability_assessment',
                'strict': True, 'schema': schema}}}


def independent_selection(cases):
    groups = collections.defaultdict(lambda: collections.defaultdict(list))
    for case in cases:
        # Projection intentionally never reads independent labels or correctness.
        row = {key: case[key] for key in ('id', 'group_id', 'pair_id')}
        groups[row['group_id']][row['pair_id']].append(row['id'])
    if len(groups) != 50:
        raise ValueError('Expected 50 groups')
    pairs, selected = [], []
    for group_id in sorted(groups):
        options = groups[group_id]
        if any(len(ids) != 2 for ids in options.values()):
            raise ValueError('Every candidate pair must contain two IDs')
        pair = min(options, key=lambda ident: hashlib.sha256(('1701' + ident).encode()).digest())
        ids = sorted(options[pair])
        pairs.append({'group_id': group_id, 'pair_id': pair,
                      'selection_hash': sha(('1701' + pair).encode()), 'case_ids': ids})
        selected.extend(ids)
    return pairs, sorted(selected, key=lambda ident: hashlib.sha256(('1701' + ident).encode()).digest())


class Auditor:
    def __init__(self):
        self.checks = collections.Counter()
        self.issues = []
        self.counts = collections.Counter()
        self.request_times = []
        self.response_hashes = []

    def check(self, condition, check, location=''):
        self.checks[check] += 1
        if not condition:
            self.issues.append({'check': check, 'location': str(location)})

    def require(self, condition, check, location=''):
        self.check(condition, check, location)
        if not condition:
            raise ValueError(check + ': ' + str(location))

    def stage(self, directory, expected_messages, protocol, branch, number, reports):
        result = load(directory / 'result.json')
        attempts = result['attempts']
        self.require(1 <= len(attempts) <= 2, 'at_most_one_format_retry', directory)
        self.check([x['stage'] for x in attempts] == list(range(len(attempts))), 'attempt_indices_contiguous', directory)
        expected_indices = set(range(len(attempts)))
        for prefix, suffix in [('request_', '.json'), ('applied_prompt_', '.txt'), ('attempt_', '.json')]:
            observed = {int(path.name[len(prefix):-len(suffix)])
                        for path in directory.glob(prefix + '*' + suffix)
                        if path.name[len(prefix):-len(suffix)].isdigit()}
            self.check(observed == expected_indices, 'no_unaccounted_request_template_or_attempt_files',
                       str(directory) + ':' + prefix)
        response_indices = {int(path.stem[len('response_'):]) for path in directory.glob('response_*.json')
                            if path.stem[len('response_'):].isdigit()}
        self.check(response_indices.issubset(expected_indices), 'no_unaccounted_extra_response_capture', directory)
        gen = generation(protocol, branch, number)
        signature = sha(canonical({'messages': expected_messages, 'generation': gen}))
        self.check(result['request_signature'] == signature, 'stage_request_signature', directory)
        cap = gen['max_tokens']
        parsed = None
        content = None
        last_reason = None
        usage = {key: 0 for key in TOKEN_FIELDS}
        elapsed = 0.0
        all_costs = True
        prior_structural_valid = False
        for index, attempt in enumerate(attempts):
            path = directory / f'request_{index}.json'
            request_raw = path.read_bytes()
            request = json.loads(request_raw)
            self.check(request_raw == canonical(request), 'canonical_request_bytes', path)
            self.check(sha(request_raw) == attempt['request_sha256'], 'request_sha256', path)
            messages = expected_messages + ([{'role': 'user', 'content': protocol[
                'stage1_format_correction' if number == 1 else 'stage2_format_correction']}] if index else [])
            self.check(request == dict(gen, messages=messages), 'exact_request_generation_and_messages', path)
            self.check(not any(key in request for key in ('tools', 'functions', 'tool_choice', 'function_call')),
                       'no_execution_capable_API_fields', path)
            self.check(all(m.get('role') in ('system', 'user', 'assistant') for m in request['messages']),
                       'no_tool_role_messages', path)
            joined = '\n'.join(m.get('content', '') for m in request['messages'])
            self.check(all(report not in joined for report in reports), 'no_actual_report_entire_string_in_request', path)
            template_path = directory / f'applied_prompt_{index}.txt'
            template_raw = template_path.read_bytes()
            self.check(sha(template_raw) == attempt['context']['prompt_sha256'], 'applied_template_sha256', template_path)
            template = template_raw.decode('utf-8')
            self.check(all(m['content'] in template for m in request['messages']), 'template_contains_each_full_message', template_path)
            context = attempt['context']
            self.check(type(context.get('prompt_tokens')) is int and context['prompt_tokens'] >= 0 and
                       context['context_upper_bound'] == context['prompt_tokens'] + cap + 256 and
                       context['context_upper_bound'] <= 32768, 'saved_context_budget', path)
            saved = load(directory / f'attempt_{index}.json')
            self.check(all(attempt.get(key) == value for key, value in saved.items()),
                       'attempt_file_metadata_matches_result', path)
            started_path = directory / f'attempt_{index}.started.json'
            if started_path.exists():
                started = load(started_path)
                self.check(started['request_sha256'] == sha(request_raw), 'started_request_sha256', started_path)
                self.request_times.append(utc(started['started_utc']))
            if index:
                self.check(not prior_structural_valid, 'retry_only_after_structure_or_truncation_failure', path)
            response_path = directory / f'response_{index}.json'
            if response_path.exists():
                raw = response_path.read_bytes()
                self.check(sha(raw) == attempt.get('response_sha256'), 'response_sha256', response_path)
                self.response_hashes.append(sha(raw))
                response = json.loads(raw)
                self.check(attempt.get('usage', {}) == response.get('usage', {}) and
                           attempt.get('timings', {}) == response.get('timings', {}),
                           'response_usage_timings_metadata', response_path)
                try:
                    choice = response['choices'][0]
                    last_reason = choice.get('finish_reason')
                    text = choice.get('message', {}).get('content')
                    content = text if isinstance(text, str) else None
                except (IndexError, KeyError, TypeError):
                    pass
                try:
                    parsed = response_value(response, branch, number)
                    prior_structural_valid = True
                except (ValueError, KeyError, IndexError, TypeError):
                    prior_structural_valid = False
                if parsed is not None:
                    self.check(index == len(attempts) - 1, 'stop_after_first_structurally_valid_response', response_path)
            else:
                self.check(not attempt.get('response_sha256') and attempt.get('cost_complete') is False,
                           'uncaptured_failure_not_claimed_measured', path)
            cost = attempt.get('wall_seconds')
            self.check(cost is None or (exact_number(cost) and cost >= 0), 'nonnegative_attempt_cost', path)
            if attempt.get('cost_complete') is True:
                self.check(cost is not None and response_path.exists(), 'complete_cost_requires_capture_and_timing', path)
            all_costs &= attempt.get('cost_complete') is True
            elapsed += cost or 0
            for key in TOKEN_FIELDS:
                usage[key] += attempt.get('usage', {}).get(key, 0) or 0
            self.counts['API_attempts'] += 1
        self.check(bool(result['valid']) == (parsed is not None) and result['parsed'] == parsed,
                   'stage_valid_parsed_from_original_raw_response', directory)
        self.check(result.get('content') == content and result.get('finish_reason') == last_reason,
                   'stage_content_finish_reason_from_original_response', directory)
        self.check(result['usage'] == usage and close(result['wall_seconds'], elapsed), 'stage_cost_usage_all_attempts', directory)
        self.check(result['cost_complete'] is all_costs, 'stage_cost_completeness', directory)
        self.check(result['actual_tool_calls'] == 0, 'stage_no_executed_tools', directory)
        if number == 1:
            self.check(result.get('semantic_correctness_used_for_retry') is False, 'no_semantic_correctness_retry', directory)
        else:
            self.check(result['final_request_path'] == f'request_{attempts[-1]["stage"]}.json',
                       'stage2_final_request_index', directory)
        self.counts[f'{branch}_stage{number}_terminal'] += 1
        self.counts[f'{branch}_stage{number}_valid'] += int(bool(result['valid']))
        return result


def audit(main_base, base, completed_only=False):
    audit = Auditor()
    protocol_raw = (base / 'protocol.json').read_bytes()
    protocol = json.loads(protocol_raw)
    selection_raw = (base / 'selection.json').read_bytes()
    selection = json.loads(selection_raw)
    receipt = load(base / 'freeze_receipt.json')
    analysis_receipt = load(base / 'analysis_design_receipt.json')
    main_raw = (main_base / 'manifest.json').read_bytes()
    manifest = json.loads(main_raw)
    audit.require(len(manifest['cases']) == 500, 'main_cohort_500')
    pairs, selected_ids = independent_selection(manifest['cases'])
    audit.check(selection['pairs'] == pairs and [c['id'] for c in selection['cases']] == selected_ids,
                'independent_blind_minimum_sha256_pair_selection')
    audit.check(len(selection['cases']) == 100 and selection['n_groups'] == 50 and selection['n_pairs'] == 50,
                'selection_exactly_100_cases_50_pairs_50_groups')
    audit.check(selection['selection_inputs'] == ['id', 'group_id', 'pair_id'] and
                selection['truth_scores_reports_used_for_selection'] is False,
                'selection_no_truth_score_report_fields')
    audit.check(all(not PRIVATE.intersection(case) for case in selection['cases']), 'selection_rows_no_private_labels')
    audit.check(sha(selection_raw) == receipt['selection_sha256'] == analysis_receipt['selection_sha256'],
                'selection_freeze_receipt_sha256')
    audit.check(sha(protocol_raw) == receipt['protocol_sha256'], 'protocol_freeze_receipt_sha256')
    audit.check(sha(main_raw) == protocol['main_manifest_sha256'] == selection['primary_manifest_sha256'] ==
                analysis_receipt['primary_manifest_sha256'], 'primary_manifest_receipts_sha256')
    audit.check(sha((main_base / 'protocol.json').read_bytes()) == protocol['main_protocol_sha256'], 'main_protocol_sha256')
    for name, expected in [('dynamic_vulnerability_decomposed.py', receipt['extension_collector_source_sha256']),
                           ('dynamic_vulnerability_study.py', protocol['main_collector_source_sha256']),
                           ('analyze_dynamic_decomposed.py', analysis_receipt['analyzer_sha256'])]:
        audit.check(sha((ROOT / name).read_bytes()) == expected, 'frozen_source_sha256', name)
    audit.check(protocol['extension_collector_source_sha256'] == receipt['extension_collector_source_sha256'],
                'extension_collector_receipt_agreement')
    audit.check(protocol.get('protocol_revision') == 2 and
                protocol.get('prospective_amendment_id') == '001_stage1_schema_override' and
                isinstance(protocol.get('stage1_system_override'), str) and
                bool(protocol.get('stage1_system_override')) and
                bool(protocol.get('stage1_system_override_position')),
                'prospective_common_stage1_system_override_registered')
    source_tree = ast.parse((ROOT / 'dynamic_vulnerability_decomposed.py').read_text(encoding='utf-8-sig'))
    selector = next(node for node in source_tree.body if isinstance(node, ast.FunctionDef) and node.name == 'select_cases')
    subscript_strings = {node.slice.value for node in ast.walk(selector) if isinstance(node, ast.Subscript) and
                         isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str)}
    audit.check(not PRIVATE.intersection(subscript_strings), 'collector_selection_AST_no_private_label_reads')
    calls = []
    for node in ast.walk(source_tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {'exec', 'eval', 'compile', '__import__'}:
                calls.append(node.func.id)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {
                    'system', 'popen', 'Popen', 'check_output', 'check_call', 'execv', 'execve'}:
                calls.append(node.func.attr)
    imports = {node.names[0].name for node in ast.walk(source_tree) if isinstance(node, ast.Import)}
    audit.check(not calls and not imports.intersection({'subprocess', 'ctypes', 'runpy'}),
                'collector_AST_no_source_execution_backend')
    audit.check(protocol['host_never'] == ['Executes source', 'Executes model-generated code',
                                         'Reads dynamic reports', 'Retries semantic incorrectness'],
                'protocol_no_execution_backend')
    freeze_time = max(utc(receipt['frozen_utc']), utc(protocol['frozen_utc']), utc(selection['frozen_utc']),
                      utc(analysis_receipt['registered_utc']))
    main_by_id = {case['id']: case for case in manifest['cases']}
    all_reports = []
    for ref in load(main_base / 'native_reports_seal.json')['reports']:
        raw = (main_base / ref['report_path']).read_bytes()
        audit.check(sha(raw) == ref['report_sha256'], 'sealed_report_sha256', ref['id'])
        all_reports.append(raw.decode('utf-8'))
    all_reports = set(all_reports)
    preflight_path = base / 'context_preflight.json'
    if preflight_path.exists():
        preflight = load(preflight_path)
        audit.check(preflight['selection_sha256'] == sha(selection_raw) and
                    preflight['protocol_sha256'] == sha(protocol_raw) and
                    preflight['all_checked_before_extension_generation'] is True and
                    {row['id'] for row in preflight['checks']} == set(selected_ids), 'all_100_context_preflight')
    elif not completed_only:
        audit.check(False, 'all_100_context_preflight')
    complete_cases = 0
    branch_cost_complete = 0
    terminal_branches = 0
    selected_set = set(selected_ids)
    case_dir = base / 'cases'
    if case_dir.exists():
        audit.check(all(path.name in selected_set for path in case_dir.iterdir() if path.is_dir()),
                    'no_unselected_extension_cases')
    for case in selection['cases']:
        ident = case['id']
        original = main_by_id[ident]
        audit.check(all(case[key] == original[key] for key in (
            'group_id', 'pair_id', 'outer_fold', 'packet_path', 'packet_sha256',
            'initial_messages_path', 'initial_messages_sha256')), 'selected_public_reference_identity', ident)
        expected_order = sorted(BRANCHES, key=lambda branch: sha(('1701' + ident + branch).encode()))
        audit.check(case['branch_order'] == expected_order, 'frozen_blind_branch_order', ident)
        for field, hash_field in [('packet_path', 'packet_sha256'), ('initial_messages_path', 'initial_messages_sha256')]:
            raw = (main_base / case[field]).read_bytes()
            snap = (base / 'public' / ident / Path(case[field]).name).read_bytes()
            audit.check(raw == snap and sha(raw) == case[hash_field], 'public_snapshot_original_sha256', ident + ':' + field)
        for reference in original['source_references']:
            audit.check(sha((ROOT / reference['path']).read_bytes()) == reference['sha256'], 'unchanged_original_source_sha256', ident)
        present = all((base / 'cases' / ident / branch / 'result.json').exists() for branch in BRANCHES)
        complete_cases += int(present)
        if completed_only and not present:
            continue
        if not present:
            audit.check(False, 'all_cases_terminal', ident)
            continue
        a_dir = main_base / 'cases' / ident / 'A'
        a_raw = (a_dir / 'result.json').read_bytes()
        a = json.loads(a_raw)
        fork_path = base / 'A_forks' / (ident + '.json')
        expected_fork = None
        if isinstance(a.get('content'), str):
            request_raw = (a_dir / a['final_request_path']).read_bytes()
            request = json.loads(request_raw)
            index = int(Path(a['final_request_path']).stem.rsplit('_', 1)[-1])
            response_raw = (a_dir / f'response_{index}.json').read_bytes()
            response = json.loads(response_raw)
            audit.check(a['content'] == response['choices'][0]['message']['content'], 'A_content_exact_captured_response', ident)
            audit.check(a['attempts'][-1]['request_sha256'] == sha(request_raw) and
                        a['attempts'][-1]['response_sha256'] == sha(response_raw), 'A_final_request_response_sha256', ident)
            expected_fork = request['messages'] + [{'role': 'assistant', 'content': a['content']}]
            fork = load(fork_path)
            provenance = fork['provenance']
            audit.check(fork['messages'] == expected_fork, 'A_fork_exact_message_strings', ident)
            audit.check(provenance['A_result_sha256'] == sha(a_raw) and
                        provenance['A_final_request_sha256'] == sha(request_raw) and
                        provenance['A_final_response_sha256'] == sha(response_raw) and
                        provenance['same_A_fork_sha256'] == sha(canonical(expected_fork)) and
                        provenance['A_original_request_signature'] == a['request_signature'], 'A_fork_provenance_receipts', ident)
            audit.check(provenance['A_correctness_accessed'] is False and
                        provenance['actual_report_supplied'] is False and
                        provenance['execution_backend_available'] is False, 'A_fork_no_report_or_execution', ident)
        else:
            audit.check(not fork_path.exists(), 'missing_A_no_fabricated_fork', ident)
        for branch in BRANCHES:
            directory = base / 'cases' / ident / branch
            result = load(directory / 'result.json')
            terminal_branches += 1
            signature = sha(canonical({'fork': expected_fork, 'branch': branch, 'protocol_sha256': sha(protocol_raw)}))
            audit.check(result['request_signature'] == signature and result['branch'] == branch and result['id'] == ident,
                        'branch_request_signature', directory)
            audit.check(result['actual_tool_calls'] == 0 and result['actual_report_supplied'] is False and
                        result['A_shared_cost_included'] is False, 'branch_no_report_execution_or_A_cost', directory)
            stages = []
            if expected_fork is None:
                audit.check(result['status'] == 'missing_A_content' and result['valid'] is False and result['parsed'] is None,
                            'missing_A_retained_terminal_failure', directory)
                audit.check(not (directory / 'stage1/result.json').exists() and
                            not (directory / 'stage2/result.json').exists(), 'missing_A_no_fabricated_stages', directory)
            else:
                provenance = load(directory / 'provenance.json')
                audit.check(provenance == load(fork_path)['provenance'] and
                            result['parent_A_fork_sha256'] == sha(canonical(expected_fork)), 'branch_same_A_provenance', directory)
                first_messages = expected_fork + [
                    {'role': 'system', 'content': protocol['stage1_system_override']},
                    {'role': 'user', 'content': protocol[branch + '_stage1']}]
                first = audit.stage(directory / 'stage1', first_messages, protocol, branch, 1, all_reports)
                stages.append(first)
                audit.check(result['stage1_sha256'] == sha((directory / 'stage1/result.json').read_bytes()) and
                            result['stage1_valid'] is first['valid'] and
                            result['stage1_finish_reason'] == first['finish_reason'], 'branch_stage1_receipt', directory)
                if not first['valid']:
                    audit.check(result['status'] == 'stage1_failure' and result['valid'] is False and
                                result['parsed'] is None and result['stage2_sha256'] is None,
                                'stage1_failure_retained_terminal', directory)
                    audit.check(not (directory / 'stage2').exists() and not (directory / 'stage2_payload.json').exists(),
                                'failed_stage1_no_fabricated_stage2', directory)
                else:
                    payload = load(directory / 'stage2_payload.json')
                    if branch == 'H2':
                        audit.require(set(payload) == {'blocks_leaf_to_root'}, 'H2_payload_key', directory)
                        ids, edges = validate_order(first['parsed'], payload['blocks_leaf_to_root'])
                        topology = load(directory / 'topological_order.json')
                        audit.check(topology == {'topological_ids': ids, 'edge_count': edges,
                                    'ordered_blocks': payload['blocks_leaf_to_root'],
                                    'host_semantic_validation_performed': False}, 'independent_DAG_index_and_unchanged_blocks', directory)
                    else:
                        audit.check(payload == {'findings': first['parsed']['findings']}, 'C2_findings_unmodified_order', directory)
                    text = protocol[branch + '_stage2'] + canonical(payload).decode() + '\nEND PREDICTED DATA'
                    second_messages = expected_fork + [{'role': 'user', 'content': text}]
                    second = audit.stage(directory / 'stage2', second_messages, protocol, branch, 2, all_reports)
                    stages.append(second)
                    audit.check(result['stage2_sha256'] == sha((directory / 'stage2/result.json').read_bytes()),
                                'branch_stage2_receipt', directory)
                    audit.check(result['valid'] is second['valid'] and result['parsed'] == second['parsed'] and
                                result['status'] == ('ok' if second['valid'] else 'stage2_failure'),
                                'branch_final_from_original_stage2_result', directory)
            audit.check(result['usage'] == {key: sum(s['usage'].get(key, 0) for s in stages) for key in TOKEN_FIELDS} and
                        close(result['wall_seconds'], sum(s['wall_seconds'] for s in stages)),
                        'branch_two_stage_cost_sum_excluding_A', directory)
            complete = all(stage['cost_complete'] is True for stage in stages)
            audit.check(result['cost_complete'] is complete, 'branch_cost_completeness', directory)
            branch_cost_complete += int(complete)
            audit.check(result['unknown_due_to_pipeline_failure'] is (not result['valid']), 'pipeline_failure_preserved', directory)
            audit.counts[branch + '_terminal'] += 1
            audit.counts[branch + '_valid_final'] += int(bool(result['valid']))
    # Include started files from currently incomplete cases when establishing the
    # earliest extension request; a partial audit cannot ignore an earlier run.
    for path in (base / 'cases').glob('*/*/stage*/attempt_*.started.json'):
        audit.request_times.append(utc(load(path)['started_utc']))
    first_request = min(audit.request_times) if audit.request_times else None
    if first_request is not None:
        audit.check(freeze_time < first_request, 'all_freezes_before_first_extension_request', first_request)
    elif not completed_only and terminal_branches:
        audit.check(False, 'first_request_start_receipt_available')
    full = complete_cases == 100 and terminal_branches == 200
    if not completed_only:
        audit.check(full, 'full_100_case_extension_terminal')
    result = {'passed': not audit.issues, 'full_extension_audited': full,
              'complete_cases': complete_cases, 'selected_cases': 100,
              'terminal_branches_audited': terminal_branches,
              'stage_counts': dict(audit.counts),
              'branch_cost_complete_count': branch_cost_complete,
              'branch_cost_complete_rate': branch_cost_complete / terminal_branches if terminal_branches else None,
              'checks_performed': sum(audit.checks.values()), 'checks_by_type': dict(audit.checks),
              'issues': audit.issues, 'completed_only': completed_only,
              'audit_utc': datetime.now(timezone.utc).isoformat(),
              'first_extension_request_utc': first_request.isoformat() if first_request else None,
              'latest_required_freeze_utc': freeze_time.isoformat(),
              'auditor_source_sha256': sha(Path(__file__).read_bytes()),
              'raw_response_hash_count': len(audit.response_hashes),
              'raw_response_hashes_digest': sha(canonical(audit.response_hashes)),
              'truth_or_correctness_accessed': False,
              'audit_operations': ['Read files', 'Hash original bytes', 'Parse JSON and Python AST',
                                   'Validate schemas/DAG indices/accounting', 'Write audit JSON and text'],
              'no_model_or_execution_calls': True,
              'limitations': ['Structural validity does not establish faithful or semantically correct simulation.',
                              'No model inference, source execution, tool execution or correctness scoring performed.',
                              'Message-template consistency is checked against saved applied templates and SHA256; tokenizer is not rerun.',
                              'Saved missing costs remain incomplete rather than being inferred from usage.',
                              'The prospective extension has 100 selected entries and does not represent all 500.']}
    output = base / 'analysis'
    output.mkdir(parents=True, exist_ok=True)
    (output / 'independent_extension_audit.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    report = ('Independent extension audit: ' + ('PASS' if result['passed'] else 'FAIL') + '\n' +
              f"Full extension audited: {full}; complete cases: {complete_cases}/100.\n" +
              f"Terminal branches audited: {terminal_branches}/200; measured-cost completeness: {result['branch_cost_complete_rate']}.\n" +
              f"Checks: {result['checks_performed']}; issues: {len(result['issues'])}.\n" +
              'Stage counts: ' + json.dumps(result['stage_counts'], sort_keys=True) + '\n' +
              'No truth/correctness scoring, model requests or execution calls were performed.\n' +
              'A structural pass does not establish faithful simulation.\n')
    (output / 'independent_extension_audit.txt').write_text(report, encoding='utf-8')
    print(report)
    return result


def self_test():
    leaf = {'id': 'l', 'name': 'leaf', 'dependencies': [], 'source_facts': ['unaltered fact'],
            'predicted_inputs': ['0'], 'predicted_transitions': ['x=1'], 'predicted_outputs_or_conditions': ['unknown']}
    root = dict(leaf, id='r', name='root', dependencies=['l'])
    original = {'blocks': [root, leaf]}
    assert validate_order(original, [leaf, root]) == (['l', 'r'], 1)
    bad = [[root, leaf], [leaf], [leaf, dict(root, predicted_inputs=['changed'])], [leaf, leaf]]
    for ordered in bad:
        try:
            validate_order(original, ordered)
        except ValueError:
            pass
        else:
            raise AssertionError('Invalid/mutated ordering accepted')
    for value in [{'blocks': [dict(leaf, dependencies=['r']), root]},
                  {'blocks': [leaf, dict(root, dependencies=['missing'])]},
                  {'blocks': [leaf, dict(root, dependencies=[])]}]:
        try:
            validate_dag(value)
        except ValueError:
            pass
        else:
            raise AssertionError('Invalid DAG accepted')
    cases = [{'id': f'g{g}p{p}v{v}', 'group_id': f'g{g}', 'pair_id': f'g{g}p{p}'}
             for g in range(50) for p in range(3) for v in range(2)]
    pairs, selected = independent_selection(cases)
    assert len(pairs) == 50 and len(selected) == 100
    assert independent_selection(list(reversed(cases))) == (pairs, selected)
    changed = [dict(row, truth=bool(i % 2), correctness=999, report='unused') for i, row in enumerate(cases)]
    assert independent_selection(changed) == (pairs, selected)
    good = {'vulnerable': None, 'confidence': None, 'request_dynamic': True, 'explanation': 'unknown'}
    assert validate_verdict(good) == good
    for value in [dict(good, confidence=0.4), dict(good, vulnerable=1), dict(good, confidence=float('nan'))]:
        try:
            validate_verdict(value)
        except ValueError:
            pass
        else:
            raise AssertionError('Invalid final structure accepted')
    # Exercise byte hashes, stage sums, raw parsing and request/template checks
    # with an isolated fake capture; no collector or network client is imported.
    protocol = {'model': 'fake', 'temperature': 0, 'top_p': 1, 'seed': 1701,
                'cache_prompt': False, 'stage1_max_tokens': 1536, 'stage2_max_tokens': 512,
                'C2_stage1_schema': {'type': 'object'}, 'stage2_schema': {'type': 'object'},
                'stage1_format_correction': 'fix format', 'stage2_format_correction': 'fix verdict'}
    original_fork = [{'role': 'system', 'content': 'original code only'},
                     {'role': 'user', 'content': 'source'},
                     {'role': 'assistant', 'content': 'captured original A'}]
    override = {'role': 'system', 'content': 'Current intermediate stage uses its stage-1 JSON schema.'}
    messages = original_fork + [override, {'role': 'user', 'content': 'review'}]
    assert messages[:len(original_fork)] == original_fork
    assert messages[len(original_fork)] == override
    response = {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps({'findings': ['a', 'b']})}}],
                'usage': {'prompt_tokens': 10, 'completion_tokens': 5}}
    with tempfile.TemporaryDirectory(prefix='independent_extension_audit_selftest_') as temp:
        directory = Path(temp)
        gen = generation(protocol, 'C2', 1)
        request_raw = canonical(dict(gen, messages=messages))
        response_raw = canonical(response)
        template = '\n'.join(m['content'] for m in messages).encode()
        context = {'prompt_tokens': 10, 'context_upper_bound': 10 + 1536 + 256,
                   'prompt_sha256': sha(template)}
        attempt = {'stage': 0, 'request_sha256': sha(request_raw), 'response_sha256': sha(response_raw),
                   'usage': response['usage'], 'timings': {}, 'context': context,
                   'cost_complete': True, 'wall_seconds': 0.5, 'status': 'captured'}
        stage = {'attempts': [attempt], 'valid': True, 'parsed': {'findings': ['a', 'b']},
                 'content': response['choices'][0]['message']['content'], 'finish_reason': 'stop',
                 'request_signature': sha(canonical({'messages': messages, 'generation': gen})),
                 'usage': response['usage'], 'wall_seconds': 0.5, 'cost_complete': True,
                 'actual_tool_calls': 0, 'semantic_correctness_used_for_retry': False}
        for name, value in [('request_0.json', request_raw), ('response_0.json', response_raw),
                            ('applied_prompt_0.txt', template), ('attempt_0.json', canonical(attempt)),
                            ('result.json', canonical(stage))]:
            (directory / name).write_bytes(value)
        auditor = Auditor()
        assert auditor.stage(directory, messages, protocol, 'C2', 1, {'actual report bytes'}) == stage
        assert not auditor.issues
        (directory / 'response_0.json').write_bytes(response_raw + b' ')
        altered = Auditor()
        altered.stage(directory, messages, protocol, 'C2', 1, {'actual report bytes'})
        assert any(x['check'] == 'response_sha256' for x in altered.issues)
    print(json.dumps({'self_test': 'passed', 'tests': ['blind_selection_and_permutation',
        'DAG_index_dependencies_cycles_missing_ids', 'unchanged_state_strings', 'strict_final_schema',
        'isolated_attempt_request_response_template_costs', 'detect_response_byte_mutation'],
        'collector_imported': False, 'model_or_execution_calls': 0}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--main-base', type=Path, default=MAIN)
    parser.add_argument('--base', type=Path, default=BASE)
    parser.add_argument('--completed-only', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    try:
        result = audit(args.main_base.resolve(), args.base.resolve(), args.completed_only)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        raise SystemExit('Audit could not complete; no result declared: ' + repr(error))
    if not result['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
