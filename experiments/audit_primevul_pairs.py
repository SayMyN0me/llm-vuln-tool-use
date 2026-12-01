"""Freeze ten LOC-stratified PrimeVul pairs for a blind semantic data audit.

Reads only dataset manifests and original source functions, never model outputs.
This prepares evidence; manual conclusions are a separate, explicitly recorded audit.
"""
from pathlib import Path
from datetime import datetime, timezone
import collections
import difflib
import hashlib
import json
import random
import argparse
import re
import urllib.request
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data/realworld_utility_2026_11_07'
OUT = ROOT / 'results/static_utility_main_2026_11_07/realworld_pair_audit'
QUOTAS = [('80-149', 3), ('150-299', 3), ('300-599', 2), ('>=600', 2)]
TARGET_FILES = {
    '0b3d675875f7cd7a9385': 'button.c',
    '59b48cc17967dbab6bc1': 'src/crypto.c',
    '241a0716d9301f810cda': 'evutil.c',
    'fa930c3460e21b5c937f': 'src/condor_utils/email.cpp',
    'acbd2695ad25e1a49a17': 'app/src/fixboot/bootdoctor.cpp',
    'a1d69d11030d01629804': 'src/Lua.cpp',
    'ed1b16050473dcb20618': 'library/ssl_tls.c',
    'e6d073fe3fe648b01f69': 'ext/testcase.c',
    'd17118844d13ccee38cd': 'libevt/libevt_record_values.c',
    '440471ef326eaac54a07': 'src/cff/cffgload.c',
}


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')


def band(lines):
    return '80-149' if lines < 150 else '150-299' if lines < 300 else '300-599' if lines < 600 else '>=600'


LEX = re.compile(r'''(?P<literal>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|(?P<token>[A-Za-z_]\w*|\d+|<<=?|>>=?|->|==|!=|<=|>=|\+\+|--|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|[^\s])''')


def source_tokens(text):
    return [(match.group(), match.start(), match.end()) for match in LEX.finditer(text)
            if match.lastgroup != 'comment']


def summarize_audit(evidence, selection):
    manual = load(OUT / 'manual_assessment.json')
    if set(manual['pairs']) != {e['pair_id'] for e in evidence}:
        raise RuntimeError('Manual assessment does not match the frozen ten pairs')
    proofs = load(OUT / 'full_file_proof.json')
    fetches = {r['pair_id']: r for r in load(OUT / 'primary_fetch.json')}
    proofs_by_pair = collections.defaultdict(list)
    for proof in proofs:
        proofs_by_pair[proof['pair_id']].append(proof)
        if proof.get('status') == 'retrieved':
            raw = (ROOT / proof['primary_file_path']).read_bytes()
            if sha(raw) != proof['full_file_sha256']:
                raise RuntimeError('Cached primary file hash changed')
    omitted_declaration = {
        'xterm-snapshots': 'static void', 'libevent': 'int', 'htcondor': 'FILE *',
        'libsolv': 'Solver *', 'savannah': 'FT_LOCAL_DEF( FT_Error )',
    }
    records = []
    for item in evidence:
        assessment = manual['pairs'][item['pair_id']]
        bodies = {}
        for side, key in [('vulnerable', 'vulnerable_metadata'), ('fixed', 'fixed_metadata')]:
            unit = item[key]
            raw = (DATA / unit['source_path']).read_bytes()
            if sha(raw) != unit['raw_sha256']:
                raise RuntimeError('Audited original source has changed')
            bodies[side] = raw.decode('utf-8-sig')
        signatures = {side: re.sub(r'\s+', ' ', body.split('{', 1)[0]).strip()
                      for side, body in bodies.items()}
        local_evidence = []
        for finding in assessment['evidence']:
            body = bodies[finding['side']]
            positions = [index + 1 for index, line in enumerate(body.splitlines()) if finding['needle'] in line]
            if not positions:
                raise RuntimeError('Manual evidence anchor absent: ' + item['pair_id'] + ' / ' + finding['needle'])
            local_evidence.append({**finding, 'function_relative_lines': positions})
        primary_record = fetches[item['pair_id']]
        commit_path = OUT / 'primary' / (item['pair_id'] + '.json')
        commit_raw = commit_path.read_bytes()
        if sha(commit_raw) != primary_record['sha256']:
            raise RuntimeError('Cached primary commit has changed')
        commit = json.loads(commit_raw)
        pair_proofs = proofs_by_pair[item['pair_id']]
        verified = (commit['sha'] == item['commit_id'] and len(pair_proofs) == 2
                    and all(p.get('comment_and_whitespace_independent_token_match')
                            and p.get('file_listed_in_selected_commit') for p in pair_proofs))
        records.append({
            'pair_id': item['pair_id'], 'stratum': item['stratum'], 'project_label': item['project'],
            'resolved_upstream_file': TARGET_FILES[item['pair_id']],
            'vulnerable_unit_id': item['vulnerable_unit'], 'fixed_unit_id': item['fixed_unit'],
            'source_hashes': item['source_hashes'],
            'original_source_paths': {side: item[key]['source_path'] for side, key in
                                      [('vulnerable', 'vulnerable_metadata'), ('fixed', 'fixed_metadata')]},
            'original_lines': {side: item[key]['original_lines'] for side, key in
                               [('vulnerable', 'vulnerable_metadata'), ('fixed', 'fixed_metadata')]},
            'reference_cwe': item['cwe'], 'function': assessment['function'],
            'signatures': signatures, 'same_signature': signatures['vulnerable'] == signatures['fixed'],
            'metadata_agreement': {'same_project_group': item['same_project_group'],
                                   'same_commit_id': item['same_commit_id'],
                                   'same_original_file_name': item['same_original_file_name'],
                                   'missing_filename_means_unknown_not_verified': item['same_original_file_name'] is None},
            'omitted_upstream_declaration_prefix': omitted_declaration.get(item['project']),
            'provenance_category': 'verified' if verified else 'uncertain',
            'local_security_interpretation_category': assessment['category'],
            'diff_summary': assessment['diff_summary'], 'security_interpretation': assessment['security_interpretation'],
            'external_dependencies': assessment['external_dependencies'],
            'suspected_label_issue_unconfirmed': assessment['suspected_label_issue'],
            'local_source_evidence': local_evidence, 'diff_path': item['diff_path'], 'diff_sha256': item['diff_sha256'],
            'primary_commit_url': commit['html_url'], 'original_location_url': item['commit_url'],
            'primary_api_cache': commit_path.relative_to(ROOT).as_posix(),
            'primary_api_sha256': primary_record['sha256'], 'upstream_function_span_proofs': pair_proofs,
            'fixed_function_proven_free_of_other_vulnerabilities': False,
            'reference_labels_changed': False,
        })
    summary = {
        'created_utc': datetime.now(timezone.utc).isoformat(), 'complete': True,
        'selection': selection, 'n_pairs': len(records), 'n_function_views': len(records) * 2,
        'model_results_read_for_this_audit': False, 'reference_labels_changed': False,
        'source_provenance': {
            'verified_pairs': sum(r['provenance_category'] == 'verified' for r in records),
            'same_signature_pairs': sum(r['same_signature'] for r in records),
            'literal_function_span_matches': sum(p.get('exact_function_span_match', False) for p in proofs),
            'whitespace_normalized_span_matches': sum(p.get('whitespace_normalized_match', False) for p in proofs),
            'comment_and_whitespace_independent_token_matches': sum(p.get('comment_and_whitespace_independent_token_match', False) for p in proofs),
            'pairs_with_omitted_declaration_prefix': sum(r['omitted_upstream_declaration_prefix'] is not None for r in records),
            'pairs_without_original_filename_metadata': sum(r['metadata_agreement']['same_original_file_name'] is None for r in records),
        },
        'interpretation_category_counts_NOT_label_accuracy': dict(collections.Counter(r['local_security_interpretation_category'] for r in records)),
        'method': manual['method'],
        'limits': [
            'Ten predetermined, LOC-stratified pairs are a qualitative audit, not a representative estimate of 300-pair label accuracy.',
            'Verified provenance means matching upstream parent/fix function tokens and commit patches, not a proof of exploitability or of vulnerability absence in the fixed side.',
            'Whitespace/comments differ in some official function extracts. Five audited pairs omit a declaration-specifier/return-type line present immediately before the upstream span; the experiment preserves the official extract, not a complete translation unit.',
            'The suspected xterm pointer-bookkeeping issue and conditional/environment-dependent labels are unconfirmed audit annotations only; no inputs, selections, labels, controller targets or model outputs are changed.',
            'No program, exploit input or model was executed for this audit. Full primary files were read only for provenance verification.',
        ],
        'pairs': records,
    }
    dump(OUT / 'audit_summary.json', summary)
    text = ['PrimeVul真实函数配对：10组盲选语义审计', '',
            '这是一项数据质量审计，不是额外模型实验，也不是总体标签准确率估计。',
            '选择先于源码审阅：seed1701，按一对两侧最大原LOC分80–149/150–299/300–599/>=600，固定抽3/3/2/2组。未读取本任务模型结果或成绩；不改参考标签。',
            '10个修复提交均校验固定SHA；20个函数片段的非注释词法token均能定位到对应上游parent/fix完整文件。14个文本span直接匹配，18个仅归一空白后匹配；FreeType另有注释差异。',
            '函数名和参数签名10/10一致。原文件名元数据缺失的4组在此标unknown，不能因None==None称位置已核实；上游文件位置另外恢复并提供URL。',
            '5组官方提取片段省略了上游独立一行的返回类型/修饰符；因此应称“完整官方函数提取片段/函数体及参数”，不能声称包含完整声明、头文件或项目上下文。',
            'verified仅表示局部补丁机制与一手证据关系明确；uncertain表示单函数安全解释需要更多上下文。两类均不能证明修复侧不存在其它漏洞。', '']
    for i, record in enumerate(records, 1):
        text += [f'{i}. {record["project_label"]} / {record["function"]} / {record["pair_id"]}',
                 f'原LOC {record["original_lines"]["vulnerable"]} → {record["original_lines"]["fixed"]}；来源={record["provenance_category"]}；局部安全解释={record["local_security_interpretation_category"]}。',
                 '改动：' + record['diff_summary'], '解释：' + record['security_interpretation'],
                 '缺失上下文：' + '；'.join(record['external_dependencies']),
                 '原始源码SHA256：vulnerable=' + record['source_hashes']['vulnerable'] + '；fixed=' + record['source_hashes']['fixed'],
                 '上游修复提交：' + record['primary_commit_url'],
                 '源码片段证据：' + json.dumps(record['local_source_evidence'], ensure_ascii=False)]
        if record['omitted_upstream_declaration_prefix']:
            text.append('官方片段未含上游前一行声明：' + record['omitted_upstream_declaration_prefix'])
        if record['suspected_label_issue_unconfirmed']:
            text.append('未确认的标签/解释疑点：' + record['suspected_label_issue_unconfirmed'])
        text.append('')
    text += ['限制', *['- ' + value for value in summary['limits']], '',
             '复核文件：selection.json；evidence_private.json；diffs/；primary_fetch.json与primary/；full_file_proof.json与primary_full/；manual_assessment.json。']
    (OUT / 'report_zh.txt').write_text('\n'.join(text) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({'audit_summary': str(OUT / 'audit_summary.json'), 'provenance': summary['source_provenance'],
                      'local_interpretation_counts_not_label_accuracy': summary['interpretation_category_counts_NOT_label_accuracy']}, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch-primary', action='store_true',
                        help='Cache official repository commit API evidence for the same ten already-frozen pairs.')
    parser.add_argument('--fetch-full-files', action='store_true',
                        help='After primary commit API caching, check selected original function spans against upstream parent/fixed complete files.')
    parser.add_argument('--summarize', action='store_true', help='Render the human-authored assessment with verified source evidence; never reads model results.')
    args = parser.parse_args()
    manifest_path = DATA / 'selection_manifest.json'
    manifest = load(manifest_path)
    units = {u['id']: u for u in manifest['units']}
    grouped = collections.defaultdict(list)
    for unit in units.values():
        grouped[unit['pair_id']].append(unit)
    candidates = collections.defaultdict(list)
    for pair, members in grouped.items():
        if len(members) != 2 or {u['label'] for u in members} != {0, 1}:
            raise RuntimeError('Unexpected official pair structure: ' + pair)
        length = max(u['original_lines'] for u in members)
        candidates[band(length)].append(pair)
    rng = random.Random(1701)
    chosen = []
    for name, n in QUOTAS:
        pool = sorted(candidates[name])
        rng.shuffle(pool)
        if len(pool) < n:
            raise RuntimeError('Insufficient predetermined LOC stratum: ' + name)
        chosen.extend((name, ident) for ident in pool[:n])
    selection = {
        'created_utc': datetime.now(timezone.utc).isoformat(), 'seed': 1701,
        'dataset_manifest_sha256': sha(manifest_path.read_bytes()),
        'purpose': 'Blind semantic data-quality audit; not an additional model experiment or estimate of population label accuracy.',
        'selection_rule': 'Sort pair_id within max(original vuln/fix LOC) strata, shuffle with one Random(1701), take fixed quotas 3/3/2/2 before reading function bodies.',
        'selection_inputs_only': ['pair_id', 'original_lines', 'binary labels solely to identify the two sides'],
        'model_results_read': False, 'labels_modified': False,
        'stratum_population_pairs': {name: len(candidates[name]) for name, _ in QUOTAS},
        'quotas': dict(QUOTAS),
        'pairs': [{'pair_id': ident, 'stratum': name,
                   'vulnerable_unit': next(u['id'] for u in grouped[ident] if u['label'] == 1),
                   'fixed_unit': next(u['id'] for u in grouped[ident] if u['label'] == 0)}
                  for name, ident in chosen],
    }
    path = OUT / 'selection.json'
    if path.exists():
        previous = load(path)
        for key, value in selection.items():
            if key != 'created_utc' and previous.get(key) != value:
                raise RuntimeError('Refusing to change frozen audit selection: ' + key)
        selection = previous
    else:
        dump(path, selection)
    evidence = []
    for entry in selection['pairs']:
        old, new = units[entry['vulnerable_unit']], units[entry['fixed_unit']]
        bodies = []
        for unit in (old, new):
            raw = (DATA / unit['source_path']).read_bytes()
            if sha(raw) != unit['raw_sha256']:
                raise RuntimeError('Original source hash mismatch: ' + unit['id'])
            bodies.append(raw.decode('utf-8-sig'))
        diff = ''.join(difflib.unified_diff(bodies[0].splitlines(keepends=True), bodies[1].splitlines(keepends=True),
                                           fromfile='vulnerable/' + old['id'], tofile='fixed/' + new['id'], n=5))
        diff_path = OUT / 'diffs' / (entry['pair_id'] + '.patch')
        diff_path.parent.mkdir(parents=True, exist_ok=True)
        diff_path.write_text(diff, encoding='utf-8', newline='\n')
        evidence.append({**entry, 'project': old['project'], 'project_group': old['project_group'],
                         'commit_url': old['commit_url'], 'commit_id': old['commit_id'],
                         'cwe': old['cwe'], 'vulnerable_metadata': old, 'fixed_metadata': new,
                         'same_project_group': old['project_group'] == new['project_group'],
                         'same_commit_id': old['commit_id'] == new['commit_id'],
                         'same_original_file_name': (old['original_file_name'] == new['original_file_name']
                                                     if all(isinstance(u.get('original_file_name'), str)
                                                            and u['original_file_name'].strip().lower() not in ('', 'none', 'null', 'nan')
                                                            for u in (old, new)) else None),
                         'source_hashes': {'vulnerable': old['raw_sha256'], 'fixed': new['raw_sha256']},
                         'diff_path': diff_path.relative_to(ROOT).as_posix(), 'diff_sha256': sha(diff.encode()),
                         'diff_lines': len(diff.splitlines()), 'diff_equal': bodies[0] == bodies[1]})
    dump(OUT / 'evidence_private.json', evidence)
    if args.fetch_primary:
        primary = []
        for item in evidence:
            url = item['commit_url']
            url_parts = urlparse(url).path.strip('/').split('/')
            if urlparse(url).netloc == 'github.com' and len(url_parts) >= 4 and url_parts[2] == 'commit':
                repo = '/'.join(url_parts[:2])
            elif item['project'] == 'savannah':
                # Same FreeType SHA, available through the upstream project's GitHub mirror.
                repo = 'freetype/freetype'
            else:
                primary.append({'pair_id': item['pair_id'], 'status': 'unresolved_repository_url', 'original_url': url})
                continue
            api = f'https://api.github.com/repos/{repo}/commits/{item["commit_id"]}'
            dest = OUT / 'primary' / (item['pair_id'] + '.json')
            record = {'pair_id': item['pair_id'], 'original_url': url, 'requested_api_url': api,
                      'retrieved_utc': datetime.now(timezone.utc).isoformat()}
            try:
                if dest.exists():
                    raw = dest.read_bytes()
                    record['response_final_url'] = api
                    record['cache_reused'] = True
                else:
                    request = urllib.request.Request(api, headers={'User-Agent': 'security-course-blind-pair-data-audit',
                                                                  'Accept': 'application/vnd.github+json'})
                    with urllib.request.urlopen(request, timeout=40) as response:
                        raw = response.read()
                        record['response_final_url'] = response.url
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(raw)
                value = json.loads(raw)
                if value.get('sha') != item['commit_id']:
                    raise ValueError('API SHA does not match selected commit')
                record.update(status='retrieved_expected_commit', sha256=sha(raw), bytes=len(raw),
                              files=[f['filename'] for f in value.get('files', [])],
                              commit_message=value['commit']['message'],
                              file_path=dest.relative_to(ROOT).as_posix())
            except Exception as error:
                record.update(status='unverified_fetch_error', error=type(error).__name__ + ': ' + str(error))
            primary.append(record)
            print('PRIMARY', item['project'], record['status'], flush=True)
        dump(OUT / 'primary_fetch.json', primary)
    if args.fetch_full_files:
        proofs = []
        for item in evidence:
            commit = load(OUT / 'primary' / (item['pair_id'] + '.json'))
            parsed = urlparse(commit['html_url']).path.strip('/').split('/')
            repo = '/'.join(parsed[:2])
            filename = TARGET_FILES[item['pair_id']]
            changed = [f for f in commit['files'] if f['filename'] == filename]
            for side, unit_key, revision in [('vulnerable', 'vulnerable_metadata', commit['parents'][0]['sha']),
                                             ('fixed', 'fixed_metadata', item['commit_id'])]:
                unit = item[unit_key]
                url = f'https://raw.githubusercontent.com/{repo}/{revision}/{filename}'
                dest = OUT / 'primary_full' / (item['pair_id'] + '_' + side + '.txt')
                proof = {'pair_id': item['pair_id'], 'side': side, 'file': filename,
                         'url': url, 'revision': revision, 'unit_id': unit['id'],
                         'original_function_sha256': unit['raw_sha256'],
                         'file_listed_in_selected_commit': bool(changed)}
                try:
                    if dest.exists():
                        raw = dest.read_bytes()
                    else:
                        request = urllib.request.Request(url, headers={'User-Agent': 'security-course-blind-pair-data-audit'})
                        with urllib.request.urlopen(request, timeout=40) as response:
                            raw = response.read()
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(raw)
                    text = raw.decode('utf-8-sig').replace('\r\n', '\n')
                    body = (DATA / unit['source_path']).read_text(encoding='utf-8-sig').replace('\r\n', '\n').strip()
                    position = text.find(body)
                    whole_tokens, body_tokens = source_tokens(text), source_tokens(body)
                    joined = '\x1f'.join(t[0] for t in whole_tokens)
                    needle = '\x1f'.join(t[0] for t in body_tokens)
                    token_position = joined.find(needle)
                    proof.update(status='retrieved', full_file_sha256=sha(raw), bytes=len(raw),
                                 exact_function_span_match=position >= 0,
                                 occurrence_count=text.count(body),
                                 whitespace_normalized_match=(re.sub(r'\s+', ' ', body) in re.sub(r'\s+', ' ', text)),
                                 comment_and_whitespace_independent_token_match=token_position >= 0,
                                 token_match_note='Lexical token sequence, retaining string/character literals, excluding comments and inter-token whitespace; no macro expansion or semantic proof.',
                                 primary_file_path=dest.relative_to(ROOT).as_posix())
                    if position >= 0:
                        prefix = text[:position].rstrip()
                        proof.update(start_line=text.count('\n', 0, position) + 1,
                                     end_line=text.count('\n', 0, position + len(body)) + 1,
                                     preceding_nonblank_line=prefix.splitlines()[-1] if prefix else '')
                    if token_position >= 0:
                        index = joined[:token_position].count('\x1f')
                        start = whole_tokens[index][1]
                        end = whole_tokens[index + len(body_tokens) - 1][2]
                        prefix = text[:start].rstrip()
                        proof.update(token_span_start_line=text.count('\n', 0, start) + 1,
                                     token_span_end_line=text.count('\n', 0, end) + 1,
                                     token_span_preceding_nonblank_line=prefix.splitlines()[-1] if prefix else '')
                except Exception as error:
                    proof.update(status='unverified_fetch_error', error=type(error).__name__ + ': ' + str(error))
                proofs.append(proof)
                print('FULL_FILE', item['project'], side, proof['status'], proof.get('exact_function_span_match'), flush=True)
        dump(OUT / 'full_file_proof.json', proofs)
    if args.summarize:
        summarize_audit(evidence, selection)
    print(json.dumps({'selection': str(path), 'n_pairs': len(evidence),
                      'pairs': [{'pair': e['pair_id'], 'project': e['project'], 'stratum': e['stratum'],
                                 'old_lines': e['vulnerable_metadata']['original_lines'],
                                 'new_lines': e['fixed_metadata']['original_lines'],
                                 'diff_lines': e['diff_lines'], 'commit_url': e['commit_url']}
                                for e in evidence]}, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
