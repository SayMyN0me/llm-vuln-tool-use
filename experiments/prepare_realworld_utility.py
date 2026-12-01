"""Inventory and freeze public PrimeVul inputs; no code/model is executed."""
from pathlib import Path
from datetime import datetime, timezone
import argparse, collections, hashlib, json, statistics, urllib.request, re, random, time

ROOT = Path(__file__).resolve().parent
BASE = ROOT / 'data/realworld_utility_2026_11_07'
HF_REVISION = '4fd7158322872d711e90f091dbd8673ef32cb1be'
HF_BASE = f'https://huggingface.co/datasets/colin/PrimeVul/resolve/{HF_REVISION}/'
FILES = ['primevul_train_paired.jsonl', 'primevul_valid_paired.jsonl', 'primevul_test_paired.jsonl']

def digest(data):
    return hashlib.sha256(data).hexdigest()

def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')

def fetch(name):
    path = BASE / 'raw' / name
    path.parent.mkdir(parents=True, exist_ok=True)
    url = HF_BASE + name
    if not path.exists():
        req = urllib.request.Request(url, headers={'User-Agent':'course-security-utility-research'})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
        path.write_bytes(data)
    data = path.read_bytes()
    return {'name':name, 'url':url, 'bytes':len(data), 'sha256':digest(data)}

def inventory():
    records = [fetch(name) for name in FILES]
    records.append(fetch('file_info.json'))
    out = {}
    for f in records:
        if f['name'] == 'file_info.json':
            obj = json.loads((BASE/'raw'/f['name']).read_text(encoding='utf-8'))
            out[f['name']] = {'type':type(obj).__name__,'length':len(obj),
                             'sample':dict(list(obj.items())[:2]) if isinstance(obj,dict) else obj[:2]}
            continue
        rows = [json.loads(s) for s in (BASE/'raw'/f['name']).read_text(encoding='utf-8').splitlines() if s.strip()]
        sample = rows[0]
        lengths = [len(r.get('func', r.get('code','')).splitlines()) for r in rows]
        out[f['name']] = {'n_rows':len(rows),'keys':list(sample),'first_noncode':{k:v for k,v in sample.items() if k not in ('func','code')},
                         'code_field_type':type(sample.get('func',sample.get('code'))).__name__,
                         'lines':{'min':min(lengths),'median':statistics.median(lengths),'max':max(lengths)},
                         'target_counts':dict(collections.Counter(str(r.get('target',r.get('label'))) for r in rows))}
    dump(BASE/'download_manifest.json', {'downloaded_utc':datetime.now(timezone.utc).isoformat(),
         'dataset':'PrimeVul paired, pinned public mirror (not the official distribution host)',
         'official_repository':'https://github.com/DLVulDet/PrimeVul','paper':'https://arxiv.org/abs/2403.18624',
         'mirror_revision':HF_REVISION,'files':records})
    dump(BASE/'inventory.json', out)
    print(json.dumps(out,ensure_ascii=False,indent=2))

def detailed_inventory():
    info=json.loads((BASE/'raw/file_info.json').read_text(encoding='utf-8'))
    output={}
    for name in FILES:
        rows=[json.loads(s) for s in (BASE/'raw'/name).read_text(encoding='utf-8').splitlines() if s.strip()]
        pairs=[rows[i:i+2] for i in range(0,len(rows),2)]
        valid=[]; invalid=[]
        for i,q in enumerate(pairs):
            reasons=[]
            if len(q)!=2 or set(x['target'] for x in q)!={0,1}: reasons.append('not_one_vulnerable_one_fixed')
            if len({x['project'] for x in q})!=1: reasons.append('different_project')
            if len({x['commit_id'] for x in q})!=1: reasons.append('different_patch_commit')
            if reasons: invalid.append({'pair_position':i,'indices':[x['idx'] for x in q],'reasons':reasons})
            else: valid.append(q)
        lengths=lambda q:[len(x['func'].splitlines()) for x in q]
        output[name]={
          'rows':len(rows),'adjacent_pairs':len(pairs),'structurally_valid_pairs':len(valid),'invalid_pairs':invalid,
          'projects':len({x['project'] for x in rows}),
          'both_at_least_lines':{str(n):sum(min(lengths(q))>=n for q in valid) for n in (60,80,120)},
          'one_at_least_lines':{str(n):sum(max(lengths(q))>=n for q in valid) for n in (60,80,120)},
          'file_info_row_coverage':sum(str(x['func_hash']) in info for x in rows),
          'complete_metadata_rows':sum(bool(x.get('project_url') and x.get('commit_id')) for x in rows),
          'both_80_projects':len({q[0]['project'] for q in valid if min(lengths(q))>=80}),
          'both_80_project_pair_counts':dict(collections.Counter(q[0]['project'] for q in valid if min(lengths(q))>=80).most_common()),
          'code_CVE_CWE_marker_rows':sum(bool(re.search(r'\bCV[EW][-_ ]?\d',x['func'],re.I)) for x in rows),
        }
    dump(BASE/'detailed_inventory.json',output)
    print(json.dumps(output,ensure_ascii=False,indent=2))

def strip_comments(code):
    """C/C++ phase-2-aware comment removal; preserve strings and all newlines."""
    splice=re.compile(r'\\(?:\r\n|\n|\r)')
    raw_pattern=re.compile(r'(?:u8|u|U|L)?R"([^ ()\\\t\r\n]{0,16})\(')
    logical=[]; mapping=[]; i=0
    while i<len(code):
        m=splice.match(code,i)
        if m: i+=len(m.group()); continue
        logical.append(code[i]); mapping.append(i); i+=1
    text=''.join(logical); result=list(code); literal_positions=set(); i=0; comments=[]
    while i<len(text):
        if text.startswith('//',i):
            end=text.find('\n',i+2); end=len(text) if end<0 else end
            comments.append((i,end)); i=end; continue
        if text.startswith('/*',i):
            end=text.find('*/',i+2)
            if end<0: raise ValueError('unterminated block comment')
            end+=2; comments.append((i,end)); i=end; continue
        raw=raw_pattern.match(text,i)
        if raw:
            end=text.find(')'+raw[1]+'"',i+len(raw.group()))
            if end<0: raise ValueError('unterminated C++ raw string')
            end+=len(raw[1])+2
            literal_positions.update(mapping[i:end]); i=end; continue
        if text[i] in ('"',"'"):
            # A separator inside a numeric C++ literal is not a character literal.
            if text[i]=="'" and i and i+1<len(text) and text[i-1].isalnum() and text[i+1].isalnum():
                prefix=re.search(r'[A-Za-z0-9_]+$',text[:i])
                if prefix and prefix.group()[0].isdigit(): i+=1; continue
            quote=text[i]; start=i; i+=1
            while i<len(text):
                if text[i]=='\\': i+=2; continue
                if text[i]==quote: i+=1; break
                i+=1
            literal_positions.update(mapping[start:i]); continue
        i+=1
    for start,end in comments:
        # Include spliced physical lines between logical comment characters.
        a=mapping[start]; b=mapping[end-1]+1
        for pos in range(a,b):
            if code[pos] not in '\r\n': result[pos]=' '
    return ''.join(result), literal_positions, len(comments)

def normalize_code(code):
    clean,literal,_=strip_comments(code)
    return ''.join(c for i,c in enumerate(clean) if not c.isspace() or i in literal)

def blinded_view(code):
    clean,literal,comments=strip_comments(code)
    mapping={}
    pattern=re.compile(r'\b[A-Za-z_][A-Za-z0-9_]*\b')
    for match in pattern.finditer(clean):
        word=match.group()
        if match.start() in literal: continue
        if re.search(r'CV[EW]_?\d',word,re.I) or word in {'good','bad','goodB2G','goodG2B'}:
            mapping.setdefault(word,'neutral_identifier_'+str(len(mapping)+1))
    if mapping:
        # Rebuild using the original token offsets; do not rename inside literals.
        pieces=[]; end=0
        for match in pattern.finditer(clean):
            pieces.append(clean[end:match.start()])
            pieces.append(mapping.get(match.group(),match.group()) if match.start() not in literal else match.group())
            end=match.end()
        pieces.append(clean[end:]); clean=''.join(pieces)
    return clean, {'comment_spans_removed':comments,'identifier_mapping':mapping,'newlines_preserved':clean.count('\n')==code.count('\n')}

def self_test():
    fixtures=[
      ('int x=a/**/b; // note\n','int x=a    b;        \n'),
      ('char *x="http://a/*b*/"; /* comment */\n',None),
      ('char *x=R"tag(// not a comment /* hello */)tag"; // comment\n',None),
      ('int x; // comment\\\ncontinued\nint y;\n',None),
      ('int x; /\\\n* multi */ int y;\n',None),
      ('int x=1\'000; // comment\n',None),
    ]
    for raw,expected in fixtures:
        clean,_,_=strip_comments(raw)
        assert clean.count('\n')==raw.count('\n') and len(clean)==len(raw)
        if expected is not None: assert clean==expected,(repr(clean),repr(expected))
    assert 'http://a/*b*/' in strip_comments(fixtures[1][0])[0]
    assert '// not a comment /* hello */' in strip_comments(fixtures[2][0])[0]
    assert 'continued' not in strip_comments(fixtures[3][0])[0]
    assert 'multi' not in strip_comments(fixtures[4][0])[0]
    assert "1'000" in strip_comments(fixtures[5][0])[0]
    assert blinded_view('int bad(){char *s="bad CVE-123";return 1;}')[0]=='int neutral_identifier_1(){char *s="bad CVE-123";return 1;}'
    print('Comment/literal/newline/identifier safety fixtures passed',flush=True)

def token_count(code):
    payload=json.dumps({'content':code,'add_special':True}).encode()
    request=urllib.request.Request('http://127.0.0.1:18082/tokenize',data=payload,headers={'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request,timeout=120) as r: value=json.load(r)
    return len(value['tokens'])

def freeze():
    target=BASE/'selection_manifest.json'
    if target.exists(): raise RuntimeError('Selection already frozen; refusing overwrite')
    self_test()
    rows=[json.loads(s) for s in (BASE/'raw/primevul_train_paired.jsonl').read_text(encoding='utf-8').splitlines() if s.strip()]
    info=json.loads((BASE/'raw/file_info.json').read_text(encoding='utf-8'))
    candidates=[]; excluded=[]
    for pair_position in range(len(rows)//2):
        pair=rows[2*pair_position:2*pair_position+2]; reasons=[]
        pair_id=digest(('PrimeVul_train_pair|'+str(pair_position)).encode())[:20]
        if set(x['target'] for x in pair)!={0,1}: reasons.append('pair_not_one_vulnerable_one_fixed')
        if len({x['project'] for x in pair})!=1: reasons.append('different_project')
        if len({x['commit_id'] for x in pair})!=1: reasons.append('different_patch_commit')
        if min(len(x['func'].splitlines()) for x in pair)<80: reasons.append('one_side_below_80_original_lines')
        if reasons:
            excluded.append({'pair_id':pair_id,'pair_position':pair_position,'indices':[x['idx'] for x in pair],'reasons':reasons});continue
        members=[]
        for row in pair:
            try: view,transform=blinded_view(row['func'])
            except ValueError as e: reasons.append(str(e));break
            normalized=normalize_code(view)
            if re.search(r'\bCV[EW][-_ ]?\d',view,re.I): reasons.append('explicit_CVE_CWE_marker_survives_inside_literal')
            metadata=info.get(str(row['func_hash']))
            filename=(metadata or {}).get('file_name') or row.get('file_name') or ''
            suffix=Path(filename).suffix.lower()
            language='cpp' if suffix in {'.cc','.cpp','.cxx','.c++','.hh','.hpp','.hxx'} else 'c'
            language_source='original_file_extension' if suffix in {'.c','.cc','.cpp','.cxx','.c++','.hh','.hpp','.hxx'} else 'function_syntax_heuristic'
            if language_source=='function_syntax_heuristic' and re.search(r'::|\b(?:class|template|namespace|dynamic_cast|static_cast)\b',view):language='cpp'
            members.append({'row':row,'view':view,'transform':transform,'normalized_sha256':digest(normalized.encode()),
                            'language':language,'language_source':language_source,'file_metadata':metadata})
        if len(members)==2 and members[0]['normalized_sha256']==members[1]['normalized_sha256']: reasons.append('same_code_after_blinding_opposite_labels')
        if reasons:
            excluded.append({'pair_id':pair_id,'pair_position':pair_position,'indices':[x['idx'] for x in pair],'reasons':reasons});continue
        candidates.append({'pair_id':pair_id,'pair_position':pair_position,'project':pair[0]['project'],
                           'project_group':pair[0]['project'].casefold(),'commit_id':pair[0]['commit_id'],'members':members})
    # Exclude every pair involved in a cross-pair label conflict before deduplication.
    owners=collections.defaultdict(list)
    for pair in candidates:
        for member in pair['members']: owners[member['normalized_sha256']].append((pair['pair_id'],member['row']['target']))
    conflicts={pair_id for values in owners.values() if len({label for _,label in values})>1 for pair_id,_ in values}
    by_project=collections.defaultdict(list); seen_hashes=set(); dedup=[]
    for pair in candidates:
        hashes={m['normalized_sha256'] for m in pair['members']}
        reason='cross_pair_conflicting_labels' if pair['pair_id'] in conflicts else 'normalized_cross_pair_duplicate' if hashes & seen_hashes else None
        if reason:
            excluded.append({'pair_id':pair['pair_id'],'pair_position':pair['pair_position'],'reasons':[reason]});continue
        seen_hashes.update(hashes);dedup.append(pair)
        by_project[pair['project_group']].append(pair)
    inventory={'structural_long_candidates':len(candidates),'after_normalized_dedup':len(dedup),'projects':len(by_project),
               'exclusion_reasons':dict(collections.Counter(r for e in excluded for r in e['reasons']))}
    dump(BASE/'preselection_inventory.json',inventory); print(json.dumps(inventory,indent=2),flush=True)
    rng=random.Random(1701);projects=sorted(by_project);rng.shuffle(projects)
    for values in by_project.values(): rng.shuffle(values)
    selected=[]; token_cache={}; token_stats=[]; project_counts=collections.Counter(); commit_seen=set()
    # Shuffled round-robin makes project balancing explicit; maximum ten pairs per project.
    depth=0
    while len(selected)<300:
        any_left=False
        for project in projects:
            values=by_project[project]
            if depth>=len(values) or project_counts[project]>=10: continue
            any_left=True;pair=values[depth]
            commit_key=(project,pair['commit_id'])
            if commit_key in commit_seen:
                excluded.append({'pair_id':pair['pair_id'],'pair_position':pair['pair_position'],'reasons':['duplicate_project_patch_commit']});continue
            oversize=False
            for member in pair['members']:
                key=digest(member['view'].encode())
                if key not in token_cache: token_cache[key]=token_count(member['view'])
                member['token_count']=token_cache[key]
                token_stats.append({'pair_id':pair['pair_id'],'original_idx':member['row']['idx'],'tokens':token_cache[key]})
                if token_cache[key]>26268: oversize=True
            if oversize:
                excluded.append({'pair_id':pair['pair_id'],'pair_position':pair['pair_position'],'reasons':['complete_function_exceeds_26268_tokens']});continue
            selected.append(pair);project_counts[project]+=1;commit_seen.add(commit_key)
            if len(selected)%25==0:print('Selected',len(selected),'pairs from',len(project_counts),'projects',flush=True)
            if len(selected)==300:break
        if not any_left:raise RuntimeError('Not enough eligible complete pairs to freeze 300')
        depth+=1
    units=[]; pair_records=[]
    for pair in selected:
        identifiers=[]
        # Do not expose labels, pair identity, CWE or project metadata in view filenames.
        for member in pair['members']:
            row=member['row']; ident=digest(('view|'+str(row['idx'])+'|1701').encode())[:20];identifiers.append(ident)
            suffix='.cpp' if member['language']=='cpp' else '.c'
            source_path=Path('original_functions')/(ident+'.txt');view_path=Path('views')/(ident+suffix)
            for path,text in [(source_path,row['func']),(view_path,member['view'])]:
                (BASE/path).parent.mkdir(parents=True,exist_ok=True);(BASE/path).write_text(text,encoding='utf-8',newline='')
            units.append({'id':ident,'pair_id':pair['pair_id'],'official_split':'train','label':row['target'],'vulnerable':bool(row['target']),
                          'project':row['project'],'project_group':pair['project_group'],'commit_id':row['commit_id'],'cwe':row.get('cwe',[]),
                          'source_path':source_path.as_posix(),'view_path':view_path.as_posix(),'raw_sha256':digest(row['func'].encode()),
                          'view_sha256':digest(member['view'].encode()),'normalized_sha256':member['normalized_sha256'],
                          'original_lines':len(row['func'].splitlines()),'nonblank_code_lines':sum(bool(s.strip()) for s in member['view'].splitlines()),
                          'token_count':member['token_count'],'file_metadata':member['file_metadata'],'original_file_name':row.get('file_name'),
                          'language':member['language'],'language_source':member['language_source'],'original_idx':row['idx'],
                          'original_func_hash':str(row['func_hash']),'transformations':member['transform']})
        pair_records.append({'pair_id':pair['pair_id'],'pair_position':pair['pair_position'],'project':pair['project'],'project_group':pair['project_group'],
                             'commit_id':pair['commit_id'],'unit_ids':identifiers})
    rng.shuffle(units)
    lines=[u['original_lines'] for u in units];nonblank=[u['nonblank_code_lines'] for u in units];tokens=[u['token_count'] for u in units]
    summary={'n_pairs':len(selected),'n_units':len(units),'n_projects':len(project_counts),'max_pairs_per_selected_project':max(project_counts.values()),
             'original_lines':{'min':min(lines),'median':statistics.median(lines),'max':max(lines)},
             'nonblank_code_lines':{'min':min(nonblank),'median':statistics.median(nonblank),'max':max(nonblank)},
             'code_tokens':{'min':min(tokens),'median':statistics.median(tokens),'max':max(tokens)},
             'project_pairs':dict(project_counts),'languages':dict(collections.Counter(u['language'] for u in units)),
             'file_metadata_coverage':sum(u['file_metadata'] is not None for u in units),
             'unique_normalized_code_hashes':len({u['normalized_sha256'] for u in units}),
             'n_distinct_CWEs':len({c for u in units for c in u['cwe']}),
             'identifier_renaming_views':sum(bool(u['transformations']['identifier_mapping']) for u in units)}
    manifest={'frozen_utc':datetime.now(timezone.utc).isoformat(),'dataset':'PrimeVul paired official training split, pinned public mirror',
              'raw_manifest':'download_manifest.json','seed':1701,'summary':summary,'preselection_inventory':inventory,
              'selection':{'n_pairs':300,'minimum_original_lines_both_sides':80,'maximum_complete_code_tokens_each_side':26268,
                           'context_limit':32768,'reserved_tokens':6500,'sampling':'seeded project round-robin, max10pairs/project, one pair/project+patchcommit',
                           'scope':'complete original dataset functions, no body slicing or invented headers/stubs; comments removed for label blinding',
                           'valid_test_policy':'downloaded for inventory only, never used for current selection, thresholds or model prompts',
                           'pair_policy':'preserve adjacent dataset pairs only with one label each and same project+patchcommit; exclude inconsistent metadata; do not repair by similarity'},
              'units':units,'pairs':pair_records,'exclusions':excluded,'tokenization_checks':token_stats,
              'limitations':['Function-level labels are inherited, not newly human-verified. They may contain noise.',
                            'Complete functions are not complete projects or guaranteed standalone translation units; missing declarations/macros may limit static analysis.',
                            'Project-level caller/callee context is not supplied; file metadata is retained for future restoration.',
                            'Balanced selected long-function pairs are not the natural real-world vulnerability prevalence.',
                            'Official valid/test were inventoried but are not current experiment data.']}
    dump(target,manifest);print(json.dumps(summary,ensure_ascii=False,indent=2),flush=True)
    print(target,flush=True)

def canonical_repository(url, fallback):
    from urllib.parse import urlparse, parse_qs
    value=str(url or '').strip()
    if value.endswith('.git'):value=value[:-4]
    if '://' not in value and re.match(r'[^/]+\.[^/]+/',value):value='https://'+value
    p=urlparse(value)
    host=(p.hostname or '').casefold();path=p.path.strip('/').casefold()
    query=parse_qs(p.query)
    # gitweb hosts can name different repositories solely through ?p=repo.git.
    if query.get('p'):
        repository=query['p'][0].strip('/').casefold()
        if repository.endswith('.git'):repository=repository[:-4]
        path=path.rstrip('/')+'?p='+repository
    if host=='www.github.com':host='github.com'
    if host in {'github.com','gitlab.com','bitbucket.org'}:
        parts=path.split('/')
        if len(parts)>=2:path='/'.join(parts[:2])
    if host and path:return host+'/'+path
    if host:return host
    return 'unresolved_project:'+fallback.casefold()

def audit():
    manifest_path=BASE/'selection_manifest.json'
    m=json.loads(manifest_path.read_text(encoding='utf-8'))
    raw={row['idx']:row for row in (json.loads(s) for s in (BASE/'raw/primevul_train_paired.jsonl').read_text(encoding='utf-8').splitlines() if s.strip())}
    sources={}; checks=[]; parent={u['id']:u['id'] for u in m['units']}
    def find(x):
        while parent[x]!=x:parent[x]=parent[parent[x]];x=parent[x]
        return x
    def union(a,b):
        a,b=find(a),find(b)
        if a!=b:parent[max(a,b)]=min(a,b)
    owners={}
    for u in m['units']:
        row=raw[u['original_idx']]; original=(BASE/u['source_path']).read_bytes();view=(BASE/u['view_path']).read_bytes()
        expected,trans=blinded_view(row['func']); expected_bytes=expected.encode()
        checks.append({'id':u['id'],'raw_matches_dataset_and_sha':original==row['func'].encode() and digest(original)==u['raw_sha256'],
                       'view_exact_full_transformation':view==expected_bytes and digest(view)==u['view_sha256'],
                       'newlines_preserved':original.count(b'\n')==view.count(b'\n'),'no_stubs_or_body_slicing':view==expected_bytes,
                       'original_lines_at_least80':len(row['func'].splitlines())>=80})
        if not all(v for k,v in checks[-1].items() if k!='id'):raise RuntimeError('Integrity failure '+u['id'])
        repo=canonical_repository(row.get('project_url'),row['project'])
        u['selection_project_group']=u.get('selection_project_group',u['project_group']);u['project_group']=repo
        u['project_url']=row.get('project_url');u['commit_url']=row.get('commit_url')
        cves=re.findall(r'CVE-\d{4}-\d+',str(row.get('cve','')),re.I)
        sources[u['id']]={'project_url':row.get('project_url'),'commit_url':row.get('commit_url'),'cve':row.get('cve'),
                          'nvd_url':row.get('nvd_url'),'original_idx':row['idx'],'canonical_repository':repo,
                          'pair_id':u['pair_id'],'patch_commit':row['commit_id'],'file_metadata':u['file_metadata']}
        keys=[('repository',repo),('patch_commit',row['commit_id']),('pair',u['pair_id']),('normalized_code',u['normalized_sha256'])]
        keys.extend(('cve',c.upper()) for c in cves)
        for key in keys:
            if key in owners:union(u['id'],owners[key])
            else:owners[key]=u['id']
    components=collections.defaultdict(list)
    for u in m['units']:components[find(u['id'])].append(u['id'])
    byid={u['id']:u for u in m['units']}; groups=[]
    for members in components.values():
        group=digest(('evaluation_group|'+'|'.join(sorted(members))).encode())[:20]
        for ident in members:byid[ident]['evaluation_group']=group
        groups.append({'evaluation_group':group,'unit_ids':sorted(members),
                       'canonical_repositories':sorted({byid[x]['project_group'] for x in members}),
                       'dataset_project_names':sorted({byid[x]['project'] for x in members}),
                       'n_pairs':len({byid[x]['pair_id'] for x in members})})
    for pair in m['pairs']:
        member=byid[pair['unit_ids'][0]]
        pair['selection_project_group']=pair.get('selection_project_group',pair['project_group'])
        pair['project_group']=member['project_group'];pair['evaluation_group']=member['evaluation_group']
    m['summary']['n_dataset_project_names']=m['summary']['n_projects']
    m['summary']['n_canonical_repository_keys']=len({u['project_group'] for u in m['units']})
    m['summary']['n_evaluation_connected_groups']=len(groups)
    m['summary']['unresolved_repository_views']=sum(u['project_group'].startswith('unresolved_project:') for u in m['units'])
    m['summary']['evaluation_group_max_pairs']=max(g['n_pairs'] for g in groups)
    m['grouping_policy']='Selection used casefolded dataset project names; final project_group is canonical repository URL. evaluation_group connects same repository, patch commit, CVE, pair or normalized code, for leakage-aware later splits.'
    m['metadata_audit_utc']=datetime.now(timezone.utc).isoformat()
    # Atomic metadata publication; no source/view/label/selection changes.
    temporary=manifest_path.with_suffix('.json.tmp');dump(temporary,m);temporary.replace(manifest_path)
    dump(BASE/'PRIVATE_SOURCE_INDEX.json',sources)
    dump(BASE/'grouping_audit.json',{'groups':groups,'n_canonical_repository_keys':m['summary']['n_canonical_repository_keys'],
                                  'n_evaluation_connected_groups':len(groups),'policy':m['grouping_policy']})
    dump(BASE/'integrity_audit.json',{'checked_utc':datetime.now(timezone.utc).isoformat(),'n_units':len(checks),'all_match':True,
                                    'selection_manifest_sha256':digest(manifest_path.read_bytes()),'checks':checks,
                                    'model_views_FINAL_READY':True,'source_view_changes_in_audit':False})
    print(json.dumps({'summary':m['summary'],'manifest_sha256':digest(manifest_path.read_bytes()),'all_600_source_view_checks_passed':True},ensure_ascii=False,indent=2))

def provenance():
    def retrieve(url,name):
        req=urllib.request.Request(url,headers={'User-Agent':'course-security-utility-research'})
        with urllib.request.urlopen(req,timeout=120) as r:content=r.read()
        path=BASE/'source_evidence'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(content)
        return {'url':url,'path':path.relative_to(BASE).as_posix(),'bytes':len(content),'sha256':digest(content)}
    commit=retrieve('https://api.github.com/repos/DLVulDet/PrimeVul/commits/main','official_github_commit.json')
    revision=json.loads((BASE/commit['path']).read_text(encoding='utf-8'))['sha']
    evidence=[commit]
    for filename in ('README.md','LICENSE'):
        evidence.append(retrieve(f'https://raw.githubusercontent.com/DLVulDet/PrimeVul/{revision}/{filename}','official_'+filename.replace('.','_')+'.txt'))
    evidence.append(retrieve(HF_BASE+'README.md','mirror_README.txt'))
    result={'retrieved_utc':datetime.now(timezone.utc).isoformat(),'official_repository':'https://github.com/DLVulDet/PrimeVul',
            'official_repository_revision':revision,'paper':'https://arxiv.org/abs/2403.18624',
            'mirror_revision':HF_REVISION,'evidence':evidence,
            'license_scope':'Official experiment-code repository has an MIT license; mirror card declares MIT. This does not relicense all original upstream project source fragments. Preserve original project/commit metadata and upstream licensing; present use is local academic course research.'}
    dump(BASE/'source_provenance.json',result);print(json.dumps(result,indent=2))

if __name__ == '__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['inventory','detailed-inventory','self-test','freeze','audit','provenance']);args=ap.parse_args()
    {'inventory':inventory,'detailed-inventory':detailed_inventory,'self-test':self_test,'freeze':freeze,'audit':audit,'provenance':provenance}[args.action]()
