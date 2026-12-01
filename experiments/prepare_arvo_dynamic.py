"""Pin and inventory official ARVO metadata; no containers or model are run."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,collections,hashlib,json,sqlite3,urllib.request,re,random,csv

ROOT=Path(__file__).resolve().parent
BASE=ROOT/'data/arvo_dynamic_2026_11_07'
RELEASE='https://api.github.com/repos/n132/ARVO-Meta/releases/tags/v3.0.0'

def now():return datetime.now(timezone.utc).isoformat()
def digest(data):return hashlib.sha256(data).hexdigest()
def dump(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def get(url):
    req=urllib.request.Request(url,headers={'User-Agent':'local-course-security-research','Accept':'application/vnd.github+json'})
    with urllib.request.urlopen(req,timeout=180) as response:return response.read()
def fetch():
    raw=BASE/'raw';raw.mkdir(parents=True,exist_ok=True)
    release_file=raw/'official_release_v3_0_0.json'
    if not release_file.exists():release_file.write_bytes(get(RELEASE))
    release=json.loads(release_file.read_bytes())
    records=[]
    for asset in release['assets']:
        records.append({k:asset.get(k) for k in ('id','name','size','browser_download_url','digest','updated_at')})
    dump(BASE/'release_inventory.json',{'release_url':release['html_url'],'release_id':release['id'],
          'tag_name':release['tag_name'],'published_at':release['published_at'],'assets':records})
    print(json.dumps(records,indent=2),flush=True)
    asset=next((x for x in records if x['name'].lower()=='arvo.db'),None)
    if asset is None:raise RuntimeError('Official release has no arvo.db asset')
    path=raw/'arvo.db'
    if not path.exists():
        data=get(asset['browser_download_url'])
        if len(data)!=asset['size']:raise RuntimeError('Asset size mismatch')
        path.write_bytes(data)
    data=path.read_bytes();actual=digest(data)
    if asset.get('digest') and asset['digest']!='sha256:'+actual:raise RuntimeError('Release asset SHA mismatch')
    tag_file=raw/'official_tag_v3_0_0.json'
    if not tag_file.exists():tag_file.write_bytes(get('https://api.github.com/repos/n132/ARVO-Meta/git/ref/tags/v3.0.0'))
    tag=json.loads(tag_file.read_bytes());sha=tag['object']['sha']
    if tag['object']['type']=='tag':
        annotated=json.loads(get('https://api.github.com/repos/n132/ARVO-Meta/git/tags/'+sha));dump(raw/'annotated_tag.json',annotated);sha=annotated['object']['sha']
    evidence=[]
    for name in ('README.md','LICENSE'):
        dest=raw/('official_'+name.replace('.','_')+'.txt')
        url=f'https://raw.githubusercontent.com/n132/ARVO-Meta/{sha}/{name}'
        if not dest.exists():
            try:dest.write_bytes(get(url))
            except Exception as error:evidence.append({'url':url,'error':repr(error)});continue
        evidence.append({'url':url,'path':str(dest.relative_to(BASE)),'sha256':digest(dest.read_bytes()),'bytes':dest.stat().st_size})
    manifest={'downloaded_utc':now(),'dataset':'ARVO official metadata','version':'v3.0.0','release_url':release['html_url'],
              'release_api':RELEASE,'release_id':release['id'],'published_at':release['published_at'],'metadata_commit':sha,
              'asset':asset,'local_path':str(path.relative_to(BASE)),'bytes':len(data),'sha256':actual,'official_digest_matches':asset.get('digest')=='sha256:'+actual,
              'source_evidence':evidence,'not_done':['No Docker image pulls','No container runs','No WSL/service changes','No model calls']}
    dump(BASE/'download_manifest.json',manifest)
    print(json.dumps({'db_bytes':len(data),'db_sha256':actual,'metadata_commit':sha},indent=2),flush=True)

def inventory():
    path=BASE/'raw/arvo.db'
    connection=sqlite3.connect('file:'+path.as_posix()+'?mode=ro',uri=True);connection.row_factory=sqlite3.Row
    tables=[row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    schemas={table:[dict(x) for x in connection.execute('PRAGMA table_info("'+table.replace('"','""')+'")')] for table in tables}
    counts={table:connection.execute('SELECT COUNT(*) FROM "'+table.replace('"','""')+'"').fetchone()[0] for table in tables}
    sample={}
    for table in tables:
        row=connection.execute('SELECT * FROM "'+table.replace('"','""')+'" LIMIT 1').fetchone()
        if row is not None:sample[table]={k:({'type':type(v).__name__,'length':len(v)} if isinstance(v,(str,bytes)) and len(v)>500 else v) for k,v in dict(row).items()}
    result={'inventoried_utc':now(),'tables':tables,'counts':counts,'schemas':schemas,'sample_field_shapes':sample}
    dump(BASE/'schema_inventory.json',result);print(json.dumps(result,indent=2,ensure_ascii=False))

def read_rows():
    path=BASE/'raw/arvo.db'
    connection=sqlite3.connect('file:'+path.as_posix()+'?mode=ro',uri=True);connection.row_factory=sqlite3.Row
    return [dict(x) for x in connection.execute('SELECT * FROM arvo ORDER BY localId')]

def image_reference(command,local_id,variant):
    match=re.search(r'\bn132/arvo:(\d+)-(vul|fix)\b',str(command or ''))
    return match.group() if match and int(match[1])==local_id and match[2]==variant else None

def crash_signature(row):
    # Only for private deduplication, never for model source/context selection.
    frames=[]
    for line in (row.get('crash_output') or '').splitlines():
        if re.search(r'^\s*#\d+',line) and '/src/' in line:
            value=re.sub(r'^\s*#\d+\s+(?:0x[0-9a-fA-F]+\s+)?(?:in\s+)?','',line)
            value=re.sub(r'0x[0-9a-fA-F]+','<address>',value)
            value=re.sub(r'\s+',' ',value).strip()
            frames.append(value)
            if len(frames)==3:break
    if not frames:return None
    return digest(json.dumps([row.get('crash_type'),frames],sort_keys=True).encode())

def candidates():
    rows=read_rows();candidates=[];excluded=[]
    for row in rows:
        ident=int(row['localId']);safe_id=digest(f'ARVOv3|{ident}|1701'.encode())[:20]
        images={variant:image_reference(row.get('reproducer_'+variant),ident,variant) for variant in ('vul','fix')}
        reasons=[]
        if not row.get('reproduced'):reasons.append('not_marked_reproduced')
        if not row.get('patch_located'):reasons.append('patch_not_located')
        if row.get('sanitizer')!='asan':reasons.append('not_primary_ASan_sanitizer')
        if str(row.get('language','')).lower() not in {'c','c++'}:reasons.append('not_C_or_CPP')
        if not all(images.values()):reasons.append('missing_or_inconsistent_variant_image_reference')
        if not re.fullmatch(r'[0-9a-fA-F]{7,64}',str(row.get('fix_commit') or '')):reasons.append('missing_git_fix_commit')
        record={'safe_bug_id':safe_id,'localId':ident,'project':row['project'],'repo_addr':row.get('repo_addr'),
                'fix_commit':row.get('fix_commit'),'language':row.get('language'),'sanitizer':row.get('sanitizer'),
                'fuzz_target':row.get('fuzz_target'),'fuzz_engine':row.get('fuzz_engine'),'images':images,
                'marked_reproduced':bool(row.get('reproduced')),'patch_located':bool(row.get('patch_located')),
                'marked_verified':bool(row.get('verified')),'submodule_bug':bool(row.get('submodule_bug')),
                'crash_signature_sha256':crash_signature(row),'metadata_ref':{'sqlite':'raw/arvo.db','table':'arvo','localId':ident},
                'eligible_by_metadata':not reasons,'exclusion_reasons':reasons,
                'source_paths_from_expected_crash_used_for_model':False}
        (candidates if not reasons else excluded).append(record)
    # Connected duplicate clusters for choosing one representative bug; project alone is evaluation grouping.
    parent={x['safe_bug_id']:x['safe_bug_id'] for x in candidates}
    def find(x):
        while parent[x]!=x:parent[x]=parent[parent[x]];x=parent[x]
        return x
    def union(a,b):
        a,b=find(a),find(b)
        if a!=b:parent[max(a,b)]=min(a,b)
    owners={}
    for x in candidates:
        keys=[('project_fix',x['project'],x['fix_commit'])]
        if x['crash_signature_sha256']:keys.append(('project_crash_signature',x['project'],x['crash_signature_sha256']))
        for key in keys:
            if key in owners:union(x['safe_bug_id'],owners[key])
            else:owners[key]=x['safe_bug_id']
    groups=collections.defaultdict(list)
    for x in candidates:groups[find(x['safe_bug_id'])].append(x)
    for members in groups.values():
        gid=digest(('dedup_bug|'+'|'.join(sorted(x['safe_bug_id'] for x in members))).encode())[:20]
        for x in members:x['dedup_bug_group']=gid
    counts=collections.Counter(x['project'] for x in candidates)
    unique_counts=collections.Counter(next(iter(v))['project'] for v in groups.values())
    summary={'inventoried_utc':now(),'n_all_records':len(rows),'n_all_projects':len({x['project'] for x in rows}),
             'n_ASan_C_CPP_candidates':len(candidates),'n_candidate_projects':len(counts),'n_dedup_bug_groups':len(groups),
             'reproduced':dict(collections.Counter(str(x['reproduced']) for x in rows)),
             'patch_located':dict(collections.Counter(str(x['patch_located']) for x in rows)),
             'verified':dict(collections.Counter(str(x['verified']) for x in rows)),
             'sanitizers':dict(collections.Counter(x['sanitizer'] for x in rows)),
             'languages':dict(collections.Counter(x['language'] for x in rows)),
             'fuzz_engines':dict(collections.Counter(x['fuzz_engine'] for x in rows)),
             'per_project_candidates':dict(counts.most_common()),'per_project_dedup_groups':dict(unique_counts.most_common()),
             'exclusion_reasons':dict(collections.Counter(r for x in excluded for r in x['exclusion_reasons'])),
             'model_outcomes_read':False,'selection_uses_crash_severity':False,
             'limitations':['Metadata reproducible/patch flags are not local runtime verification. All v3 rows have verified=0.',
                            'Crash signature is private deduplication only, never a model packet/source-location input.',
                            'A dedup group is a conservative heuristic, not proof of independent underlying bugs.',
                            'Image availability and sizes have not been inferred from metadata flags.']}
    dump(BASE/'candidate_inventory.json',summary)
    dump(BASE/'PRIVATE_candidates.json',{'scope':'Metadata only. Never copy directly to model prompts.','candidates':candidates,'excluded':excluded})
    with (BASE/'PRIVATE_candidate_index.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        fields=['safe_bug_id','localId','project','language','sanitizer','fix_commit','fuzz_target','fuzz_engine','dedup_bug_group','marked_verified','submodule_bug']
        writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
        for x in candidates:writer.writerow({k:x[k] for k in fields})
    print(json.dumps({k:v for k,v in summary.items() if k not in {'per_project_candidates','per_project_dedup_groups'}},indent=2))
    print('Top dedup groups perproject',json.dumps(dict(unique_counts.most_common(35)),indent=2))

def draft_plan():
    target=BASE/'PRIVATE_candidate_plan_DRAFT.json'
    if target.exists():print('Existing candidate order preserved:',digest(target.read_bytes()));return
    data=json.loads((BASE/'PRIVATE_candidates.json').read_text(encoding='utf-8'))['candidates']
    by_project=collections.defaultdict(lambda:collections.defaultdict(list))
    for item in data:by_project[item['project']][item['dedup_bug_group']].append(item)
    eligible=sorted(p for p,groups in by_project.items() if len(groups)>=10)
    rng=random.Random(1701);rng.shuffle(eligible);projects=eligible[:10]
    if len(projects)<5:raise RuntimeError('Insufficient projects with10dedup groups')
    orders={}
    for project in projects:
        representatives=[min(members,key=lambda x:x['localId']) for _,members in sorted(by_project[project].items())]
        rng.shuffle(representatives);orders[project]=representatives
    planned=[]
    for depth in range(10):
        for project in projects:
            item=dict(orders[project][depth]);variants=['vul','fix'];rng.shuffle(variants)
            item['instances']=[{'id':digest(f'ARVOv3|{item["localId"]}|{v}|1701'.encode())[:20],
                               'private_variant':v,'image':item['images'][v]} for v in variants]
            planned.append(item)
    result={'created_utc':now(),'status':'DRAFT_METADATA_ORDER_NOT_FINAL_BENCHMARK','seed':1701,
            'source_candidate_sha256':digest((BASE/'PRIVATE_candidates.json').read_bytes()),'eligible_projects_with10groups':len(eligible),
            'rules':'Seeded10projects amongthosewith>=10dedup groups; seeded group representatives;10groups perproject; no severity/LLM result/runtime outcome selection.',
            'n_planned_bugs':len(planned),'n_planned_instances':2*len(planned),'projects':projects,'planned':planned,
            'reserves':{p:[x for x in orders[p][10:40]] for p in projects},
            'not_verified':['Image tag availability','Local execution/reproduction','Complete source/input packet context fit'],
            'model_packet_warning':'This private order contains variant names and image refs. Never copy it or expected-crash metadata into model prompts.'}
    dump(target,result)
    dump(BASE/'safe_instance_ids.json',{'status':'neutral IDs only; no source packets ready','bug_ids':[x['safe_bug_id'] for x in planned],
                                       'instance_ids':[v['id'] for x in planned for v in x['instances']]})
    print(json.dumps({'status':result['status'],'projects':projects,'n_bugs':len(planned),'plan_sha256':digest(target.read_bytes()),
                      'first10':[{k:x[k] for k in ('safe_bug_id','localId','project','fuzz_target','images')} for x in planned[:10]]},indent=2))

def hub_probe():
    plan=load_json(BASE/'PRIVATE_candidate_plan_DRAFT.json');items=plan['planned'][:10];results=[]
    for item in items:
        variants=[]
        for variant in ('vul','fix'):
            tag=f'{item["localId"]}-{variant}'
            path=BASE/'hub_tag_metadata'/(tag+'.json')
            url='https://hub.docker.com/v2/repositories/n132/arvo/tags/'+tag
            try:
                if not path.exists():
                    req=urllib.request.Request(url,headers={'User-Agent':'local-course-security-research'})
                    with urllib.request.urlopen(req,timeout=90) as response:value=json.load(response)
                    dump(path,value)
                else:value=load_json(path)
                supported=[x for x in value.get('images',[]) if x.get('os')=='linux' and x.get('architecture')=='amd64']
                variants.append({'variant':variant,'image':item['images'][variant],'tag_status':value.get('tag_status'),
                                 'available_linux_amd64':bool(supported),'full_size_bytes':value.get('full_size'),
                                 'manifest_digest':supported[0].get('digest') if supported else value.get('digest'),
                                 'size_bytes_linux_amd64':supported[0].get('size') if supported else None,
                                 'metadata_url':url,'metadata_sha256':digest(path.read_bytes()),'metadata_file':str(path.relative_to(BASE))})
            except Exception as error:
                variants.append({'variant':variant,'image':item['images'][variant],'available_linux_amd64':False,
                                 'metadata_url':url,'error':repr(error)})
        result={'safe_bug_id':item['safe_bug_id'],'localId':item['localId'],'project':item['project'],
                'fuzz_target':item['fuzz_target'],'fuzz_engine':item['fuzz_engine'],'fix_commit':item['fix_commit'],
                'metadata_marked_reproduced':item['marked_reproduced'],'metadata_marked_verified':item['marked_verified'],
                'variants':variants,'both_image_tags_available':all(v['available_linux_amd64'] for v in variants),
                'source_root_convention':'/src','exact_project_source_directory':'not inspected; do not infer from expected crash',
                'local_execution_verified':False}
        results.append(result)
        print(item['project'],item['localId'],'both_tags',result['both_image_tags_available'],
              'Hub_reported_MB',[round(v.get('full_size_bytes',0)/1e6,1) for v in variants],flush=True)
    output={'checked_utc':now(),'method':'Docker Hub public tag API only; no registry-manifest GET, no layer/config download, no image pull or container execution.',
            'candidate_plan_sha256':digest((BASE/'PRIVATE_candidate_plan_DRAFT.json').read_bytes()),'cases':results,
            'n_both_tags_available':sum(x['both_image_tags_available'] for x in results),
            'sum_tag_reported_bytes_no_layer_dedup':sum(v.get('full_size_bytes',0) for x in results for v in x['variants']),
            'notes':['Tag presence and metadata marked reproduced are not a locally verified runnable result.',
                     'Hub reported sizes are not measured local unpacked storage and do not account for shared layer reuse.',
                     'No source folders, PoC bytes, binaries or runtime reports have been extracted.',
                     'Expected crash stacks were used privately for grouping only, not source packet localization.']}
    dump(BASE/'PRIVATE_first10_registry_candidates.json',output)
    print(json.dumps({k:v for k,v in output.items() if k!='cases'},indent=2))

def grouping():
    from urllib.parse import urlparse,parse_qs
    items=load_json(BASE/'PRIVATE_candidates.json')['candidates'];parent={x['safe_bug_id']:x['safe_bug_id'] for x in items}
    def find(x):
        while parent[x]!=x:parent[x]=parent[parent[x]];x=parent[x]
        return x
    def union(a,b):
        a,b=find(a),find(b)
        if a!=b:parent[max(a,b)]=min(a,b)
    owners={};mapping={}
    for item in items:
        parsed=urlparse(str(item.get('repo_addr') or ''))
        repo=(parsed.hostname or '').casefold()+'/'+parsed.path.strip('/').casefold()
        query=parse_qs(parsed.query)
        if query.get('p'):repo+='?p='+query['p'][0].casefold().removesuffix('.git')
        if repo.endswith('.git'):repo=repo[:-4]
        if not parsed.hostname:repo='unresolved_project:'+item['project'].casefold()
        keys=[('project',item['project'].casefold()),('repository',repo),('fix_commit',item['fix_commit'].casefold())]
        if item['crash_signature_sha256']:keys.append(('private_crash_signature',item['crash_signature_sha256']))
        for key in keys:
            if key in owners:union(item['safe_bug_id'],owners[key])
            else:owners[key]=item['safe_bug_id']
        mapping[item['safe_bug_id']]={'safe_bug_id':item['safe_bug_id'],'dedup_bug_group':item['dedup_bug_group'],
                                      'project':item['project'],'repository_group':repo,'fix_commit':item['fix_commit']}
    components=collections.defaultdict(list)
    for item in items:components[find(item['safe_bug_id'])].append(item['safe_bug_id'])
    groups=[]
    for members in components.values():
        gid=digest(('evaluation_group|'+'|'.join(sorted(members))).encode())[:20]
        for ident in members:mapping[ident]['evaluation_group']=gid
        groups.append({'evaluation_group':gid,'safe_bug_ids':sorted(members),'projects':sorted({mapping[x]['project'] for x in members})})
    result={'created_utc':now(),'n_candidates':len(items),'n_evaluation_groups':len(groups),'units':list(mapping.values()),'groups':groups,
            'policy':'Evaluation groups connect same project, canonical repository, fix commit or private crash signature. Dedup bugs separately use project+fix/signature. This file is private grouping metadata, never a model prompt.',
            'candidate_plan_unchanged':True}
    dump(BASE/'PRIVATE_grouping.json',result)
    print(json.dumps({'n_candidates':len(items),'n_evaluation_groups':len(groups),'n_cross_project_groups':sum(len(g['projects'])>1 for g in groups)},indent=2))

def load_json(path):return json.loads(path.read_text(encoding='utf-8-sig'))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['fetch','inventory','candidates','draft-plan','hub-probe','grouping']);args=ap.parse_args()
    {'fetch':fetch,'inventory':inventory,'candidates':candidates,'draft-plan':draft_plan,'hub-probe':hub_probe,'grouping':grouping}[args.action]()
