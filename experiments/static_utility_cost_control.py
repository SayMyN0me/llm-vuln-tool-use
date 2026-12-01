"""Independent source-KV-cold A+B versus D cost calibration; no efficacy scoring."""
from pathlib import Path
from datetime import datetime,timezone
import argparse,collections,csv,hashlib,json,random,time,urllib.request,statistics,math

ROOT=Path(__file__).resolve().parent
MAIN=ROOT/'results/static_utility_main_2026_11_07'
OUT=MAIN/'cost_control'
SEED=1701
ALLOCATION=[13,13,12,12]
D_SUFFIX='\nThe actual static-analyzer report follows. Give your security verdict:\n'
RETRY='Return complete JSON only with the four required fields. Keep the explanation short enough to finish within the output limit.'

def now():return datetime.now(timezone.utc).isoformat()
def digest(data):return hashlib.sha256(data).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def load(path):return json.loads(path.read_text(encoding='utf-8-sig'))
def dump(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def frozen_text(unit,filename,hash_key):
    path=MAIN/unit['prompt_path']/filename;data=path.read_bytes()
    if digest(data)!=unit[hash_key]:raise RuntimeError('Frozen main prompt mismatch: '+str(path))
    return data.decode('utf-8')

def freeze():
    target=OUT/'selection.json'
    if target.exists():
        saved=load(target)
        print(json.dumps({'already_frozen':True,'n':len(saved['units']),'sha256':digest(target.read_bytes())}));return
    protocol=load(MAIN/'protocol.json');settings=protocol['settings']
    rng=random.Random(SEED);chosen=[];population=[];inputs=[]
    for suite in ('juliet','primevul'):
        path=MAIN/f'manifest_{suite}.json';manifest=load(path)
        inputs.append({'suite':suite,'path':str(path.relative_to(ROOT)),'sha256':digest(path.read_bytes()),'n':len(manifest['units'])})
        # Eligibility/ranking use only pre-generation prompt length and neutral ID.
        ordered=sorted(manifest['units'],key=lambda x:(x['A_prompt_tokens'],x['id']))
        n=len(ordered)
        for q,requested in enumerate(ALLOCATION):
            start=q*n//4;end=(q+1)*n//4;stratum=ordered[start:end]
            sampled=rng.sample(stratum,requested)
            population.append({'suite':suite,'quartile':q+1,'rank_start_inclusive':start,'rank_end_exclusive':end,
                               'population_n':len(stratum),'selected_n':requested,
                               'minimum_A_prompt_tokens':stratum[0]['A_prompt_tokens'],'maximum_A_prompt_tokens':stratum[-1]['A_prompt_tokens']})
            for unit in sampled:
                au=frozen_text(unit,'A_user.txt','A_user_sha256');code=frozen_text(unit,'code.txt','code_prompt_sha256')
                report=frozen_text(unit,'report.txt','report_sha256')
                messages_a=[{'role':'system','content':settings['system']},{'role':'user','content':au}]
                messages_d=[{'role':'system','content':settings['system']},{'role':'user','content':code+D_SUFFIX+report}]
                workflow_order=['AB','D'];rng.shuffle(workflow_order)
                snapshots=OUT/'prompts'/suite/unit['id']
                dump(snapshots/'A_messages.json',messages_a);dump(snapshots/'D_messages.json',messages_d)
                (snapshots/'report.txt').write_text(report,encoding='utf-8',newline='')
                row={k:unit[k] for k in ('id','suite','prompt_path','A_prompt_tokens','A_user_sha256','A_formatted_sha256','code_prompt_sha256','report_sha256')}
                row.update(quartile=q+1,stratum_population_n=len(stratum),stratum_selected_n=requested,
                           workflow_order=workflow_order,A_messages_sha256=digest(canonical(messages_a)),D_messages_sha256=digest(canonical(messages_d)),
                           source_files=[{'path':f['path'],'sha256':f['sha256']} for f in unit['code_files']],
                           recorded_tool_seconds=unit['tool_record']['seconds'])
                chosen.append(row)
    rng.shuffle(chosen)
    result={'frozen_utc':now(),'n_units':len(chosen),'seed':SEED,'selection_inputs':inputs,'strata':population,
            'protocol_path':str((MAIN/'protocol.json').relative_to(ROOT)),'protocol_sha256':digest((MAIN/'protocol.json').read_bytes()),
            'settings':settings,'settings_sha256':protocol['settings_sha256'],
            'rules':{'suites':['juliet','primevul'],'per_suite':50,'rank_quartile_allocation':ALLOCATION,
                     'stratification':'Sort by A_prompt_tokens then neutral id; split by floor(q*N/4); seed1701 sample within each quartile.',
                     'selection_uses_only':['suite','A_prompt_tokens','id'],
                     'not_selected_by':['labels','tool status','tool findings','LLM outputs','utility outcomes'],
                     'workflow_order':'AB versus D order shuffled at freeze for every case, followed by frozen case shuffle.',
                     'A':'Initial request uses cache_prompt=false; formatting retries also false.',
                     'B':'Immediately follows newly generated valid A, cache_prompt=true, same code and actual report.',
                     'D':'Independent initial code+report messages, cache_prompt=false; never contains A answer.',
                     'format_retry':'One identical-main format retry; raw attempts and elapsed cost retained.',
                     'resume':'Completed measurements reused; incomplete case starts new attempt and reruns both workflows from scratch; no partial A reuse.',
                     'cost_scope':'Loaded model, environment ready; source-KV-cold requests versus legal within-workflow A-to-B reuse. Not process/model cold start, live routing or full end-to-end latency.',
                     'tool_cost':'Original offline per-view scanner elapsed time reported separately, not remeasured or included in request time.',
                     'efficacy':'No labels or accuracy/utility comparisons are computed from calibration generations.'},
            'units':chosen}
    dump(target,result)
    print(json.dumps({'frozen':True,'n':len(chosen),'sha256':digest(target.read_bytes()),'strata':population},ensure_ascii=False,indent=2))

def inventory():
    path=OUT/'selection.json'
    if not path.exists():print('Cost subset is not frozen. Use --freeze first.');return
    value=load(path)
    print(json.dumps({'mode':'inventory_only','n_units':len(value['units']),'selection_sha256':digest(path.read_bytes()),
                      'by_suite':dict(collections.Counter(u['suite'] for u in value['units'])),'no_gpu_requests':True},indent=2))

def http(url,path,value=None):
    payload=None if value is None else json.dumps(value).encode()
    req=urllib.request.Request(url.rstrip('/')+path,data=payload,headers={'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=900) as response:return json.load(response)

def file_hash(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(4*1024*1024),b''):h.update(block)
    return h.hexdigest()

def write_once(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8',newline='\n') as stream:stream.write(json.dumps(value,ensure_ascii=False,indent=2)+'\n')

def validate(response):
    choice=response['choices'][0]
    if choice['finish_reason']!='stop':raise ValueError('Incomplete response: '+str(choice['finish_reason']))
    content=choice['message']['content'];value=json.loads(content)
    if set(value)!={'vulnerable','confidence','request_tool','explanation'}:raise ValueError('Wrong schema fields')
    if type(value['vulnerable']) is not bool or type(value['request_tool']) is not bool:raise ValueError('Wrong boolean fields')
    if type(value['confidence']) not in (int,float) or not 0<=value['confidence']<=1:raise ValueError('Wrong confidence')
    if not isinstance(value['explanation'],str):raise ValueError('Wrong explanation type')
    return content

def telemetry(response,seconds):
    usage=response.get('usage',{});timings=response.get('timings',{})
    native=timings.get('cache_n');usage_cache=usage.get('prompt_tokens_details',{}).get('cached_tokens')
    if native is not None and usage_cache is not None and native!=usage_cache:raise ValueError('Conflicting cache telemetry')
    cached=native if native is not None else usage_cache
    return {'seconds':seconds,'usage':usage,'timings':timings,'cache_n':cached,
            'prompt_tokens':usage.get('prompt_tokens'),'completion_tokens':usage.get('completion_tokens'),
            'uncached_prefill_tokens':timings.get('prompt_n'),'prefill_ms':timings.get('prompt_ms'),
            'prefill_tokens_per_second':timings.get('prompt_per_second'),'decode_ms':timings.get('predicted_ms'),
            'decode_tokens_per_second':timings.get('predicted_per_second'),
            'finish_reason':response['choices'][0].get('finish_reason')}

def cold_verified(stats):
    return (stats['cache_n']==0 and type(stats['prompt_tokens']) is int
            and stats['uncached_prefill_tokens']==stats['prompt_tokens'])

def verify_inputs(selection):
    if digest((MAIN/'protocol.json').read_bytes())!=selection['protocol_sha256']:raise RuntimeError('Main protocol changed')
    for source in selection['selection_inputs']:
        if file_hash(ROOT/source['path'])!=source['sha256']:raise RuntimeError('Frozen main manifest changed: '+source['path'])
    if len(selection['units'])!=100 or collections.Counter(u['suite'] for u in selection['units'])!={'juliet':50,'primevul':50}:
        raise RuntimeError('Cost selection must contain exactly50 units in each suite')

def snapshots(unit):
    for source in unit['source_files']:
        if file_hash(ROOT/source['path'])!=source['sha256']:raise RuntimeError('Source changed: '+source['path'])
    directory=OUT/'prompts'/unit['suite']/unit['id']
    a=load(directory/'A_messages.json');d=load(directory/'D_messages.json')
    report=(directory/'report.txt').read_bytes()
    if digest(canonical(a))!=unit['A_messages_sha256'] or digest(canonical(d))!=unit['D_messages_sha256']:
        raise RuntimeError('Frozen cost messages changed')
    if digest(report)!=unit['report_sha256']:raise RuntimeError('Frozen actual report changed')
    # The D request is fresh and must never contain an A assistant message.
    if len(d)!=2 or [message['role'] for message in d]!=['system','user']:raise RuntimeError('D is not independent')
    return a,d,report.decode('utf-8')

def check_server(args,selection):
    from urllib.parse import urlparse
    if args.server_record is None:raise RuntimeError('--run requires the actual dedicated --server-record')
    record=load(args.server_record);arguments=record['args']
    def option(flag):
        if flag not in arguments:raise RuntimeError('Missing explicit cost-server option '+flag)
        return str(arguments[arguments.index(flag)+1]).strip('"')
    if int(record['port'])!=18085 or urlparse(args.url).port!=18085:raise RuntimeError('Cost collector only uses dedicated port18085')
    if option('-np')!='1' or option('-c')!='32768':raise RuntimeError('Cost server must be np1/ctx32768')
    if '--embedding' in arguments or '--embeddings' in arguments:raise RuntimeError('Cost server must be a generation server')
    expected=(ROOT/'models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf').resolve()
    if Path(option('-m')).resolve()!=expected:raise RuntimeError('Different model file in cost server record')
    props=http(args.url,'/props')
    if props.get('total_slots')!=1 or props.get('default_generation_settings',{}).get('n_ctx')!=32768:raise RuntimeError('Runtime slots/context do not match isolation design')
    if Path(props['model_path']).resolve()!=expected:raise RuntimeError('Runtime model path differs')
    if not str(props.get('build_info','')).startswith('b11756'):raise RuntimeError('Different runtime build')
    start=time.perf_counter();actual=file_hash(expected);verification_seconds=time.perf_counter()-start
    if actual!=selection['settings']['model_sha256']:raise RuntimeError('Different model weights')
    result={'checked_utc':now(),'record':record,'props':props,'model_sha256':actual,'model_hash_verification_seconds':verification_seconds,
            'selection_sha256':file_hash(OUT/'selection.json'),'scope':'Model already loaded; np1 isolated source-KV cache-control measurements.'}
    path=OUT/'invocations'/('server_check_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')+'.json')
    write_once(path,result);return result

def infer(directory,messages,branch,selection,url):
    original=list(messages);calls=[];last_error=None
    for index in range(2):
        request=dict(selection['settings']['generation'],messages=messages,cache_prompt=(branch=='B'))
        write_once(directory/f'request_{index}.json',request)
        start=time.perf_counter()
        try:response=http(url,'/v1/chat/completions',request)
        except Exception as error:
            elapsed=time.perf_counter()-start
            write_once(directory/f'http_call_{index}.json',{'utc':now(),'seconds':elapsed,'status':'transport_error'})
            write_once(directory/f'transport_error_{index}.json',{'utc':now(),'seconds':elapsed,'error':repr(error),'status':'transport_error'})
            raise
        elapsed=time.perf_counter()-start
        write_once(directory/f'http_call_{index}.json',{'utc':now(),'seconds':elapsed,'status':'response_received'})
        write_once(directory/f'response_{index}.json',response)
        stats=telemetry(response,elapsed);stats.update(attempt=index,cache_prompt=request['cache_prompt'])
        stats['request_sha256']=digest(canonical(request));stats['response_file_sha256']=file_hash(directory/f'response_{index}.json')
        calls.append(stats);write_once(directory/f'telemetry_{index}.json',stats)
        if branch in ('A','D') and not cold_verified(stats):raise RuntimeError('Cold branch did not have zero cached-source tokens: '+branch)
        try:
            content=validate(response)
            result={'status':'ok','content':content,'seconds':sum(c['seconds'] for c in calls),'calls':calls,'ended_utc':now()}
            write_once(directory/'result.json',result);return result
        except (ValueError,KeyError,TypeError) as error:
            last_error=repr(error);write_once(directory/f'format_error_{index}.json',{'error':last_error})
            messages=original+[{'role':'user','content':RETRY}]
    write_once(directory/'result.json',{'status':'format_error','calls':calls,'seconds':sum(c['seconds'] for c in calls),'error':last_error,'ended_utc':now()})
    raise RuntimeError('Formatting retry exhausted in branch '+branch)

def case_attempt(unit,selection,args,selection_hash):
    case_dir=OUT/'cases'/unit['suite']/unit['id'];case_dir.mkdir(parents=True,exist_ok=True)
    existing=sorted(case_dir.glob('attempt_*'))
    for directory in reversed(existing):
        p=directory/'case_result.json'
        if p.exists():
            previous=load(p)
            if previous.get('selection_sha256')!=selection_hash:raise RuntimeError('Cost attempt belongs to another selection')
            if previous.get('complete'):
                return previous
    # An interrupted/failed case is always rerun as a NEW whole-case attempt.
    number=max([int(p.name.split('_')[-1]) for p in existing]+[0])+1
    directory=case_dir/f'attempt_{number:04d}';directory.mkdir(exist_ok=False)
    initial={'id':unit['id'],'suite':unit['suite'],'attempt':number,'selection_sha256':selection_hash,
             'started_utc':now(),'workflow_order':unit['workflow_order'],'complete':False}
    write_once(directory/'attempt_started.json',initial);start=time.perf_counter()
    try:
        a_messages,d_messages,report=snapshots(unit)
        a_formatted=http(args.url,'/apply-template',{'messages':a_messages})['prompt']
        if digest(a_formatted.encode())!=unit['A_formatted_sha256']:raise RuntimeError('Cost server chat template differs from main')
        a_tokens=http(args.url,'/tokenize',{'content':a_formatted,'add_special':True,'parse_special':True})['tokens']
        if len(a_tokens)!=unit['A_prompt_tokens']:raise RuntimeError('A input tokens differ from frozen main')
        d_formatted=http(args.url,'/apply-template',{'messages':d_messages})['prompt']
        d_tokens=http(args.url,'/tokenize',{'content':d_formatted,'add_special':True,'parse_special':True})['tokens']
        if max(len(a_tokens),len(d_tokens))+512>32768:raise RuntimeError('Complete calibration input does not fit; no truncation permitted')
        write_once(directory/'input_audit.json',{'A_prompt_tokens':len(a_tokens),'D_prompt_tokens':len(d_tokens),
                  'A_formatted_sha256':digest(a_formatted.encode()),'D_formatted_sha256':digest(d_formatted.encode()),
                  'A_messages_sha256':digest(canonical(a_messages)),'D_messages_sha256':digest(canonical(d_messages))})
        branches={}
        for workflow in unit['workflow_order']:
            if workflow=='D':
                branches['D']=infer(directory/'D',d_messages,'D',selection,args.url)
                if branches['D']['calls'][0]['prompt_tokens']!=len(d_tokens):raise RuntimeError('D endpoint changed prompt tokenization')
            else:
                branches['A']=infer(directory/'A',a_messages,'A',selection,args.url)
                if branches['A']['calls'][0]['prompt_tokens']!=len(a_tokens):raise RuntimeError('A endpoint changed prompt tokenization')
                b_messages=a_messages+[{'role':'assistant','content':branches['A']['content']},
                    {'role':'user','content':selection['settings']['review_suffixes']['B']+report}]
                # This B can legally reuse only the newly generated A in this actual attempt.
                branches['B']=infer(directory/'B',b_messages,'B',selection,args.url)
                cached=branches['B']['calls'][0]['cache_n']
                if cached is None or cached<unit['A_prompt_tokens']-16:raise RuntimeError('B did not reuse the current A source prefix')
        result={**initial,'complete':True,'ended_utc':now(),'collection_wall_seconds':time.perf_counter()-start,
                'A_seconds':branches['A']['seconds'],'B_seconds':branches['B']['seconds'],'D_seconds':branches['D']['seconds'],
                'AB_seconds':branches['A']['seconds']+branches['B']['seconds'],
                'recorded_tool_seconds':unit['recorded_tool_seconds'],'branches':branches,
                'A_cold_verified':all(cold_verified(c) for c in branches['A']['calls']),
                'D_cold_verified':all(cold_verified(c) for c in branches['D']['calls']),
                'B_reuse_verified':True,'npy_or_hidden_state_cost_included':False}
        write_once(directory/'case_result.json',result);return result
    except Exception as error:
        result={**initial,'complete':False,'ended_utc':now(),'error':repr(error),'collection_wall_seconds':time.perf_counter()-start}
        write_once(directory/'case_result.json',result);return result

def dist(values):
    values=[v for v in values if v is not None]
    if not values:return {'n':0,'mean':None,'median':None,'p95_nearest_rank':None,'sum':0}
    return {'n':len(values),'mean':statistics.mean(values),'median':statistics.median(values),
            'p95_nearest_rank':sorted(values)[math.ceil(.95*len(values))-1],'sum':sum(values)}

def summarize():
    selection=load(OUT/'selection.json');selection_hash=file_hash(OUT/'selection.json');rows=[]
    for unit in selection['units']:
        case_dir=OUT/'cases'/unit['suite']/unit['id'];directories=sorted(case_dir.glob('attempt_*'))
        results=[load(d/'case_result.json') for d in directories if (d/'case_result.json').exists()]
        if any(result.get('selection_sha256')!=selection_hash for result in results):raise RuntimeError('Case result belongs to another frozen cost selection')
        successful=[r for r in results if r.get('complete')]
        latest=successful[-1] if successful else None
        row={'suite':unit['suite'],'id':unit['id'],'quartile':unit['quartile'],'A_prompt_tokens':unit['A_prompt_tokens'],
             'workflow_order':'>'.join(unit['workflow_order']),'complete':latest is not None,'successful_case_attempt':latest['attempt'] if latest else None,
             'recorded_tool_seconds':unit['recorded_tool_seconds'],'case_attempts':len(directories),
             'unfinished_case_attempts':sum(not (d/'case_result.json').exists() for d in directories),
             'failed_case_attempts':sum(not r.get('complete') for r in results),
             'latest_error':results[-1].get('error') if results else None}
        acq=[];transport=[];http_calls=[];unknown_requests=0
        for directory in directories:
            for p in directory.glob('*/telemetry_*.json'):acq.append((p.parent.name,load(p)))
            for p in directory.glob('*/transport_error_*.json'):transport.append((p.parent.name,load(p)))
            for p in directory.glob('*/http_call_*.json'):http_calls.append((p.parent.name,load(p)))
            for p in directory.glob('*/request_*.json'):
                index=p.stem.split('_')[-1]
                if not (p.parent/f'http_call_{index}.json').exists():unknown_requests+=1
        row['unresolved_request_costs']=unknown_requests
        row['all_attempt_request_seconds']=sum(s['seconds'] for _,s in http_calls)
        row['all_attempt_http_requests']=len(http_calls)
        row['transport_errors']=len(transport)
        for branch in ('A','B','D'):
            row[branch+'_all_attempt_seconds']=sum(s['seconds'] for b,s in http_calls if b==branch)
            row[branch+'_seconds']=latest[branch+'_seconds'] if latest else None
            calls=latest['branches'][branch]['calls'] if latest else []
            row[branch+'_first_cache_n']=calls[0]['cache_n'] if calls else None
            row[branch+'_uncached_prefill_tokens']=sum(c['uncached_prefill_tokens'] or 0 for c in calls) if calls else None
            row[branch+'_prompt_tokens']=sum(c['prompt_tokens'] or 0 for c in calls) if calls else None
            row[branch+'_completion_tokens']=sum(c['completion_tokens'] or 0 for c in calls) if calls else None
            row[branch+'_format_retries']=len(calls)-1 if calls else None
        row['AB_seconds']=latest['AB_seconds'] if latest else None
        row['AB_minus_D_seconds']=row['AB_seconds']-row['D_seconds'] if latest else None
        row['A_cold_verified']=latest['A_cold_verified'] if latest else None
        row['D_cold_verified']=latest['D_cold_verified'] if latest else None
        row['B_reuse_verified']=latest['B_reuse_verified'] if latest else None
        rows.append(row)
    suites={}
    for suite in ('juliet','primevul'):
        selected=[r for r in rows if r['suite']==suite];completed=[r for r in selected if r['complete']]
        strata=[]
        for q in range(1,5):
            subset=[r for r in completed if r['quartile']==q];pop=next(s for s in selection['strata'] if s['suite']==suite and s['quartile']==q)
            strata.append({'quartile':q,'population_n':pop['population_n'],'selected_n':pop['selected_n'],'complete_n':len(subset),
                           **{field:dist([r[field] for r in subset]) for field in ('A_seconds','B_seconds','AB_seconds','D_seconds')}})
        estimates={}
        for field in ('A_seconds','B_seconds','AB_seconds','D_seconds'):
            estimates[field]=sum(q['population_n']*q[field]['mean'] for q in strata)/sum(q['population_n'] for q in strata) if all(q['complete_n']==q['selected_n'] for q in strata) else None
        suites[suite]={'selected_n':len(selected),'complete_n':len(completed),'by_quartile':strata,
                       'successful_case_request_seconds':{f:dist([r[f] for r in completed]) for f in ('A_seconds','B_seconds','AB_seconds','D_seconds','AB_minus_D_seconds')},
                       'length_stratified_population_mean_request_seconds':estimates,
                       'recorded_offline_tool_seconds':dist([r['recorded_tool_seconds'] for r in selected]),
                       'all_acquisition_attempt_seconds':sum(r['all_attempt_request_seconds'] for r in selected),
                       'all_acquisition_http_requests':sum(r['all_attempt_http_requests'] for r in selected),
                       'all_complete_A_and_D_zero_source_cache':all(r['A_cold_verified'] and r['D_cold_verified'] for r in completed) if completed else None,
                       'all_complete_B_reused_A':all(r['B_reuse_verified'] for r in completed) if completed else None}
    result={'analysis_utc':now(),'selection_sha256':selection_hash,'calibration_complete':all(r['complete'] for r in rows),
            'n_selected':len(rows),'n_complete':sum(r['complete'] for r in rows),'suites':suites,
            'cost_observation_complete':not any(r['unresolved_request_costs'] for r in rows),
            'notes':['Supplemental source-KV-cold cost calibration only; model/process/filesystem are already warm/loaded.',
                     'A and D start with cache_prompt=false; all cold attempts must show cache_n=0 and uncached_prefill=fullprompt.',
                     'B immediately follows its own current-attempt A with cache_prompt=true. D never sees A text.',
                     'Main accuracy/utility outputs are unchanged. Calibration outcomes are not scored or used to tune controllers.',
                     'Request time excludes saved-log I/O, offline tool acquisition, model load, setup and predictor/state extraction.',
                     'Recorded original offline scanner seconds are separate; this is not actual live routing or full end-to-end latency.',
                     'Latest fully successful whole-case attempts estimate workflow latency; all prior errors/repeated calls remain in acquisition totals.',
                     'If interrupted while waiting for an HTTP response, elapsed server compute may be unknown; unresolved requests are flagged.',
                     'Suites are separate; the quartile-weighted mean corrects13/13/12/12 sampling. No pooled vulnerability accuracy is computed.']}
    dump(OUT/'summary.json',result);dump(OUT/'percase.json',rows)
    with (OUT/'percase.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    print(json.dumps({'calibration_complete':result['calibration_complete'],'n_complete':result['n_complete'],'n_selected':len(rows),'summary':str(OUT/'summary.json')},indent=2))
    return result

def run(args):
    selection=load(OUT/'selection.json');verify_inputs(selection);check_server(args,selection)
    selection_hash=file_hash(OUT/'selection.json')
    for index,unit in enumerate(selection['units'],1):
        result=case_attempt(unit,selection,args,selection_hash)
        print(f'{index}/100 {unit["suite"]}/{unit["id"]} '+('complete' if result['complete'] else 'incomplete: '+result['error']),flush=True)
        dump(OUT/'progress.json',{'utc':now(),'processed_in_current_invocation':index,'n_selected':100,'last_id':unit['id'],'last_complete':result['complete']})
    summarize()

def self_test():
    """Synthetic HTTP stub checks resume/cold guards; writes no real measurements."""
    import shutil
    global OUT,http
    original_out=OUT;original_http=http;selection=load(OUT/'selection.json');unit=dict(selection['units'][0]);unit['workflow_order']=['D','AB']
    test_out=OUT/'_selftest_only_not_calibration'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')
    test_out.mkdir(parents=True,exist_ok=False)
    source=OUT/'prompts'/unit['suite']/unit['id'];target=test_out/'prompts'/unit['suite']/unit['id']
    shutil.copytree(source,target)
    a_messages=load(source/'A_messages.json');d_messages=load(source/'D_messages.json')
    a_formatted=(MAIN/unit['prompt_path']/'A_formatted.txt').read_text(encoding='utf-8')
    counters=collections.Counter();fail={'B':True}
    def fake(url,path,value=None):
        if path=='/apply-template':return {'prompt':a_formatted if value['messages']==a_messages else 'synthetic-D-prompt'}
        if path=='/tokenize':return {'tokens':list(range(unit['A_prompt_tokens'] if value['content']==a_formatted else 9))}
        if path!='/v1/chat/completions':raise AssertionError('Unexpected endpoint in synthetic test')
        branch='B' if value['cache_prompt'] else 'A' if value['messages']==a_messages else 'D'
        counters[branch]+=1
        if branch=='B' and fail['B']:
            fail['B']=False;raise ConnectionError('SYNTHETIC interrupted B; no network used')
        n=unit['A_prompt_tokens'] if branch=='A' else 9 if branch=='D' else unit['A_prompt_tokens']+40
        cached=unit['A_prompt_tokens'] if branch=='B' else 0
        content=json.dumps({'vulnerable':False,'confidence':.5,'request_tool':False,'explanation':'Synthetic protocol test, not a measured verdict.'})
        return {'choices':[{'finish_reason':'stop','message':{'content':content}}],
                'usage':{'prompt_tokens':n,'completion_tokens':20,'total_tokens':n+20,'prompt_tokens_details':{'cached_tokens':cached}},
                'timings':{'cache_n':cached,'prompt_n':n-cached,'predicted_n':20,'prompt_ms':1,'predicted_ms':1}}
    try:
        OUT=test_out;http=fake
        class Args:url='http://SYNTHETIC-NO-NETWORK'
        first=case_attempt(unit,selection,Args(),'SYNTHETIC_SELECTION')
        assert not first['complete'] and first['attempt']==1
        second=case_attempt(unit,selection,Args(),'SYNTHETIC_SELECTION')
        assert second['complete'] and second['attempt']==2
        assert counters['A']==2 and counters['D']==2 and counters['B']==2
        saved=dict(counters);third=case_attempt(unit,selection,Args(),'SYNTHETIC_SELECTION')
        assert third['complete'] and dict(counters)==saved,'Completed case was improperly rerun'
        assert not cold_verified({'cache_n':1,'prompt_tokens':10,'uncached_prefill_tokens':9})
        assert cold_verified({'cache_n':0,'prompt_tokens':10,'uncached_prefill_tokens':10})
        result={'synthetic_only':True,'no_network_or_gpu_requests':True,'resume_new_case_attempt_passed':True,
                'A_regenerated_after_partial_failure':True,'completed_case_resume_avoids_requests':True,'cold_guard_passed':True,
                'mock_call_counts':dict(counters),'path':str(test_out),'never_include_in_cost_summary':True}
        dump(test_out/'selftest_summary.json',result);print(json.dumps(result,indent=2))
    finally:OUT=original_out;http=original_http

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    group=ap.add_mutually_exclusive_group();group.add_argument('--freeze',action='store_true');group.add_argument('--run',action='store_true');group.add_argument('--summarize',action='store_true');group.add_argument('--self-test',action='store_true')
    ap.add_argument('--url',default='http://127.0.0.1:18085');ap.add_argument('--server-record',type=Path)
    args=ap.parse_args()
    if args.freeze:freeze()
    elif args.run:run(args)
    elif args.summarize:summarize()
    elif args.self_test:self_test()
    else:inventory()
