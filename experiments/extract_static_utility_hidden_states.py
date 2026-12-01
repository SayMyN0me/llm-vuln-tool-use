"""Extract the same causal Qwen model's final-norm last-input-token states.

Requires a separate llama.cpp b11756 server with --embedding --pooling last
--embd-normalize -1. This is not a separate semantic embedding model.
Default is an inventory-only dry run; --run performs explicit extraction.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse, hashlib, json, time, urllib.request
import numpy as np

ROOT=Path(__file__).resolve().parent
MODEL_PATH=ROOT/'models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf'
MODEL_SHA256='509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c'
PROBE_BASE=ROOT/'results/static_utility_hidden_probe_2026_11_07'

def digest(data):return hashlib.sha256(data).hexdigest()
def file_digest(path):
    value=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(4*1024*1024),b''):value.update(block)
    return value.hexdigest()
def dump(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def request(url,path,value=None,timeout=600):
    req=urllib.request.Request(url.rstrip('/')+path,data=None if value is None else json.dumps(value).encode(),headers={'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=timeout) as r:return json.load(r)
def token_ids(url,prompt):
    obj=request(url,'/tokenize',{'content':prompt,'add_special':True,'parse_special':True})
    tokens=obj['tokens']
    if tokens and isinstance(tokens[0],dict):tokens=[x['id'] for x in tokens]
    if not tokens or not all(type(x) is int for x in tokens):raise ValueError('Invalid tokenizer result')
    return tokens
def vectors(response):
    if not isinstance(response,list) or len(response)!=1:raise ValueError('Expected one native embedding response')
    result=np.asarray(response[0]['embedding'],dtype=np.float32)
    if result.ndim==1:result=result.reshape(1,-1)
    if result.ndim!=2 or not np.isfinite(result).all():raise ValueError('Invalid/nonfinite state array')
    return result
def model_props(url):
    props=request(url,'/props')
    actual=Path(props['model_path']).resolve()
    if actual!=MODEL_PATH.resolve():raise ValueError(f'Different model path: {actual}')
    return props

def check_server_record(path,url):
    from urllib.parse import urlparse
    if path is None:raise RuntimeError('--run requires --server-record for the separately started last-pooling server')
    record=json.loads(path.read_text(encoding='utf-8-sig'));arguments=record['args']
    def option(name):
        if name not in arguments:raise RuntimeError('Missing explicit server option '+name)
        return str(arguments[arguments.index(name)+1]).strip('"')
    if '--embedding' not in arguments:raise RuntimeError('Server record does not enable embeddings')
    if option('--pooling')!='last' or option('--embd-normalize')!='-1':raise RuntimeError('Server must use last pooling and no API normalization')
    if int(record['port'])!=urlparse(url).port:raise RuntimeError('Server record URL/port mismatch')
    if Path(option('-m')).resolve()!=MODEL_PATH.resolve():raise RuntimeError('Server record uses another model')
    return record

def extract(args):
    paths=sorted(args.prompts_root.glob('*/*/A_formatted.txt'))
    if args.longest_first:
        known={}
        for manifest_path in args.prompts_root.parent.glob('manifest_*.json'):
            manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
            for unit in manifest.get('units',[]):
                known[(unit['suite'],unit['id'])]=unit['A_prompt_tokens']
        if not all((p.parent.parent.name,p.parent.name) in known for p in paths):
            raise RuntimeError('Exact frozen token counts required for longest-first extraction')
        paths.sort(key=lambda p:(-known[(p.parent.parent.name,p.parent.name)],str(p)))
    if args.limit:paths=paths[:args.limit]
    print(json.dumps({'mode':'extract' if args.run else 'inventory_only','n_prompts':len(paths),'prompts_root':str(args.prompts_root),'output_root':str(args.output_root)}))
    if not args.run:return
    if not paths:raise RuntimeError('No frozen A_formatted.txt prompts found')
    server_record=check_server_record(args.server_record,args.url)
    verification_start=time.perf_counter();actual_model_sha=file_digest(MODEL_PATH)
    verification_seconds=time.perf_counter()-verification_start
    if actual_model_sha!=MODEL_SHA256:raise RuntimeError('Model weights do not match the frozen Qwen GGUF')
    props=model_props(args.url)
    server_context=int(props.get('default_generation_settings',{}).get('n_ctx',0))
    if server_context<=0:raise RuntimeError('Embedding server context capacity is unknown')
    dump(args.output_root/'embedding_server_props.json',props)
    dump(args.output_root/'embedding_server_process_record.json',server_record)
    # The probe must validate the endpoint/last-token identity before bulk use.
    proof=json.loads((PROBE_BASE/'probe_summary.json').read_text(encoding='utf-8'))
    if not proof.get('last_pooling_matches_unpooled_final_token') or not proof.get('causal_prefix_consistency'):
        raise RuntimeError('The same-model final-norm/last-token probe is not verified')
    if proof['dimension']!=args.dimension:raise RuntimeError('Unexpected state dimension')
    records=[]
    for index,path in enumerate(paths,1):
        data=path.read_bytes(); prompt=data.decode('utf-8');source_hash=digest(data)
        suite=path.parent.parent.name;ident=path.parent.name
        dst=args.output_root/suite/(ident+'.npy');meta=dst.with_suffix('.json')
        attempts_path=dst.with_suffix('.attempts.json')
        if dst.exists() and meta.exists():
            old=json.loads(meta.read_text(encoding='utf-8'));vector=np.load(dst,allow_pickle=False)
            if (old['source_sha256']!=source_hash or vector.shape!=(args.dimension,) or vector.dtype!=np.float32
                or old['pooling']!='last' or old['post_normalization']!=-1 or old['model_sha256']!=actual_model_sha):
                raise RuntimeError('Existing states do not match frozen source '+str(path))
            records.append(old);continue
        attempts=json.loads(attempts_path.read_text(encoding='utf-8')) if attempts_path.exists() else []
        current={'attempt':len(attempts)+1,'source_sha256':source_hash,'started_utc':datetime.now(timezone.utc).isoformat(),
                 'status':'started','tokenization_seconds':0.0,'embedding_seconds':0.0}
        attempts.append(current);dump(attempts_path,attempts)
        start=time.perf_counter()
        try:tokens=token_ids(args.url,prompt)
        except Exception as error:
            current.update(status='tokenization_error',tokenization_seconds=time.perf_counter()-start,error=repr(error));dump(attempts_path,attempts);raise
        current['tokenization_seconds']=time.perf_counter()-start
        if len(tokens)>min(args.context,server_context):
            current.update(status='input_context_error',n_tokens=len(tokens));dump(attempts_path,attempts)
            raise RuntimeError('Complete prompt does not fit actual embedding-server context; refusing truncation '+str(path))
        payload={'content':tokens,'embd_normalize':-1,'cache_prompt':False};start=time.perf_counter()
        try:
            response=request(args.url,'/embedding',payload)
            current['embedding_seconds']=time.perf_counter()-start
            arr=vectors(response)
            if arr.shape!=(1,args.dimension):raise RuntimeError('Server is not returning last-pooled states '+str(arr.shape))
            reported=response[0].get('n_tokens')
            if reported is not None and reported!=len(tokens):raise RuntimeError('Embedding endpoint changed token count')
        except Exception as error:
            current.update(status='embedding_error',embedding_seconds=time.perf_counter()-start,error=repr(error));dump(attempts_path,attempts);raise
        current['status']='ok';current['ended_utc']=datetime.now(timezone.utc).isoformat();dump(attempts_path,attempts)
        seconds=sum(a.get('embedding_seconds',0) for a in attempts)
        tokenize_seconds=sum(a.get('tokenization_seconds',0) for a in attempts)
        vector=arr[0];dst.parent.mkdir(parents=True,exist_ok=True);np.save(dst,vector,allow_pickle=False)
        record={'suite':suite,'id':ident,'source_path':str(path.resolve()),'source_sha256':source_hash,
                'formatted_sha256':source_hash,
                'n_tokens':len(tokens),'tokens_sha256':digest(json.dumps(tokens,separators=(',',':')).encode()),
                'tokens':len(tokens),
                'last_token_id':tokens[-1],'dimension':args.dimension,'dtype':'float32','state_path':str(dst.resolve()),
                'dim':args.dimension,
                'state_sha256':digest(dst.read_bytes()),'state_l2_norm':float(np.linalg.norm(vector)),
                'layer':'Qwen2 final output_norm (RMSNorm), before lm_head','pooling':'last','post_normalization':-1,
                'norm':-1,
                'embedding_cache_prompt_requested':False,
                'input_stage':'complete frozen A prompt, before model answer and tool feedback',
                'model_path':str(MODEL_PATH.resolve()),'expected_model_sha256':MODEL_SHA256,
                'model_sha256':actual_model_sha,
                'server_url':args.url,'runtime_build':props.get('build_info'),'embedding_seconds':seconds,
                'tokenization_seconds':tokenize_seconds,'extracted_utc':datetime.now(timezone.utc).isoformat(),
                'seconds':seconds+tokenize_seconds,'attempts':attempts,
                'cost_complete':all(a['status']!='started' for a in attempts),
                'cost_note':'This separate forward pass has measured cost. It was not reused for free from the original generation.'}
        dump(meta,record);records.append(record)
        if index==1:print(f'First complete state: {suite}/{ident}, {len(tokens)} tokens, {args.dimension} dimensions; actual context {server_context}',flush=True)
        if index%25==0 or index==len(paths):print(f'{index}/{len(paths)} hidden states saved',flush=True)
    dump(args.output_root/'extraction_manifest.json',{'complete':len(records)==len(paths),'n':len(records),
         'method':'same causal Qwen2.5-Coder model, final-norm last-input-token state; native /embedding, no post-normalization',
         'model_path':str(MODEL_PATH.resolve()),'expected_model_sha256':MODEL_SHA256,'records':records,
         'one_time_model_hash_verification_seconds':verification_seconds,
         'notes':['Not an exact BF16/PyTorch replication; quantization and backend may affect numerical states.',
                  'No labels, reports or model answers are used as features.',
                  'Separate extraction inference and eventual predictor latency must be included in cost comparisons.']})

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--url',default='http://127.0.0.1:18083')
    ap.add_argument('--prompts-root',type=Path,default=ROOT/'results/static_utility_main_2026_11_07/prompts')
    ap.add_argument('--output-root',type=Path,default=ROOT/'results/static_utility_main_2026_11_07/hidden_states')
    ap.add_argument('--dimension',type=int,default=3584);ap.add_argument('--context',type=int,default=32768)
    ap.add_argument('--server-record',type=Path,help='Actual process JSON with args/port for the separate last-pooling server')
    ap.add_argument('--limit',type=int,default=0);ap.add_argument('--run',action='store_true')
    ap.add_argument('--longest-first',action='store_true',help='Validate the longest actual frozen prompt first, before bulk extraction')
    extract(ap.parse_args())
