"""Read-only provenance/request audit for the dynamic budget study."""
from pathlib import Path
import argparse
import hashlib
import json
import math
import re

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results/dynamic_budget_2026_11_09'
BRANCHES = ('A','C','R','D','S_plain','S_mg','E_report','C2')


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(allow_partial=False):
    cases = load(BASE/'cases.json')
    natives = {x['id']:x for x in load(BASE/'native_records.json')}
    counts = {}
    errors = []
    missing = []

    def check(name, condition, detail=''):
        counts[name] = counts.get(name,0)+1
        if not condition:
            errors.append({'check':name,'detail':detail})

    check('case_cardinality',len(cases)==72 and len({x['id'] for x in cases})==72)
    check('project_cardinality',len({x['project'] for x in cases})==5)
    for case in cases:
        ident = case['id']
        check('input_hash',sha((ROOT/case['input_path']).read_bytes())==case['input_descriptor']['sha256'],ident)
        for f in case['source_files']:
            check('source_hash',sha((ROOT/f['path']).read_bytes())==f['sha256'],ident+'/'+f['name'])
        native = natives[ident]
        check('stable_three_runs',native['stable_labels'] and len(native['runs'])==3,ident)
        check('native_truth',all(x['outcome']==native['truth']['outcome'] and x['memory_error']==native['truth']['memory_error'] and x['stdout']==native['truth']['stdout'] for x in native['runs']),ident)
        check('tool_cost_one_run',math.isclose(native['warm_execution_seconds'],sorted(x['seconds'] for x in native['runs'])[1]),ident)
        initial = None
        root = BASE/'model_raw'/ident
        apath = root/'A'/'result.json'
        aresult = load(apath) if apath.exists() else None
        formatted_path=BASE/'prompts'/ident/'A_formatted.txt'
        if aresult and aresult.get('attempts') and formatted_path.exists():
            check('actual_A_template_hash',aresult['attempts'][0].get('formatted_sha256')==sha(formatted_path.read_bytes()),ident)
        for branch in BRANCHES:
            path = root/branch/'result.json'
            if not path.exists():
                missing.append(ident+'/'+branch)
                continue
            result = load(path)
            if branch=='A' and result.get('status')=='ok':
                initial = load(root/'A'/'request_0.json')['messages']
            attempts = result.get('attempts',[])
            check('attempt_seconds',math.isclose(result.get('seconds',0),sum(x.get('seconds',0) for x in attempts),abs_tol=1e-7),ident+'/'+branch)
            if result.get('status')=='ok':
                response_paths = sorted((root/branch).glob('response_*.json'))
                check('response_exists',bool(response_paths),ident+'/'+branch)
                if response_paths:
                    response = load(response_paths[-1])
                    content = response['choices'][0]['message']['content']
                    check('raw_final_content',result['content']==content,ident+'/'+branch)
                    check('raw_final_parsed',result['parsed']==json.loads(content),ident+'/'+branch)
                    check('raw_final_finished',response['choices'][0]['finish_reason']=='stop',ident+'/'+branch)
            stages = result.get('stage_costs',[])
            if branch in ('S_mg','E_report','C2') and result.get('status')=='ok':
                check('all_stage_costs',len(stages)==1,ident+'/'+branch)
                stage_path=root/branch/'stage_plan'/'result.json'
                if not stage_path.exists():
                    # Accommodate a clearly named plan directory in the runner.
                    candidates=list((root/branch).glob('*/result.json'))
                    stage_path=candidates[0] if len(candidates)==1 else stage_path
                check('stage_record_exists',stage_path.exists(),ident+'/'+branch)
                if stage_path.exists() and stages:
                    stage=load(stage_path)
                    check('stage_seconds',math.isclose(stages[0]['seconds'],stage['seconds'],abs_tol=1e-7),ident+'/'+branch)
        for request_path in root.glob('**/request_*.json'):
            request = load(request_path)
            branch=request_path.relative_to(root).parts[0]
            check('no_tool_backend','tools' not in request and 'functions' not in request,str(request_path))
            check('cache_disabled',request.get('cache_prompt') is False,str(request_path))
            check('sampling',request.get('temperature')==0 and request.get('seed')==1701,str(request_path))
            cap=request.get('max_tokens')
            expected=384 if branch in ('A','S_mg','E_report','C2') else 768
            check('generation_budget',cap==expected,str(request_path))
            messages=request['messages']
            if initial:
                if branch!='D':
                    check('same_initial_messages',messages[:len(initial)]==initial,str(request_path))
                else:
                    source=(BASE/'prompts'/ident/'source_input.txt').read_text(encoding='utf-8')
                    check('D_full_source',messages[0]==initial[0] and any(source in m['content'] for m in messages),str(request_path))
                if branch not in ('A','D') and aresult and aresult.get('status')=='ok':
                    check('same_A_parent',len(messages)>len(initial) and messages[len(initial)]=={'role':'assistant','content':aresult['content']},str(request_path))
                if branch=='D':
                    check('D_independent',not any(m.get('role')=='assistant' for m in messages),str(request_path))
            if branch in ('R','D'):
                report=json.dumps(native['feedback'],ensure_ascii=False)
                check('real_report_exact',any(report in m['content'] for m in messages),str(request_path))
            elif branch in ('S_plain','S_mg','E_report','C','C2'):
                # A simulated assistant may itself claim to have observed a run.
                # Such generated text is not evidence that a real report was supplied.
                check('no_actual_report',not any(m.get('role')=='user' and ('ACTUAL EXECUTION REPORT:' in m['content'] or 'ACTUAL RUNTIME REPORT:' in m['content']) for m in messages),str(request_path))
                actual_report=json.dumps(native['feedback'],ensure_ascii=False)
                check('no_native_report_payload',not any(actual_report in m['content'] for m in messages),str(request_path))
        for response_path in root.glob('**/response_*.json'):
            response=load(response_path)
            usage=response.get('usage',{})
            check('context_budget',usage.get('prompt_tokens',0)+usage.get('completion_tokens',0)<=32768,str(response_path))
            check('observed_cache_disabled',usage.get('prompt_tokens_details',{}).get('cached_tokens',0)==0 and response.get('timings',{}).get('cache_n',0)==0,str(response_path))
            check('usage_matches_timing',response.get('timings',{}).get('prompt_n',usage.get('prompt_tokens'))==usage.get('prompt_tokens'),str(response_path))
    result={'complete':not missing,'pass':not errors and not missing,'checks':counts,'errors':errors,'missing':missing,
        'interpretation':'Implementation/provenance checks only. They do not prove simulation fidelity, generalization, or the research hypothesis.'}
    directory=BASE/'analysis'/('partial' if allow_partial else 'audit')
    if missing and not allow_partial:
        print(json.dumps({'complete':False,'missing_count':len(missing),'errors':errors},indent=2))
        raise SystemExit(2)
    directory.mkdir(parents=True,exist_ok=True)
    (directory/'provenance_audit.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'complete':result['complete'],'pass':result['pass'],'checks':counts,'error_count':len(errors),'missing_count':len(missing)},ensure_ascii=False,indent=2))
    if errors:
        print(json.dumps(errors[:12],ensure_ascii=False,indent=2))
        raise SystemExit(1)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--allow-partial',action='store_true')
    args=parser.parse_args()
    run(args.allow_partial)
