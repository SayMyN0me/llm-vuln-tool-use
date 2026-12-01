"""Create blinded complete-entry Juliet views; compile/link but NEVER execute.

The public benchmark is synthetic. These are complete selected entry paths and
their original helpers, not whole real-world applications. Tool outcomes never
determine sample selection. Every transformation and original hash is retained.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse, collections, concurrent.futures, hashlib, json, os, random, re, subprocess, sys, time
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parent
DATA=ROOT/'data/juliet_complex_2026_11_07'
OUT=ROOT/'results/juliet_complex_2026_11_07'
ORIGINAL=ROOT/'data/juliet_subset'
SELECT=ROOT/'results/juliet_feasibility_2026_10_20/selection_manifest.json'
TOKEN=re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*|\b[A-Za-z_]\w*\b',re.S)
LEAK=re.compile(r'good|bad|cwe\d+',re.I)

def load(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def sha(b): return hashlib.sha256(b).hexdigest()
def dump(p,v):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
def write(p,s):
    p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s,encoding='utf-8',newline='\n')
def utc(): return datetime.now(timezone.utc).isoformat()

def remove_comments(s):
    def sub(m):
        t=m.group()
        return re.sub(r'[^\n]',' ',t) if t.startswith(('/*','//')) else t
    return TOKEN.sub(sub,s)

def isolate_conditions(s,vulnerable):
    known={'OMITGOOD':vulnerable,'OMITBAD':not vulnerable,'INCLUDEMAIN':False}
    stack=[]; result=[]; active=True
    for line in s.splitlines(True):
        m=re.match(r'\s*#\s*(ifdef|ifndef|if|else|elif|endif)\b(.*)',line)
        emit=active
        if m:
            op,arg=m[1],m[2].strip()
            if op in ('ifdef','ifndef','if'):
                is_known=op in ('ifdef','ifndef') and arg in known
                value=(known[arg] if op=='ifdef' else not known[arg]) if is_known else True
                stack.append({'parent':active,'known':is_known,'branch':value})
                active=active and value
                emit=False if is_known else active
            elif op in ('else','elif'):
                if not stack: raise ValueError('Unbalanced preprocessor branch')
                frame=stack[-1]
                if frame['known']:
                    if op=='elif': raise ValueError('Unexpected known #elif')
                    frame['branch']=not frame['branch']; active=frame['parent'] and frame['branch'];emit=False
                else:
                    active=frame['parent'];emit=active
            else:
                if not stack: raise ValueError('Unbalanced preprocessor endif')
                frame=stack.pop();emit=active if not frame['known'] else False;active=frame['parent']
        result.append(line if emit else '\n' * line.count('\n'))
    if stack: raise ValueError('Unclosed conditional')
    return ''.join(result)

def c_parser():
    sys.path.insert(0,str(DATA/'runtime'))
    from tree_sitter import Language,Parser
    import tree_sitter_c
    return Parser(Language(tree_sitter_c.language()))

def walk(n):
    yield n
    for c in n.named_children: yield from walk(c)

def identifier(n):
    while n is not None:
        if n.type in ('identifier','field_identifier'): return n.text.decode()
        n=n.child_by_field_name('declarator')
    return None

def functions(parser,s):
    data=s.encode();tree=parser.parse(data);items=[]
    for n in walk(tree.root_node):
        if n.type!='function_definition':continue
        d=n.child_by_field_name('declarator');name=identifier(d)
        if not name:raise ValueError('Cannot identify function')
        fd=next((x for x in walk(d) if x.type=='function_declarator'),None)
        params=fd.child_by_field_name('parameters') if fd else None
        argtext=params.text.decode()[1:-1].strip() if params else '?'
        body=n.child_by_field_name('body')
        refs={x.text.decode() for x in walk(body) if x.type=='identifier'}
        items.append({'name':name,'start':n.start_byte,'end':n.end_byte,'line':n.start_point[0]+1,
                      'end_line':n.end_point[0]+1,'no_arguments':argtext in ('','void'),'references':sorted(refs)})
    return items

def blank_spans(s,spans):
    b=bytearray(s.encode())
    for start,end in spans:
        for i in range(start,end):
            if b[i] not in (10,13): b[i]=32
    return b.decode()

def compact(s):
    s='\n'.join(x.rstrip() for x in s.splitlines())
    return re.sub(r'\n[ \t]*\n(?:[ \t]*\n)+','\n\n',s).strip()+'\n'

def rename(s,mapping):
    return TOKEN.sub(lambda m:mapping.get(m.group(),m.group()),s)

def prepare(limit=None,overwrite=False):
    if overwrite and (OUT/'eligibility.json').exists() and load(OUT/'eligibility.json').get('final_ready'):
        raise RuntimeError('Published model inputs are frozen; prepare a separate experiment directory instead of overwriting them.')
    if (DATA/'manifest.json').exists() and not overwrite:
        print('Frozen manifest exists; not overwriting.',flush=True);return
    selection=load(SELECT);parser=c_parser();units=[];errors=[]
    support={}
    support_raw={name:(ORIGINAL/'testcasesupport'/name).read_bytes() for name in ('std_testcase.h','std_testcase_io.h','io.c')}
    shared_tokens={m.group() for raw in support_raw.values() for m in TOKEN.finditer(remove_comments(raw.decode('utf-8-sig'))) if re.fullmatch(r'[A-Za-z_]\w*',m.group()) and LEAK.search(m.group())}
    shared_mapping={name:f'support_function_{i:03d}' for i,name in enumerate(sorted(shared_tokens),1)}
    for name in ('std_testcase.h','std_testcase_io.h','io.c'):
        raw=support_raw[name];text=compact(rename(remove_comments(raw.decode('utf-8-sig')),shared_mapping))
        target=DATA/'common'/name;write(target,text)
        support[name]={'path':target.relative_to(ROOT).as_posix(),'sha256':sha(target.read_bytes()),'original_sha256':sha(raw)}
    source_units=selection['units'][:limit] if limit else selection['units']
    for count,u in enumerate(source_units,1):
        texts=[];defs={};records=[]
        try:
            for j,name in enumerate(u['files']):
                raw=(ORIGINAL/name).read_bytes();s=isolate_conditions(remove_comments(raw.decode('utf-8-sig')),u['vulnerable'])
                found=functions(parser,s)
                for f in found:
                    if f['name'] in defs:raise ValueError('Duplicate function '+f['name'])
                    defs[f['name']]={**f,'file_index':j}
                texts.append(s);records.append({'original_path':name,'original_sha256':sha(raw),'original_lines':len(raw.decode().splitlines()),'functions':found})
            choices=[f for f in defs.values() if f['no_arguments']]
            if u['vulnerable']:
                roots=[f for f in choices if f['name'].endswith('_bad')]
            else:
                def order(f):
                    name=f['name']
                    return (0 if name=='goodB2G' else 1 if name=='goodG2B' else 2 if re.fullmatch('goodB2G[0-9]+',name) else 3 if re.fullmatch('goodG2B[0-9]+',name) else 4 if name.endswith('_good') else 10,name)
                roots=sorted([f for f in choices if 'good' in f['name'].lower()],key=order)
            if not roots:raise ValueError('No original entry function')
            entry=roots[0]['name']; keep=set(); todo=[entry]
            while todo:
                n=todo.pop()
                if n in keep:continue
                keep.add(n);todo.extend(x for x in defs[n]['references'] if x in defs and x not in keep)
            isolated=[]
            for j,s in enumerate(texts):
                s=blank_spans(s,[(f['start'],f['end']) for f in records[j]['functions'] if f['name'] not in keep])
                if j==defs[entry]['file_index']:
                    f=defs[entry];prefix=s.encode()[f['start']:f['start']+100].decode(errors='ignore').split(entry)[0]
                    if not re.search(r'\bstatic\b',prefix):
                        b=s.encode();s=(b[:f['start']]+b'static '+b[f['start']:]).decode()
                isolated.append(s)
            # Only identifier tokens are changed. String/character literals retain original semantics.
            tokens={m.group() for s in isolated for m in TOKEN.finditer(s) if re.fullmatch(r'[A-Za-z_]\w*',m.group()) and LEAK.search(m.group())}
            ordered=sorted(tokens);random.Random(1701 ^ int(u['unit_id'],16)).shuffle(ordered)
            mapping={name:f'symbol_{k:03d}' for k,name in enumerate(ordered,1)}
            mapping.update({name:value for name,value in shared_mapping.items() if name not in defs})
            mapping[entry]='entry_point'
            unitdir=DATA/'views'/u['unit_id'];files=[]
            for j,s in enumerate(isolated):
                s=compact(rename(s,mapping))
                if j==defs[entry]['file_index']:
                    s+='\nint main(int argc, char **argv)\n{\n    srand((unsigned)time(NULL));\n    entry_point();\n    return 0;\n}\n'
                leftovers=[m.group() for m in TOKEN.finditer(s) if re.fullmatch(r'[A-Za-z_]\w*',m.group()) and LEAK.search(m.group())]
                if leftovers:raise ValueError('Identifier label leakage '+str(leftovers))
                # Labels in literals are not silently changed; reject the family instead.
                literal_leaks=[m.group() for m in TOKEN.finditer(s) if m.group().startswith('"') and re.search(r'\b(?:good|bad|CWE\d+|vulnerab\w*)\b',m.group(),re.I)]
                if literal_leaks:raise ValueError('Label-bearing literal '+str(literal_leaks))
                target=unitdir/f'unit_{j}.c';write(target,s)
                files.append({'path':target.relative_to(ROOT).as_posix(),'name':target.name,'sha256':sha(target.read_bytes()),'lines':len(s.splitlines()),'bytes':len(s.encode())})
            shared=[support[k] for k in ('std_testcase.h','std_testcase_io.h','io.c')]
            item={**u,'dataset':'Juliet 1.3','kind':'synthetic_complete_entry_path','code_files':files,'support_files':shared,
                  'entry':'entry_point','original_entry':entry,'kept_original_functions':sorted(keep),'symbol_mapping':mapping,
                  'original_files':records,'shared_symbol_mapping':shared_mapping,'entry_linkage':'Normalized static for both labels in the isolated entry translation unit; body unchanged.',
                  'n_case_files':len(files),'case_lines':sum(f['lines'] for f in files),
                  'case_bytes':sum(f['bytes'] for f in files),'main_policy':'Separate neutral caller appended to entry translation unit; never executed.'}
            units.append(item);dump(unitdir/'mapping_private.json',item)
            if count==1:dump(DATA/'schema_example_private.json',item);print('FIRST_VIEW',files[0]['path'],flush=True)
        except Exception as e:
            errors.append({'unit_id':u['unit_id'],'family':u['family'],'error':str(e)})
        if count%50==0:print('prepared',count,'/',len(source_units),'errors',len(errors),flush=True)
    failed_families={e['family'] for e in errors}
    eligible=[u for u in units if u['family'] not in failed_families]
    manifest={'created_utc':utc(),'source_revision':selection['revision'],'source_archive_sha256':selection['archive_sha256'],
              'selection_manifest_sha256':sha(SELECT.read_bytes()),'planned_n':len(source_units),'n_prepared':len(units),'n':len(eligible),
              'n_families':len({u['family'] for u in eligible}),'errors':errors,'excluded_whole_families':sorted(failed_families),
              'preprocessing':'Resolve label selection macros; keep complete chosen original entry and all referenced original case helpers; neutralize label-bearing identifiers with per-unit seeded random slots and common support labels consistently; normalize isolated entry linkage to static for both labels; remove comments; preserve literals and non-function declarations; append a neutral original-style main; no benchmark execution.',
              'entry_selection':'bad public _bad; safe exact goodB2G, goodG2B, numbered B2G/G2B, then _good wrapper, only no-argument functions.',
              'limitations':['Synthetic standard benchmark, not complete real-world applications.','Good/bad and flow variants are correlated; split by family/CWE, never random individual views.','Compiler checks are necessary but not proof of transformation equivalence.'],
              'units':eligible}
    dump(DATA/'manifest.json',manifest)
    print(json.dumps({k:v for k,v in manifest.items() if k!='units'},ensure_ascii=False,indent=2),flush=True)

def interface():
    """Add explicit public-runner field aliases; does not alter selected code."""
    if (OUT/'eligibility.json').exists() and load(OUT/'eligibility.json').get('final_ready'):
        print('Published runner interface is frozen; no changes made.',flush=True);return
    manifest=load(DATA/'manifest.json')
    for u in manifest['units']:
        u.update(id=u['unit_id'],truth=u['vulnerable'],pair_id=sha((u['family']+'|'+u['flow']).encode())[:16],
                 group_id=sha(u['family'].encode())[:16],language='c',
                 tool_record_path=(OUT/'cppcheck'/u['unit_id']/'record.json').relative_to(ROOT).as_posix())
        for f in u['support_files']:f['name']=Path(f['path']).name
        u['model_code_files']=u['support_files']+u['code_files']
    manifest['runner_interface_note']='All paths are relative to workspace root. model_code_files contains complete case and shared support files, ordered shared prefix first. Labels/group/CWE/original names are private evaluation metadata, not model inputs.'
    dump(DATA/'manifest.json',manifest)
    dump(DATA/'schema_example_private.json',manifest['units'][0])
    print('INTERFACE',manifest['n'],'views',flush=True)

def compile_all(workers):
    if os.name=='nt':raise RuntimeError('Compile via Linux/WSL, no binaries are executed')
    manifest=load(DATA/'manifest.json');OUT.mkdir(parents=True,exist_ok=True)
    gcc=subprocess.check_output(['gcc','--version'],text=True).splitlines()[0]
    def one(u):
        directory=OUT/'compile'/u['unit_id'];directory.mkdir(parents=True,exist_ok=True)
        sources=[str(ROOT/f['path']) for f in u['code_files']]+[str(DATA/'common/io.c')]
        cmd=['gcc','-std=gnu11','-O0','-I'+str(DATA/'common'),*sources,'-lm','-o',str(directory/'compile_only_binary')]
        t=time.perf_counter()
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,errors='replace',timeout=45)
            v={'id':u['unit_id'],'family':u['family'],'status':'ok' if r.returncode==0 else 'compile_error','returncode':r.returncode,'seconds':time.perf_counter()-t,'command':cmd,'stdout':r.stdout,'stderr':r.stderr,'executed':False}
        except subprocess.TimeoutExpired as e:v={'id':u['unit_id'],'family':u['family'],'status':'timeout','seconds':time.perf_counter()-t,'command':cmd,'executed':False}
        dump(directory/'record.json',v);return v
    records=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for i,v in enumerate(pool.map(one,manifest['units']),1):
            records.append(v)
            if i%50==0:print('compile',i,'/',manifest['n'],flush=True)
    bad={v['family'] for v in records if v['status']!='ok'}
    dump(OUT/'compile_records.json',records)
    dump(OUT/'eligibility.json',{'frozen_utc':utc(),'gcc':gcc,'n_compiled':len(records),'n_success':sum(r['status']=='ok' for r in records),'excluded_whole_families':sorted(bad),'eligible_ids':[u['unit_id'] for u in manifest['units'] if u['family'] not in bad],'no_benchmark_execution':True})
    print('COMPILE',len(records),'failed families',sorted(bad),flush=True)

def scan_all(workers):
    manifest=load(DATA/'manifest.json');eligibility=load(OUT/'eligibility.json');valid=set(eligibility['eligible_ids'])
    units=[u for u in manifest['units'] if u['unit_id'] in valid]
    exe=ROOT/'tools/cppcheck-2.14.0/cppcheck.exe'
    if os.name!='nt':raise RuntimeError('Use Windows host Cppcheck 2.14.0')
    version=subprocess.check_output([str(exe),'--version'],text=True).strip()
    config_id='cppcheck-2.14.0-exhaustive-warning-posix-ctu10'
    def one(u):
        directory=OUT/'cppcheck'/u['unit_id'];directory.mkdir(parents=True,exist_ok=True)
        if (directory/'record.json').exists():
            old=load(directory/'record.json')
            if old.get('tool_config_id')!=config_id:raise RuntimeError('Refusing to reuse a different tool configuration')
            return old
        build=directory/'build';build.mkdir(exist_ok=True)
        paths=[ROOT/f['path'] for f in u['code_files']]+[DATA/'common/io.c']
        cmd=[str(exe),'--enable=warning,information,missingInclude','--check-level=exhaustive','--std=c11','--platform=unix64','--language=c','--xml','--xml-version=2','--quiet','--library=posix','--max-ctu-depth=10','-j1','-I'+str(DATA/'common'),'--cppcheck-build-dir='+str(build),*map(str,paths)]
        t=time.perf_counter();diagnostics=[]
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=60)
            write(directory/'raw.xml',r.stderr);write(directory/'stdout.txt',r.stdout)
            xml=ET.fromstring(r.stderr)
            for node in xml.findall('./errors/error'):
                locations=[]
                for location in node.findall('location'):
                    x=dict(location.attrib);p=Path(x.get('file',''))
                    x['file']=p.name if p.name else x.get('file','');locations.append(x)
                diagnostics.append({**node.attrib,'locations':locations})
            status='analysis_error' if r.returncode or any(d['id'] in ('syntaxError','internalError','preprocessorError','preprocessorErrorDirective') for d in diagnostics) else 'ok'
            rc=r.returncode
        except subprocess.TimeoutExpired:status='timeout';rc=None
        except ET.ParseError:status='invalid_xml';rc=r.returncode
        case_names={f['name'] for f in u['code_files']}
        qualified=[d for d in diagnostics if d.get('severity') in ('error','warning') and int(d.get('cwe',0))>0 and any(x.get('file') in case_names for x in d['locations'])]
        exact=[d for d in qualified if int(d.get('cwe',0))==u['cwe']]
        rec={'id':u['unit_id'],'family':u['family'],'cwe':u['cwe'],'flow':u['flow'],'vulnerable':u['vulnerable'],'status':status,'returncode':rc,'seconds':time.perf_counter()-t,'command':cmd,'tool_config_id':config_id,
             'n_case_files':u['n_case_files'],'diagnostics':diagnostics,'qualified_case_diagnostics':qualified,'exact_target_cwe_diagnostics':exact,'tool_prediction':bool(qualified) if status=='ok' else None,
             'normalized_feedback':{'analysis_status':status,'findings':qualified,'notice':'No findings is not proof of safety. Analysis errors are not clean reports.'}}
        dump(directory/'record.json',rec);return rec
    records=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for i,v in enumerate(pool.map(one,units),1):
            records.append(v)
            if i%50==0:print('scan',i,'/',len(units),flush=True)
    def metrics(rs):
        ok=[r for r in rs if r['status']=='ok']
        tp=sum(r['vulnerable'] and r['tool_prediction'] for r in ok);tn=sum(not r['vulnerable'] and not r['tool_prediction'] for r in ok)
        fp=sum(not r['vulnerable'] and r['tool_prediction'] for r in ok);fn=sum(r['vulnerable'] and not r['tool_prediction'] for r in ok)
        return {'n':len(rs),'valid':len(ok),'invalid':len(rs)-len(ok),'TP':tp,'TN':tn,'FP':fp,'FN':fn,'accuracy_invalid_wrong':(tp+tn)/len(rs) if rs else None,'recall_valid':tp/(tp+fn) if tp+fn else None,'FPR_valid':fp/(fp+tn) if fp+tn else None,'n_exact_target_cwe_alerts':sum(bool(r['exact_target_cwe_diagnostics']) for r in ok)}
    summary={'created_utc':utc(),'dataset':'Juliet 1.3 blinded complete-entry views','n':len(records),'version':version,'tool_config_id':config_id,'tool_sha256':sha(exe.read_bytes()),'metrics':metrics(records),'by_cwe':{str(c):metrics([r for r in records if r['cwe']==c]) for c in sorted({r['cwe'] for r in records})},'by_flow':{f:metrics([r for r in records if r['flow']==f]) for f in sorted({r['flow'] for r in records})},'process_seconds_sum':sum(r['seconds'] for r in records),'definition':'File-level any qualifying security diagnostic in the selected case files; not verified exact CWE/localization success. Exact target-CWE alerts are reported separately.','no_benchmark_execution':True}
    dump(OUT/'tool_records.json',records);dump(OUT/'tool_summary.json',summary);print(json.dumps(summary,ensure_ascii=False,indent=2),flush=True)

def audit():
    """Token-preservation and blinded-entry audit; no code execution."""
    manifest=load(DATA/'manifest.json');parser=c_parser();checks=[];selected=[]
    atom=re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_]\w*|[^\s]',re.S)
    def atoms(s):return atom.findall(s)
    for u in manifest['units']:
        inverse={v:k for k,v in u['symbol_mapping'].items()};curated={};original={};findings=[]
        for f in u['code_files']:
            path=ROOT/f['path'];s=path.read_text(encoding='utf-8')
            findings.append({'kind':'sha256','file':f['name'],'pass':sha(path.read_bytes())==f['sha256']})
            for fn in functions(parser,s):curated[fn['name']]={'text':s.encode()[fn['start']:fn['end']].decode(),'function':fn,'file':f['name']}
        for record in u['original_files']:
            s=isolate_conditions(remove_comments((ORIGINAL/record['original_path']).read_text(encoding='utf-8-sig')),u['truth'])
            for fn in functions(parser,s):original[fn['name']]={'text':s.encode()[fn['start']:fn['end']].decode(),'function':fn}
        for name in u['kept_original_functions']:
            renamed=u['symbol_mapping'].get(name,name)
            actual=rename(curated[renamed]['text'],inverse)
            expected=original[name]['text']
            a,b=atoms(actual),atoms(expected)
            if name==u['original_entry']:
                if a[0]=='static':a=a[1:]
                if b[0]=='static':b=b[1:]
            findings.append({'kind':'retained_function_tokens','original_function':name,'neutral_function':renamed,'pass':a==b})
        wanted={u['symbol_mapping'].get(n,n) for n in u['kept_original_functions']}|{'main'}
        findings.append({'kind':'complete_helper_closure','pass':set(curated)==wanted,'expected_count':len(wanted),'actual_count':len(curated)})
        findings.append({'kind':'entry_linkage_static_both_labels','pass':bool(re.match(r'\s*static\b',curated['entry_point']['text']))})
        for f in u['model_code_files']:
            data=(ROOT/f['path']).read_bytes();text=data.decode('utf-8')
            leaks=[m.group() for m in TOKEN.finditer(text) if re.fullmatch(r'[A-Za-z_]\w*',m.group()) and LEAK.search(m.group())]
            findings.append({'kind':'blinded_model_file','file':f['name'],'pass':not leaks and sha(data)==f['sha256'],'leaks':leaks})
        checks.append({'id':u['id'],'pass':all(x['pass'] for x in findings),'checks':findings})
    for i,cwe in enumerate((121,122,126,134,190)):
        for j,flow in enumerate(('01','41','51','52','54')):
            selected.append(next(u for u in manifest['units'] if u['cwe']==cwe and u['flow']==flow and u['truth']==bool((i+j)%2)))
        selected.append(next(u for u in manifest['units'] if u['cwe']==cwe and u['flow']=='54' and u['truth']!=bool((i+4)%2)))
    notes={121:'同族源端分配10或11字节，终点复制长度11含NUL；核对选中源、复制边界与各转发参数不变。',122:'同族源端分配50或100个wchar_t，终点写100个；核对malloc大小、sizeof单位、free和跨文件参数不变。',126:'同族源端选50或100字节数组，终点memmove读取99字节；核对选中缓冲区与strlen(dest)边界。',134:'同族源自环境变量，终点fprintf使用外部数据作格式或使用常量%s格式；核对taint未被错误删掉、format实参保留。',190:'同族数据LLONG_MAX，终点乘2；安全路径有范围检查，漏洞路径缺少检查。核对分支条件、整数类型与乘法位置。'}
    sample=[];packet=[]
    for u in selected:
        row={'id':u['id'],'cwe':u['cwe'],'flow':u['flow'],'truth':u['truth'],'family':u['family'],'entry_original':u['original_entry'],'entry_neutral':'entry_point','n_files':u['n_case_files'],'n_retained_functions':len(u['kept_original_functions']),'focus':notes[u['cwe']],'source_files':[f['path'] for f in u['code_files']]}
        sample.append(row);packet.append(json.dumps(row,ensure_ascii=False))
        for f in u['code_files']:
            s=(ROOT/f['path']).read_text(encoding='utf-8')
            # The packet lists every retained original function body; the neutral main is routine.
            for fn in functions(parser,s):
                if fn['name']=='main':continue
                packet.append(f['name']+':'+str(fn['line'])+'\n'+s.encode()[fn['start']:fn['end']].decode())
    report={'created_utc':utc(),'n_views':len(checks),'all_mechanical_checks_pass':all(x['pass'] for x in checks),'checks':checks,'qualitative_review_sample':sample,'n_review_views':len(sample),
            'review_scope':'30 selected views cover every CWE and flow and both labels overall. Read source entry, end sink, intervening helper chains and original-to-neutral maps. Mechanical retained-function token equality includes every view, excluding only explicitly normalized entry static linkage.',
            'limitations':'No benchmark code executed. Token preservation plus compilation is not a formal semantic equivalence proof. Sample review is not a claim of perfect dataset labels.'}
    dump(OUT/'preprocessing_audit.json',report);write(OUT/'review_packet_private.txt','\n\n'.join(packet)+'\n')
    print('AUDIT',len(checks),'views pass',report['all_mechanical_checks_pass'],'review packet',len(sample),flush=True)

def publish():
    manifest=load(DATA/'manifest.json');eligibility=load(OUT/'eligibility.json');audit_data=load(OUT/'preprocessing_audit.json')
    records=load(OUT/'tool_records.json');compiled=load(OUT/'compile_records.json')
    if not audit_data['all_mechanical_checks_pass']:raise RuntimeError('Preprocessing audit failed')
    ids={u['id'] for u in manifest['units']};eligible=set(eligibility['eligible_ids'])
    if ids!=eligible or ids!={r['id'] for r in records}:raise RuntimeError('Missing formal views; publish only after all frozen cases are handled')
    if any(r['status']!='ok' for r in compiled):raise RuntimeError('Compilation eligibility must be resolved by whole family')
    checks=[];by_id={r['id']:r for r in compiled}
    for u in manifest['units']:
        cr=by_id[u['id']];record_path=OUT/'compile'/u['id']/'record.json'
        estimated_start=record_path.stat().st_mtime-cr['seconds']
        # All files were frozen before compiler invocation; this checks that the
        # final rewrite did not race any subprocess in the completed compile run.
        for f in u['model_code_files']:
            p=ROOT/f['path'];same=sha(p.read_bytes())==f['sha256'];mtime=p.stat().st_mtime
            checks.append({'id':u['id'],'file':f['name'],'hash_match':same,'source_mtime':mtime,'compile_start_estimate':estimated_start,'frozen_before_compile':mtime<estimated_start-0.1})
    if not all(c['hash_match'] and c['frozen_before_compile'] for c in checks):raise RuntimeError('Final source/compilation timing mismatch')
    dump(OUT/'compiled_source_integrity.json',{'all_pass':True,'checks':checks,'note':'Final source hashes match the manifest. Final source mtimes precede compile start estimated from record mtime minus measured command seconds by at least 0.1 s.'})
    public=[];unit_by_id={u['id']:u for u in manifest['units']}
    for r in records:
        names={f['name'] for f in unit_by_id[r['id']]['code_files']}
        full=[d for d in r['diagnostics'] if d.get('severity') in ('error','warning') and int(d.get('cwe',0))>0]
        case=[d for d in full if any(x.get('file') in names for x in d['locations'])]
        support_only=[d for d in full if not any(x.get('file') in names for x in d['locations'])]
        normalized={**r['normalized_feedback'],'findings':case,'support_only_findings':support_only,
                    'scope':'Determine vulnerabilities on the selected entry and reachable case helpers. Unrelated support-only findings do not constitute a target-case finding.'}
        item={**r,'full_qualified_security_diagnostics':full,'case_qualified_count':len(case),'support_only_count':len(support_only),
              'predicted_vulnerable_case_scope':bool(case) if r['status']=='ok' else None,
              'normalized_report':normalized,'predicted_vulnerable':r['tool_prediction']}
        public.append(item);dump(OUT/'cppcheck'/r['id']/'record.json',item)
    dump(OUT/'records.json',public)
    locs=sorted(u['case_lines'] for u in manifest['units'])
    stats={'n':len(ids),'vulnerable':sum(u['truth'] for u in manifest['units']),'safe':sum(not u['truth'] for u in manifest['units']),
           'n_families':len({u['family'] for u in manifest['units']}),'n_pairs':len({u['pair_id'] for u in manifest['units']}),
           'n_cross_function':sum(len(u['kept_original_functions'])>1 for u in manifest['units']),
           'n_multifile':sum(u['n_case_files']>1 for u in manifest['units']),
           'case_lines':{'min':min(locs),'median':locs[len(locs)//2],'max':max(locs)},'by_flow':dict(collections.Counter(u['flow'] for u in manifest['units'])),
           'note':'Case LOC excludes shared support/harness library. These are complete selected synthetic entry paths, not whole applications.'}
    dump(OUT/'dataset_summary.json',stats)
    eligibility.update(final_ready=True,final_ready_utc=utc(),manifest_sha256=sha((DATA/'manifest.json').read_bytes()),
                       records_sha256=sha((OUT/'records.json').read_bytes()),preprocessing_audit_pass=True,compiled_final_source_integrity_pass=True,
                       n_final=len(ids),tool_config_id=records[0]['tool_config_id'])
    tmp=OUT/'eligibility.json.tmp';dump(tmp,eligibility);os.replace(tmp,OUT/'eligibility.json')
    print('FINAL_READY',json.dumps(stats,ensure_ascii=False),flush=True)

def controls():
    """Non-formal mechanism checks. Only scan C source; never compile/run it."""
    base=OUT/'configuration_controls';base.mkdir(exist_ok=True)
    examples={
        'int_macro':{'unit_0.c':'#include <limits.h>\n#include <stdio.h>\nint main(void){int x=INT_MAX; int y=x+1; printf("%d",y); return 0;}\n'},
        'int_literal':{'unit_0.c':'#include <stdio.h>\nint main(void){int x=2147483647; int y=x+1; printf("%d",y); return 0;}\n'},
        'll_macro':{'unit_0.c':'#include <limits.h>\n#include <stdio.h>\nint main(void){long long x=LLONG_MAX; long long y=x*2; printf("%lld",y); return 0;}\n'},
        'll_literal':{'unit_0.c':'#include <stdio.h>\nint main(void){long long x=9223372036854775807LL; long long y=x*2; printf("%lld",y); return 0;}\n'},
        'stack_literal':{'unit_0.c':'#include <stdio.h>\nint main(void){char a[2]; a[3]=1; printf("%d",a[3]); return 0;}\n'},
        'heap_literal':{'unit_0.c':'#include <stdlib.h>\n#include <stdio.h>\nint main(void){char *p=malloc(2); if(p){p[3]=1; printf("%d",p[3]); free(p);} return 0;}\n'},
        'alloca_literal':{'unit_0.c':'#include <alloca.h>\n#include <stdio.h>\nint main(void){char *p=alloca(2); p[3]=1; printf("%d",p[3]); return 0;}\n'},
        'twofile_heap':{'unit_0.c':'#include <stdlib.h>\nvoid sink(char*);\nint main(void){char *p=malloc(2); if(p){sink(p); free(p);} return 0;}\n','unit_1.c':'void sink(char *p){p[3]=1;}\n'},
        'twofile_int':{'unit_0.c':'void sink(int);\nint main(void){sink(2147483647); return 0;}\n','unit_1.c':'#include <stdio.h>\nvoid sink(int x){int y=x+1; printf("%d",y);}\n'},
        'divide_zero':{'unit_0.c':'#include <stdio.h>\nint main(void){int z=0;printf("%d",1/z);return 0;}\n'},
    }
    exe=ROOT/'tools/cppcheck-2.14.0/cppcheck.exe';records=[]
    configs={'formal_flags':['--enable=warning,information,missingInclude'],
             'enable_all':['--enable=all','--force'],
             'explicit_target_limits':['--enable=warning,information,missingInclude','-DINT_MAX=2147483647','-DLLONG_MAX=9223372036854775807LL']}
    for name,files in examples.items():
        directory=base/name;directory.mkdir(exist_ok=True)
        for filename,s in files.items():write(directory/filename,s)
        for config,flags in configs.items():
            dest=directory/config;dest.mkdir(exist_ok=True);build=dest/'build';build.mkdir(exist_ok=True)
            cmd=[str(exe),*flags,'--check-level=exhaustive','--std=c11','--platform=unix64','--language=c','--xml','--xml-version=2','--quiet','--library=posix','--max-ctu-depth=10','-j1','--cppcheck-build-dir='+str(build),*map(str,(directory/f for f in files))]
            started=time.perf_counter();r=subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=30)
            write(dest/'raw.xml',r.stderr);write(dest/'stdout.txt',r.stdout)
            root=ET.fromstring(r.stderr);diagnostics=[{**n.attrib,'locations':[dict(l.attrib) for l in n.findall('location')]} for n in root.findall('./errors/error')]
            sec=[d for d in diagnostics if d.get('severity') in ('error','warning') and int(d.get('cwe',0))>0]
            record={'control':name,'configuration':config,'command':cmd,'returncode':r.returncode,'seconds':time.perf_counter()-started,'diagnostics':diagnostics,'qualified':sec,'source_sha256':{f:sha((directory/f).read_bytes()) for f in files},'benchmark_or_model_input':False,'executed':False}
            dump(dest/'record.json',record);records.append(record)
            print(name,config,[(d['id'],d.get('cwe')) for d in sec],flush=True)
    dump(base/'records.json',records)
    dump(base/'summary.json',{'created_utc':utc(),'n_controls':len(examples),'n_configurations':len(configs),'n_scans':len(records),'formal_data_changed':False,'no_benchmark_execution':True,'findings':[{k:r[k] for k in ('control','configuration','qualified')} for r in records]})

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=('prepare','interface','compile','scan','audit','publish','controls'));p.add_argument('--workers',type=int,default=4);p.add_argument('--limit',type=int);p.add_argument('--overwrite-pre-inference',action='store_true');a=p.parse_args()
    if a.action=='prepare':prepare(a.limit,a.overwrite_pre_inference)
    elif a.action=='interface':interface()
    elif a.action=='compile':compile_all(a.workers)
    elif a.action=='audit':audit()
    elif a.action=='publish':publish()
    elif a.action=='controls':controls()
    else:scan_all(a.workers)
