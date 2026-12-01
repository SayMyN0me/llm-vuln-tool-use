"""Reproducible, tool-only CASTLE baseline. Never executes benchmark programs."""
from pathlib import Path
import argparse, collections, csv, hashlib, json, platform, re, subprocess, sys, time
from datetime import datetime, timezone
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
COMMENT_OR_LITERAL = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|//[^\n]*|/\*[\s\S]*?\*/')
FLAGS = ['--enable=warning,information,missingInclude', '--std=c11', '--platform=unix64',
         '--language=c', '--xml', '--xml-version=2', '--quiet', '--force', '--library=posix']
FAIL_IDS = {'syntaxError', 'internalError', 'preprocessorErrorDirective', 'preprocessorError', 'cppcheckError'}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def clean_source(raw):
    def replace(m):
        if m.group(1):
            return m.group(0)
        return ''.join('\n' if ch == '\n' else ' ' for ch in m.group(0))
    text = COMMENT_OR_LITERAL.sub(replace, raw)
    lines = text.splitlines()
    first = next(i for i, line in enumerate(lines) if line.strip())
    return '\n'.join(line.rstrip() for line in lines[first:]).rstrip() + '\n', first

def metrics(rows):
    valid = [r for r in rows if r['status'] == 'ok']
    tp = sum(r['vulnerable'] and r['predicted_vulnerable'] for r in valid)
    fp = sum(not r['vulnerable'] and r['predicted_vulnerable'] for r in valid)
    fn = sum(r['vulnerable'] and not r['predicted_vulnerable'] for r in valid)
    tn = sum(not r['vulnerable'] and not r['predicted_vulnerable'] for r in valid)
    ratio = lambda a,b: a/b if b else None
    return dict(n=len(rows), valid=len(valid), failures=len(rows)-len(valid), TP=tp, FN=fn, FP=fp, TN=tn,
                accuracy=ratio(tp+tn,len(valid)), recall=ratio(tp,tp+fn), false_negative_rate=ratio(fn,tp+fn),
                false_positive_rate=ratio(fp,fp+tn), precision=ratio(tp,tp+fp))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', type=Path, default=ROOT/'data/castle_source')
    ap.add_argument('--cppcheck', default=str(ROOT/'tools/cppcheck-2.14.0/cppcheck.exe'))
    ap.add_argument('--out', type=Path, default=ROOT/'results/castle_cppcheck_verified_2026_10_19')
    args = ap.parse_args()
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=True)
    samples = out/'samples'; samples.mkdir(exist_ok=True)
    raw_dir = out/'raw'; raw_dir.mkdir(exist_ok=True)
    version = subprocess.check_output([args.cppcheck,'--version'],text=True).strip()
    files = sorted((args.source/'dataset').rglob('*.c'), key=lambda p: tuple(map(int,p.stem.split('-')[1:])))
    manifest, records = [], []
    started = datetime.now(timezone.utc).isoformat()
    all_start = time.perf_counter()
    for path in files:
        raw = path.read_text(encoding='utf-8-sig')
        label = re.search(r'^vulnerable:\s*(true|false)\s*$',raw,re.M).group(1) == 'true'
        cwe = int(re.search(r'^cwe:\s*(\d+)\s*$',raw,re.M).group(1))
        neutral_id = digest(path.name.encode())[:16]
        code, offset = clean_source(raw)
        clean_path = samples/(neutral_id+'.c')
        clean_path.write_text(code,encoding='utf-8',newline='\n')
        original_lines = [i+1 for i,l in enumerate(raw.splitlines()) if '{!LINE}' in l]
        m = dict(source_id=path.stem, source_path=path.relative_to(args.source).as_posix(),
                 neutral_id=neutral_id, vulnerable=label, cwe=cwe, source_sha256=digest(path.read_bytes()),
                 clean_sha256=digest(code.encode()), clean_vulnerability_lines=[i-offset for i in original_lines])
        manifest.append(m)
        command = [args.cppcheck,*FLAGS,clean_path.name]
        begin = time.perf_counter(); status = 'ok'; diagnostics = []; returncode = None
        try:
            p = subprocess.run(command,cwd=samples,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=30)
            returncode = p.returncode
            (raw_dir/(neutral_id+'.xml')).write_text(p.stderr,encoding='utf-8')
            (raw_dir/(neutral_id+'.stdout.txt')).write_text(p.stdout,encoding='utf-8')
            try:
                root = ET.fromstring(p.stderr)
                for e in root.findall('./errors/error'):
                    d = dict(e.attrib)
                    d['locations'] = [dict(n.attrib) for n in e.findall('location')]
                    diagnostics.append(d)
                if p.returncode != 0 or any(d['id'] in FAIL_IDS for d in diagnostics):
                    status = 'analysis_error'
            except ET.ParseError:
                status = 'invalid_xml'
        except subprocess.TimeoutExpired as e:
            status = 'timeout'
            (raw_dir/(neutral_id+'.timeout.txt')).write_text(str(e),encoding='utf-8')
        elapsed = time.perf_counter()-begin
        flags = [d for d in diagnostics if d.get('severity') in {'error','warning'}
                 and int(d.get('cwe','0')) > 0 and d['id'] not in FAIL_IDS]
        normalized = {'status':status, 'findings':[
            dict(rule=d['id'],severity=d['severity'],cwe=int(d['cwe']),message=d['msg'],
                 locations=[{'line':int(loc['line']), 'column':int(loc.get('column','0'))} for loc in d['locations']])
            for d in flags],
            'limitations':[d['msg'] for d in diagnostics if d['id'].startswith('missingInclude')]}
        record = dict(**m, status=status, returncode=returncode, command=command,
                      seconds=elapsed, diagnostics=diagnostics, qualified_count=len(flags),
                      predicted_vulnerable=bool(flags) if status=='ok' else None,
                      exact_cwe_flag=any(int(d['cwe'])==cwe for d in flags), normalized_report=normalized)
        records.append(record)
    summary = metrics(records)
    times=sorted(r['seconds'] for r in records)
    summary.update(tool_version=version,flags=FLAGS,started_utc=started,ended_utc=datetime.now(timezone.utc).isoformat(),
        source_commit='765376ec24989f69a5ad523222784aa9d02cc6af', source_url='https://github.com/CASTLE-Benchmark/CASTLE-Source',
        python_version=sys.version,host=platform.platform(), tool_binary_sha256=digest(Path(args.cppcheck).read_bytes()),
        config_sha256={p.name:digest(p.read_bytes()) for p in sorted((Path(args.cppcheck).parent/'cfg').glob('*.cfg'))},
        tool_process_seconds=sum(times), pipeline_seconds=time.perf_counter()-all_start,
        median_seconds=times[len(times)//2], p95_seconds=times[int(.95*(len(times)-1))],
        vulnerable=sum(r['vulnerable'] for r in records),non_vulnerable=sum(not r['vulnerable'] for r in records),
        files_with_any_qualified_flag=sum(bool(r['qualified_count']) for r in records),
        qualified_diagnostics=sum(r['qualified_count'] for r in records),
        vulnerable_files_with_exact_cwe_flag=sum(r['vulnerable'] and r['exact_cwe_flag'] for r in records),
        files_with_missing_include_diagnostic=sum(any(d['id'].startswith('missingInclude') for d in r['diagnostics']) for r in records),
        per_cwe={str(c):metrics([r for r in records if r['cwe']==c]) for c in sorted(set(r['cwe'] for r in records))},
        metric_definition='File-level binary screening proxy: positive iff at least one error/warning with CWE>0. Not CWE/localization-confirmed vulnerability detection. Failures excluded and reported separately.')
    for name,obj in [('manifest.json',manifest),('records.json',records),('summary.json',summary)]:
        (out/name).write_text(json.dumps(obj,indent=2),encoding='utf-8')
    with (out/'per_sample.csv').open('w',newline='',encoding='utf-8') as f:
        fields=['source_id','neutral_id','cwe','vulnerable','status','predicted_vulnerable','qualified_count','exact_cwe_flag','seconds']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows({k:r[k] for k in fields} for r in records)
    print(json.dumps({k:v for k,v in summary.items() if k not in {'per_cwe','python_version'}},indent=2))
    print('Per-CWE summary:', json.dumps(summary['per_cwe']))

if __name__=='__main__': main()
