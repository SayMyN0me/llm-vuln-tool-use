"""Reproduce the SecurityEval tool-only feasibility pilot. Never executes samples."""
import ast, csv, hashlib, json, os, platform, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
def main():
    data = ROOT / 'data/securityeval.jsonl'
    rows = [json.loads(x) for x in data.read_text(encoding='utf-8').splitlines()]
    out = ROOT / 'results/baseline'
    samples = out / 'samples'
    samples.mkdir(parents=True, exist_ok=True)
    manifest = []
    for i, row in enumerate(sorted(rows, key=lambda x:x['ID'])):
        code = row['Insecure_code']
        name = f'sample_{i:03d}.py'
        (samples/name).write_text(code, encoding='utf-8')
        try:
            ast.parse(code)
            parses = True
        except SyntaxError:
            parses = False
        manifest.append({'sample':name,'source_id':row['ID'],'parse_ok':parses,'sha256':hashlib.sha256(code.encode()).hexdigest()})
    env = os.environ.copy()
    env['PYTHONPATH'] = str(ROOT/'vendor')
    cmd = [sys.executable,'-m','bandit','-r',str(samples),'-f','json','--ignore-nosec','-q']
    start = time.perf_counter()
    run = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    elapsed = time.perf_counter()-start
    (out/'raw.json').write_text(run.stdout,encoding='utf-8')
    (out/'stderr.txt').write_text(run.stderr,encoding='utf-8')
    if run.returncode not in (0,1):
        raise RuntimeError(run.stderr)
    report = json.loads(run.stdout)
    for row in manifest:
        findings = [x for x in report['results'] if Path(x['filename']).name == row['sample']]
        row['all_findings'] = len(findings)
        row['qualifying_rules'] = sorted({x['test_id'] for x in findings if x['issue_severity'] in ('MEDIUM','HIGH') and x['issue_confidence'] in ('MEDIUM','HIGH')})
        row['flagged'] = bool(row['qualifying_rules'])
    summary = {'dataset_sha256':hashlib.sha256(data.read_bytes()).hexdigest(), 'source_commit':json.loads((ROOT/'data/source_commit.json').read_text())['sha'], 'python':platform.python_version(),'bandit':'1.8.6','n':len(rows),'parseable':sum(x['parse_ok'] for x in manifest),'flagged':sum(x['flagged'] for x in manifest),'findings_all':len(report['results']),'scan_errors':report['errors'],'elapsed_seconds':elapsed,'exit_code':run.returncode,'api_dollars':0,'gpu_hours':0,'note':'Flag rate only; source insecure labels are not independently validated. No negatives; no accuracy, precision, or F1 claim. No LLM run.'}
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    (out/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (out/'per_sample.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(manifest[0])); w.writeheader(); w.writerows(manifest)
    print(json.dumps(summary,indent=2))
if __name__ == '__main__': main()
