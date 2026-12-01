"""Package completed dynamic study without weights, executables or server logs."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import zipfile

ROOT=Path(__file__).resolve().parent
BASE=ROOT/'results/dynamic_budget_2026_11_09'
OUTPUT=ROOT/'output/experiments/dynamic_budget_2026_11_09.zip'
SCRIPTS=['dynamic_component_pilot.py','dynamic_budget_corpus.py','dynamic_budget_study.py','analyze_dynamic_budget.py',
         'audit_dynamic_budget.py','start_dynamic_budget_server.ps1','stop_dynamic_budget_server.ps1','package_dynamic_budget.py',
         'requirements-dynamic-budget.txt']


def main():
    summary=json.loads((BASE/'analysis/summary.json').read_text(encoding='utf-8'))
    audit=json.loads((BASE/'analysis/audit/provenance_audit.json').read_text(encoding='utf-8'))
    if not summary.get('complete') or not audit.get('pass'):
        raise RuntimeError('A complete study and passing provenance audit are required')
    files=[ROOT/x for x in SCRIPTS]
    files.append(ROOT/'results/static_utility_hidden_probe_2026_11_07/probe_summary.json')
    for path in BASE.rglob('*'):
        if not path.is_file() or path.name=='component_runner' or path.name.endswith('.tmp'):
            continue
        relative=path.relative_to(BASE)
        if 'partial' in relative.parts or any('software_test' in part for part in relative.parts):
            continue
        if path.name.endswith('.log') or path.name.startswith('server_') or path.name=='bundle_info.json':
            continue
        files.append(path)
    manifest={'created_utc':datetime.now(timezone.utc).isoformat(),'n_cases':summary['n'],
              'n_projects':summary['n_projects'],'files':[],'excluded':'Weights, runtime binaries, built executables, server logs, partial analysis and software fixtures.'}
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(OUTPUT,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for path in sorted(set(files)):
            data=path.read_bytes()
            name=path.relative_to(ROOT).as_posix()
            archive.writestr(name,data)
            manifest['files'].append({'path':name,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})
        archive.writestr('bundle_manifest.json',json.dumps(manifest,ensure_ascii=False,indent=2)+'\n')
    with zipfile.ZipFile(OUTPUT) as archive:
        if archive.testzip() is not None:
            raise RuntimeError('ZIP integrity check failed')
    info={'path':str(OUTPUT),'files':len(manifest['files']),'bytes':OUTPUT.stat().st_size,
          'sha256':hashlib.sha256(OUTPUT.read_bytes()).hexdigest()}
    (BASE/'bundle_info.json').write_text(json.dumps(info,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(info,indent=2))


if __name__=='__main__':main()
