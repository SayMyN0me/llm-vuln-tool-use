"""Pin a moderately complex Juliet subset and run tool-only feasibility checks.

Only reads benchmark source and invokes a static analyzer; never executes it.
Main model input sanitization/entry-point isolation is future work in the plan.
"""
from pathlib import Path
import collections, hashlib, json, random, re, subprocess, time, zipfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
ARCHIVE = ROOT / 'data/juliet-1.3-mirror.zip'
DEST = ROOT / 'data/juliet_subset'
OUT = ROOT / 'results/juliet_feasibility_2026_10_20'
CWES = [121, 122, 126, 134, 190]
FLOWS = ['01', '41', '51', '52', '54']
EXPECTED = {'01': 1, '41': 1, '51': 2, '52': 3, '54': 5}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    z = zipfile.ZipFile(ARCHIVE)
    prefix = z.namelist()[0].split('/')[0] + '/'
    families = collections.defaultdict(lambda: collections.defaultdict(list))
    for path in z.namelist():
        name = path.rsplit('/', 1)[-1]
        m = re.match(r'(CWE(\d+)_.*)_(\d{2})([a-z]?)\.c$', name)
        if m and int(m[2]) in CWES and not any(x in name.lower() for x in ['w32', 'socket']):
            families[(int(m[2]), m[1])][m[3]].append(path)
    selected, smoke, counts = [], [], {}
    rng = random.Random(1701)
    for cwe in CWES:
        candidates = sorted(k for k, v in families.items() if k[0] == cwe
                            and all(len(v.get(f, [])) == EXPECTED[f] for f in FLOWS))
        counts[cwe] = len(candidates)
        rng.shuffle(candidates)
        assert len(candidates) >= 11
        selected.extend(candidates[:10])
        smoke.append(candidates[10])
    paths = set()
    units = []
    for cwe, family in selected:
        for flow in FLOWS:
            files = sorted(families[(cwe, family)][flow])
            paths.update(files)
            for label in [False, True]:
                units.append(dict(unit_id=sha(f'{family}|{flow}|{label}'.encode())[:16],
                                  family=family, cwe=cwe, flow=flow, vulnerable=label,
                                  outer_fold=CWES.index(cwe), files=[p[len(prefix):] for p in files]))
    for key in smoke:
        for flow in ['01', '54']:
            paths.update(families[key][flow])
    paths.update(p for p in z.namelist() if '/testcasesupport/' in p and not p.endswith('/'))
    file_records = []
    for name in sorted(paths):
        relative = Path(name[len(prefix):])
        target = (DEST / relative).resolve()
        assert target.is_relative_to(DEST.resolve())
        target.parent.mkdir(parents=True, exist_ok=True)
        content = z.read(name)
        target.write_bytes(content)
        file_records.append(dict(path=relative.as_posix(), sha256=sha(content)))
    manifest = dict(dataset='Juliet C/C++ 1.3, C subset',
                    archive_sha256=sha(ARCHIVE.read_bytes()), seed=1701,
                    revision='f88433e3443648a17671398797a04ea1f8e1a274',
                    candidate_families_per_cwe=counts, flows=FLOWS,
                    n_families=50, n_source_testcases=250, n_planned_analysis_units=500,
                    note='Each source testcase contributes one selected good path and one bad path. '
                         'Extraction, name blinding, token checks and audits remain planned; '
                         'these are planned analysis units, not 500 independent programs or completed LLM runs.',
                    units=units, files=file_records,
                    development_only_smoke_families=[{'cwe':c,'family':f} for c,f in smoke])
    (OUT / 'selection_manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    exe = ROOT / 'tools/cppcheck-2.14.0/cppcheck.exe'
    flags = ['--enable=warning,information,missingInclude', '--std=c11', '--platform=unix64',
             '--language=c', '--xml', '--xml-version=2', '--quiet', '--library=posix',
             '--max-ctu-depth=10', '-j1', '-DINCLUDEMAIN', '-I' + str(DEST/'testcasesupport')]
    records = []
    for cwe, family in smoke:
        for flow in ['01','54']:
            files = [DEST / p[len(prefix):] for p in sorted(families[(cwe,family)][flow])]
            for label in [False, True]:
                case_id = sha(f'{family}|{flow}|{label}'.encode())[:16]
                case_dir = OUT / case_id
                case_dir.mkdir(exist_ok=True)
                build_dir = case_dir / 'cppcheck-build'
                build_dir.mkdir(exist_ok=True)
                defines = ['-DOMITGOOD','-UOMITBAD'] if label else ['-DOMITBAD','-UOMITGOOD']
                command = [str(exe), *flags, *defines, '--cppcheck-build-dir='+str(build_dir), *map(str, files)]
                started = time.perf_counter()
                status, diagnostics, returncode = 'ok', [], None
                try:
                    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
                    returncode = result.returncode
                    (case_dir/'raw.xml').write_text(result.stderr,encoding='utf-8')
                    (case_dir/'stdout.txt').write_text(result.stdout,encoding='utf-8')
                    root = ET.fromstring(result.stderr)
                    diagnostics = [dict(e.attrib, locations=[dict(p.attrib) for p in e.findall('location')]) for e in root.findall('./errors/error')]
                    if returncode or any(d['id'] in {'syntaxError','internalError','preprocessorError','preprocessorErrorDirective'} for d in diagnostics):
                        status = 'analysis_error'
                except subprocess.TimeoutExpired:
                    status = 'timeout'
                except ET.ParseError:
                    status = 'invalid_xml'
                qualified = [d for d in diagnostics if d.get('severity') in {'error','warning'} and int(d.get('cwe',0))>0]
                rec = dict(id=case_id,cwe=cwe,family=family,flow=flow,vulnerable=label,
                           n_source_files=len(files),status=status,returncode=returncode,
                           seconds=time.perf_counter()-started,qualified_count=len(qualified),
                           diagnostics=diagnostics,command=command)
                records.append(rec)
                (case_dir/'record.json').write_text(json.dumps(rec,indent=2),encoding='utf-8')
    summary = dict(n_scans=len(records),n_successful=sum(r['status']=='ok' for r in records),
                   total_seconds=sum(r['seconds'] for r in records),
                   n_one_file=sum(r['n_source_files']==1 for r in records),
                   n_five_file=sum(r['n_source_files']==5 for r in records),
                   n_with_qualified_alerts=sum(r['qualified_count']>0 for r in records),
                   failures=[r['id'] for r in records if r['status']!='ok'],
                   tool_version=subprocess.check_output([str(exe),'--version'],text=True).strip(),
                   tool_sha256=sha(exe.read_bytes()),
                   warning='Infrastructure feasibility only: original identifiers and all good paths retained. '
                           'Not the blinded, single-entry main dataset, and not a model or predictor evaluation.')
    (OUT/'records.json').write_text(json.dumps(records,indent=2),encoding='utf-8')
    (OUT/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print(json.dumps({'candidate_families':counts,'planned_units':len(units),'extracted_files':len(file_records),'feasibility':summary},indent=2))

if __name__ == '__main__':
    main()
