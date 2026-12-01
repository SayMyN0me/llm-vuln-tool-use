"""Package the completed public-source experiment, without weights or binaries."""
from pathlib import Path
import hashlib
import json
import zipfile

ROOT = Path(__file__).resolve().parent
BASE = ROOT / 'results/dynamic_component_pilot_2026_11_07'
SCRIPTS = [
    'prepare_dynamic_component_pilot.py', 'dynamic_component_pilot.py',
    'start_dynamic_pilot_server.ps1', 'analyze_dynamic_component_pilot.py',
    'audit_simulation_fidelity.py', 'package_dynamic_component_pilot.py',
]


def main():
    summary = json.loads((BASE / 'analysis/summary.json').read_text(encoding='utf-8'))
    if not summary.get('complete') or summary['scope']['n_cases'] != 36:
        raise RuntimeError('The complete frozen experiment must be analyzed first.')
    records = list((BASE / 'model_raw').glob('*/*/result.json'))
    if len(records) != 144:
        raise RuntimeError('Expected 144 actual branch result files.')
    allowed = {'.json', '.txt', '.c', '.h', '.bin', '.csv', '.html', '.py'}
    files = [ROOT / name for name in SCRIPTS]
    files += [p for p in BASE.rglob('*') if p.is_file() and p.suffix in allowed]
    files.sort(key=lambda p: p.relative_to(ROOT).as_posix())
    manifest = []
    out = ROOT / 'output/experiments'
    out.mkdir(parents=True, exist_ok=True)
    target = out / 'dynamic_component_pilot_2026_11_07.zip'
    with zipfile.ZipFile(target, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for path in files:
            data = path.read_bytes()
            name = path.relative_to(ROOT).as_posix()
            z.writestr(name, data)
            manifest.append({'path': name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        z.writestr('PACKAGE_MANIFEST.json', json.dumps(manifest, indent=2, ensure_ascii=False))
    with zipfile.ZipFile(target) as z:
        bad = z.testzip()
        if bad is not None:
            raise RuntimeError('Archive integrity failure: ' + bad)
    print(json.dumps({'archive': str(target), 'files': len(manifest), 'bytes': target.stat().st_size,
                      'sha256': hashlib.sha256(target.read_bytes()).hexdigest()}, indent=2))


if __name__ == '__main__':
    main()
