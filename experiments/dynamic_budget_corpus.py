"""防御分析源码节选 · 离线语料一致性校验。

保留历史分析器导入的路径及 validate_corpus 接口。校验冻结清单、72 条样本的
唯一标识以及已有输入和源文件的 SHA-256。需要原实验语料。
"""

from pathlib import Path
import argparse
import hashlib
import json

ROOT = Path(__file__).resolve().parent

BASE = ROOT / 'results/dynamic_budget_2026_11_09'

CORPUS = BASE / 'corpus'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def validate_corpus():
    frozen = load(CORPUS / 'freeze.json')
    if sha((BASE / 'cases.json').read_bytes()) != frozen['cases_sha256']:
        raise RuntimeError('Frozen case manifest changed')
    cases = load(BASE / 'cases.json')
    if len(cases) != 72 or len({x['id'] for x in cases}) != 72:
        raise RuntimeError('Frozen case cardinality changed')
    checked = set()
    for case in cases:
        if sha((ROOT / case['input_path']).read_bytes()) != case['input_descriptor']['sha256']:
            raise RuntimeError('Frozen input changed: ' + case['id'])
        for file in case['source_files']:
            if file['path'] not in checked:
                if sha((ROOT / file['path']).read_bytes()) != file['sha256']:
                    raise RuntimeError('Frozen source changed: ' + file['path'])
                checked.add(file['path'])
    return frozen, cases

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('verify',))
    parser.parse_args()
    _, records = validate_corpus()
    print(f'Verified {len(records)} frozen case records.')
