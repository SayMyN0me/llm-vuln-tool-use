"""防御分析源码节选 · ARVO 已有本地元数据统计。

inventory 仅读取 SQLite 表结构、列信息和行数；grouping 使用已有候选元数据
按同源关系建立评估分组，并将派生分组写入独立的 excerpt 文件。
"""

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing
import argparse
import collections
import hashlib
import json
import sqlite3

ROOT=Path(__file__).resolve().parent

BASE=ROOT/'data/arvo_dynamic_2026_11_07'

def now():return datetime.now(timezone.utc).isoformat()

def digest(data):return hashlib.sha256(data).hexdigest()

def dump(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def load_json(path):return json.loads(path.read_text(encoding='utf-8-sig'))

def inventory():
    database = BASE / 'raw/arvo.db'
    with closing(sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        tables = [row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        counts = {}
        schemas = {}
        for table in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            schemas[table] = [dict(row) for row in conn.execute(f'PRAGMA table_info({quoted})')]
            counts[table] = conn.execute(f'SELECT COUNT(*) FROM {quoted}').fetchone()[0]
    print(json.dumps({'tables': tables, 'counts': counts, 'schemas': schemas},
                     ensure_ascii=False, indent=2))

def grouping():
    from urllib.parse import urlparse,parse_qs
    items=load_json(BASE/'PRIVATE_candidates.json')['candidates'];parent={x['safe_bug_id']:x['safe_bug_id'] for x in items}
    def find(x):
        while parent[x]!=x:parent[x]=parent[parent[x]];x=parent[x]
        return x
    def union(a,b):
        a,b=find(a),find(b)
        if a!=b:parent[max(a,b)]=min(a,b)
    owners={};mapping={}
    for item in items:
        parsed=urlparse(str(item.get('repo_addr') or ''))
        repo=(parsed.hostname or '').casefold()+'/'+parsed.path.strip('/').casefold()
        query=parse_qs(parsed.query)
        if query.get('p'):repo+='?p='+query['p'][0].casefold().removesuffix('.git')
        if repo.endswith('.git'):repo=repo[:-4]
        if not parsed.hostname:repo='unresolved_project:'+item['project'].casefold()
        keys=[('project',item['project'].casefold()),('repository',repo),('fix_commit',item['fix_commit'].casefold())]
        if item['crash_signature_sha256']:keys.append(('private_crash_signature',item['crash_signature_sha256']))
        for key in keys:
            if key in owners:union(item['safe_bug_id'],owners[key])
            else:owners[key]=item['safe_bug_id']
        mapping[item['safe_bug_id']]={'safe_bug_id':item['safe_bug_id'],'dedup_bug_group':item['dedup_bug_group'],
                                      'project':item['project'],'repository_group':repo,'fix_commit':item['fix_commit']}
    components=collections.defaultdict(list)
    for item in items:components[find(item['safe_bug_id'])].append(item['safe_bug_id'])
    groups=[]
    for members in components.values():
        gid=digest(('evaluation_group|'+'|'.join(sorted(members))).encode())[:20]
        for ident in members:mapping[ident]['evaluation_group']=gid
        groups.append({'evaluation_group':gid,'safe_bug_ids':sorted(members),'projects':sorted({mapping[x]['project'] for x in members})})
    result={'created_utc':now(),'n_candidates':len(items),'n_evaluation_groups':len(groups),'units':list(mapping.values()),'groups':groups,
            'policy':'Evaluation groups connect same project, canonical repository, fix commit or private crash signature. Dedup bugs separately use project+fix/signature. This file is private grouping metadata, never a model prompt.',
            'candidate_plan_unchanged':True}
    dump(BASE/'PRIVATE_grouping_excerpt.json',result)
    print(json.dumps({'n_candidates':len(items),'n_evaluation_groups':len(groups),'n_cross_project_groups':sum(len(g['projects'])>1 for g in groups)},indent=2))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('inventory', 'grouping'))
    action = parser.parse_args().action
    {'inventory': inventory, 'grouping': grouping}[action]()
