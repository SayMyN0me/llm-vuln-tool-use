"""Fetch unmodified complete C components for a fixed-input dynamic pilot."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib, json, urllib.request

ROOT=Path(__file__).resolve().parent
BASE=ROOT/'results/dynamic_component_pilot_2026_11_07'
SPECS=[
 ('cjson_old','DaveGamble/cJSON','v1.7.16',['cJSON.c','cJSON.h']),
 ('cjson_new','DaveGamble/cJSON','v1.7.18',['cJSON.c','cJSON.h']),
 ('parson','kgabis/parson','master',['parson.c','parson.h']),
 ('tinyexpr','codeplea/tinyexpr','4a7456e',['tinyexpr.c','tinyexpr.h']),
 ('pico','h2o/picohttpparser','master',['picohttpparser.c','picohttpparser.h']),
 ('inih','benhoyt/inih','r58',['ini.c','ini.h']),
]

def digest(b):return hashlib.sha256(b).hexdigest()
def get(url):
 return urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'security-course-controlled-local-pilot'}),timeout=60).read()
def main():
 BASE.mkdir(parents=True,exist_ok=True)
 mp=BASE/'source_manifest.json'
 if mp.exists():
  m=json.loads(mp.read_text())
  for p in m['programs']:
   for f in p['files']:assert digest((BASE/f['path']).read_bytes())==f['sha256']
  print('Verified existing frozen sources');return
 programs=[]
 for key,repo,ref,files in SPECS:
  data=json.loads(get(f'https://api.github.com/repos/{repo}/commits/{ref}'))
  revision=data['sha']; records=[]
  for filename in files:
   raw=get(f'https://raw.githubusercontent.com/{repo}/{revision}/{filename}')
   path=BASE/'sources'/key/filename;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
   text=raw.decode('utf-8-sig')
   records.append({'name':filename,'path':path.relative_to(BASE).as_posix(),'sha256':digest(raw),'bytes':len(raw),'lines':len(text.splitlines()),'url':f'https://raw.githubusercontent.com/{repo}/{revision}/{filename}'})
  programs.append({'key':key,'repository':repo,'reference':ref,'revision':revision,'files':records,'original_source_unmodified':True})
  print(key,revision,'lines',sum(x['lines'] for x in records),flush=True)
 manifest={'frozen_utc':datetime.now(timezone.utc).isoformat(),'programs':programs,
  'scope':'Six complete source/header component configurations from five real open-source C projects; small test harnesses are separate. Not whole applications, not reduced vulnerability snippets.'}
 mp.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
 print(mp)
if __name__=='__main__':main()
