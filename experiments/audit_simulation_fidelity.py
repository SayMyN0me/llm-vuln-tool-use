"""防御分析源码节选 · 已保存的普通解析结果审计。

比对一个普通 Parson JSON 对象的源代码、已存分支答案及历史运行报告。
派生结果以 simulation_fidelity_audit_excerpt 为名，保留原实验的审计文件。
"""

from pathlib import Path
from datetime import datetime, timezone
import argparse
import json

BASE=Path(__file__).resolve().parent/'results/dynamic_component_pilot_2026_11_07'

SPECS = [
 ('parson',0,'普通嵌套对象：核心状态与最终输出均可核对正确',[
  {'claim':'root type=JSONObject, object count=3, printf arguments=4,3', 'verdict':'supported_and_final_output_correct',
   'reason':'输入根为对象，键a/c/d共3个；JSONObject常量4；harness确实调用对象计数，输出OK type=4 count=3。真实三次执行与该结果相同。',
   'evidence':[('parson.h',50,57),('pilot_main.c',15,20)]},
  {'claim':'json_value_free follows printf; then free and return0', 'verdict':'supported_control_flow_with_imprecise_pointer_label',
   'reason':'成功路径的调用顺序正确。但原S文本将free参数写成Pointer: input.bin，严格来说被free的是分配的缓冲区b，并不是路径字符串；此处按主要控制流正确呈现，不能视为逐变量完全精确。',
   'evidence':[('pilot_main.c',20,21)]},
 ])
]

def main():
 cases=json.loads((BASE/'cases_private.json').read_text(encoding='utf-8'))
 native={r['id']:r for r in json.loads((BASE/'native_records.json').read_text(encoding='utf-8'))}
 reports=[]
 for key,index,title,assertions in SPECS:
  case=next(c for c in cases if c['program_key']==key and c['index']==index)
  result_path=BASE/'model_raw'/case['id']/'S'/'result.json'
  if not result_path.exists(): continue
  branches={}
  for br in ['A','S','C','R']:
   p=BASE/'model_raw'/case['id']/br/'result.json'
   if p.exists():
    parsed=json.loads(p.read_text(encoding='utf-8')).get('parsed')
    branches[br]={'raw_result_path':p.relative_to(BASE).as_posix(),
                  'outcome':parsed.get('outcome'),'predicted_stdout':parsed.get('predicted_stdout'),
                  'confidence':parsed.get('confidence')}
  audited=[]
  for entry in assertions:
   v=dict(entry);evidence=[]
   for name,start,end in v['evidence']:
    path=BASE/'sources'/key/name
    lines=path.read_text(encoding='utf-8-sig').splitlines()
    evidence.append({'path':path.relative_to(BASE).as_posix(),'start_line':start,'end_line':end,
                     'exact_source':'\n'.join(f'{i}: {lines[i-1]}' for i in range(start,end+1))})
   v['evidence']=evidence;audited.append(v)
  reports.append({'case_id':case['id'],'program_key':key,'input_index':index,'title':title,
   'input_generator':case['input_descriptor']['generator_python'],
   'native_truth':native[case['id']]['truth'],'stable_three_native_runs':native[case['id']]['stable_labels'],
   'model_branches':branches,'assertions':audited})
 audit={'audit_utc':datetime.now(timezone.utc).isoformat(),
  'method':'Selected qualitative human-style source audit of stored model outputs against complete original source, exact frozen input and three genuine native runs; no additional model generation or debugger tracing.',
  'selection':'One ordinary Parson object from the historical audit.',
  'scope':'Checks specific decidable source/control-flow/output claims. Does not validate all intermediate states against instrumented execution traces and cannot establish the model internal reasoning process.',
  'conclusion_zh':'本节选逐项核对普通 JSON 对象的类型、字段数和正常释放路径。详见下方已找到的历史记录。',
  'cases':reports}
 (BASE/'simulation_fidelity_audit_excerpt.json').write_text(json.dumps(audit,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 out=['显式模拟执行的选例源码审计',audit['conclusion_zh'],
      '方法：逐项核对原始源码、固定输入和三次真实执行结果；没有新增模型推理，也没有用GDB逐步采样所有变量。',
      '选例限制：本次仅核对一个普通 JSON 对象。']
 for r in reports:
  out+=['',f"{r['case_id']} — {r['title']}",f"输入：{r['input_generator']}",
        f"真实结果：{json.dumps(r['native_truth'],ensure_ascii=False)}",
        f"S输出：{json.dumps(r['model_branches']['S'],ensure_ascii=False)}"]
  for a in r['assertions']:
   out +=[f"断言：{a['claim']}",f"核对：{a['verdict']}；{a['reason']}"]
   for e in a['evidence']: out.append(f"源码：{e['path']}:{e['start_line']}-{e['end_line']}")
 (BASE/'simulation_fidelity_audit_excerpt.txt').write_text('\n'.join(out)+'\n',encoding='utf-8')
 print(f'Wrote qualitative audit for {len(reports)} selected cases.')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('review',))
    parser.parse_args()
    main()
