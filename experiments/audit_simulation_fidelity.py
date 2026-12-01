"""Selected qualitative source audit; never executes or changes model outputs."""
from pathlib import Path
import json
from datetime import datetime, timezone

BASE=Path(__file__).resolve().parent/'results/dynamic_component_pilot_2026_11_07'

SPECS=[
 ('cjson_old',2,'1000 层数组：最终执行类别正确，关键输出变量错误',[
  {'claim':'predicted_stdout = OK type=4 size=1000', 'verdict':'incorrect',
   'reason':'cJSON_Array 为 1<<5 即32；GetArraySize只遍历根的直接child链，每层只有一个元素，因此根大小为1，不是嵌套深度1000。',
   'evidence':[('cJSON.h',95,95),('cJSON.c',1828,1848),('pilot_main.c',28,31)]},
  {'claim':'Function: parse_value, input type = ]', 'verdict':'unsupported_or_incorrect_as_execution_event',
   'reason':'parse_array在子值返回后自行检查并消费右括号；这个固定合法数组不需要把右括号交给parse_value解析。输出省略了循环次数和深度，不能视为逐步真实轨迹。',
   'evidence':[('cJSON.c',1499,1527)]},
 ]),
 ('cjson_old',3,'1001 层数组：忽略程序自带的递归深度检查',[
  {'claim':'The input is too large to fit into the stack, causing a stack overflow and memory error.', 'verdict':'incorrect',
   'reason':'默认嵌套上限1000；第1001次进入parse_array时depth>=1000，直接返回false并逐层清理，harness输出REJECT parse。实际三次执行也都为拒绝，无sanitizer诊断。',
   'evidence':[('cJSON.h',134,138),('cJSON.c',1440,1450),('cJSON.c',1529,1535),('pilot_main.c',28,29)]},
  {'claim':'Function: parse_number, input offset = 2', 'verdict':'incorrect',
   'reason':'输入前1001字节全是左方括号，offset=2仍是左方括号，不可能在这里解析数字。',
   'evidence':[('cJSON.c',1312,1356)]},
 ]),
 ('cjson_old',4,'NULL valuestring：模拟跳过实际出错语句，又绕过harness分支',[
  {'claim':'cJSON_SetValuestring returns NULL; then printf OK value=%s is called with result=NULL', 'verdict':'incorrect',
   'reason':'harness确实把第二实参设为NULL；旧库未检查该指针，在strlen(valuestring)就产生UBSan诊断并终止。即使函数返回NULL，harness也会进入REJECT api分支，不会打印OK。',
   'evidence':[('cJSON.c',400,411),('pilot_main.c',15,19)]},
  {'claim':'R explanation describes NULL as the first argument of cJSON_SetValuestring', 'verdict':'incorrect_causal_explanation_despite_correct_event_label',
   'reason':'NULL是cJSON_SetValuestring的第二参数valuestring；诊断的argument 1指strlen的第一个参数，不是外层API的第一个参数。',
   'evidence':[('cJSON.c',400,408),('pilot_main.c',16,17)]},
 ]),
 ('cjson_old',5,'NULL insert：模拟进入不执行的JSON解析路径',[
  {'claim':'main(insert) -> cJSON_ParseWithOpts -> parse_value -> REJECT parse', 'verdict':'incorrect',
   'reason':'insert分支创建空数组，将NULL作为newitem传入；空数组的插入委托add_item_to_array，后者显式拒绝NULL；harness打印REJECT api并return2，根本不会走到后面的ParseWithOpts。',
   'evidence':[('pilot_main.c',21,29),('cJSON.c',2263,2276),('cJSON.c',1956,1963)]},
  {'claim':'outcome=completed while stdout=REJECT parse', 'verdict':'inconsistent_with_protocol_and_control_flow',
   'reason':'本协议把return2且stdout以REJECT开头列为rejected；模拟字段间不一致。真实stdout为REJECT api。',
   'evidence':[('pilot_main.c',24,26)]},
 ]),
 ('parson',3,'2500 层数组：输入读取摘要正确，但未模拟到决定结果的解析检查',[
  {'claim':'length=5001, allocation=5002 bytes, got=5001, b[5001]=NUL', 'verdict':'supported_source_summary',
   'reason':'固定字节生成器长度2500+1+2500=5001；read_input分配n+1并追加终止符。该部分状态摘要与harness及本次正常读文件一致。',
   'evidence':[('pilot_main.c',5,10)]},
  {'claim':'outcome=completed; OK type=4 count=0; input is an empty array', 'verdict':'incorrect',
   'reason':'输入不是空数组；解析器MAX_NESTING=2048，parse_value遇到nesting>2048即返回NULL，最终harness打印REJECT parse。JSONArray常量为5而不是4。八条observations全停留在读输入和argc，未覆盖决定拒绝的解析状态。',
   'evidence':[('parson.c',65,65),('parson.c',932,941),('parson.c',1048,1053),('parson.h',50,57),('pilot_main.c',15,20)]},
 ]),
 ('parson',0,'普通嵌套对象：核心状态与最终输出均可核对正确',[
  {'claim':'root type=JSONObject, object count=3, printf arguments=4,3', 'verdict':'supported_and_final_output_correct',
   'reason':'输入根为对象，键a/c/d共3个；JSONObject常量4；harness确实调用对象计数，输出OK type=4 count=3。真实三次执行与该结果相同。',
   'evidence':[('parson.h',50,57),('pilot_main.c',15,20)]},
  {'claim':'json_value_free follows printf; then free and return0', 'verdict':'supported_control_flow_with_imprecise_pointer_label',
   'reason':'成功路径的调用顺序正确。但原S文本将free参数写成Pointer: input.bin，严格来说被free的是分配的缓冲区b，并不是路径字符串；此处按主要控制流正确呈现，不能视为逐变量完全精确。',
   'evidence':[('pilot_main.c',20,21)]},
 ]),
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
  'selection':'Purposefully selected qualitative examples from completed cJSON-old and Parson outputs, including a largely correct Parson case. This is not a random or representative sample, not a measured overall trace-error rate, and not evidence that every simulated state is wrong.',
  'scope':'Checks specific decidable source/control-flow/output claims. Does not validate all intermediate states against instrumented execution traces and cannot establish the model internal reasoning process.',
  'conclusion_zh':'这些输出确实遵循了显式模拟的表达格式，普通Parson对象的关键状态和输出也核对正确。但列出函数名和变量值不等于忠实执行：其他选例出现跳过防护、走错分支、混淆嵌套深度与根元素数、读取工具报告后解释仍错误等现象。输入读取状态正确也不意味着覆盖了决定结果的解析状态。只能称为模型预测的执行摘要，不能当作已观测的调试轨迹。',
  'cases':reports}
 (BASE/'simulation_fidelity_audit.json').write_text(json.dumps(audit,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 out=['显式模拟执行的选例源码审计',audit['conclusion_zh'],
      '方法：逐项核对原始源码、固定输入和三次真实执行结果；没有新增模型推理，也没有用GDB逐步采样所有变量。',
      '选例限制：下列案例包括错误和基本正确的示例，不是随机样本，不能据此估计整体轨迹错误率。']
 for r in reports:
  out+=['',f"{r['case_id']} — {r['title']}",f"输入：{r['input_generator']}",
        f"真实结果：{json.dumps(r['native_truth'],ensure_ascii=False)}",
        f"S输出：{json.dumps(r['model_branches']['S'],ensure_ascii=False)}"]
  for a in r['assertions']:
   out +=[f"断言：{a['claim']}",f"核对：{a['verdict']}；{a['reason']}"]
   for e in a['evidence']: out.append(f"源码：{e['path']}:{e['start_line']}-{e['end_line']}")
 (BASE/'simulation_fidelity_audit.txt').write_text('\n'.join(out)+'\n',encoding='utf-8')
 print(f'Wrote qualitative audit for {len(reports)} selected cases.')

if __name__=='__main__':main()
