"""Build a concise Chinese midpoint brief from completed measured artifacts only.

No models, benchmark programs or training are run here. Missing stages produce
progress JSON and no final brief. The main 1100-view cohort, cold-cost controls
and declaration sensitivity controls remain separate throughout.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import base64
import hashlib
import html
import json
import os

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results/static_utility_main_2026_11_07'
OUTPUT = ROOT/'output/reports'
STEM = 'static_utility_midpoint_2026_11_07'
FIGURES = ROOT/'output/figures/static_utility_main_2026_11_07'
SUITES = ('primevul', 'juliet')
NAMES = {'primevul': 'PrimeVul 真实项目函数提取片段', 'juliet': 'Juliet 完整受控入口路径'}
REQUIRED = {
    'main': BASE/'analysis/summary.json',
    'controllers': BASE/'controllers/summary.json',
    'hidden': BASE/'hidden_states/extraction_manifest.json',
    'cold': BASE/'cost_control/summary.json',
    'declaration': BASE/'declaration_model_control/summary.json',
}


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pct(value):
    return 'N/A' if value is None else f'{100*value:.1f}%'


def decimal(value, places=2):
    return 'N/A' if value is None else f'{value:.{places}f}'


def interval(value):
    return 'N/A' if value is None else f'[{100*value[0]:+.1f}, {100*value[1]:+.1f}] 个百分点'


def readiness():
    data, states = {}, {}
    for key, path in REQUIRED.items():
        if not path.exists():
            states[key] = {'ready': False, 'reason': 'missing', 'path': str(path)}
            continue
        try:
            value = load(path)
        except (OSError, ValueError) as error:
            states[key] = {'ready': False, 'reason': 'not_yet_readable', 'error': str(error)}
            continue
        ready = bool(value.get('calibration_complete')) if key == 'cold' else bool(value.get('complete'))
        if key == 'main':
            ready = ready and value.get('integrity', {}).get('all_pass') is True
            ready = ready and all(value.get('suites', {}).get(s, {}).get('n_evaluated') == n
                                  for s, n in (('primevul', 600), ('juliet', 500)))
        elif key == 'controllers':
            ready = ready and all(value.get('suites', {}).get(s, {}).get('n') == n
                                  for s, n in (('primevul', 600), ('juliet', 500)))
        elif key == 'hidden':
            ready = ready and value.get('n') == 1100
        elif key == 'cold':
            ready = ready and value.get('n_complete') == value.get('n_selected') == 100
            ready = ready and all(value.get('suites', {}).get(s, {}).get('complete_n') == 50 for s in SUITES)
            ready = ready and all(value['suites'][s].get('all_complete_A_and_D_zero_source_cache') is True
                                  and value['suites'][s].get('all_complete_B_reused_A') is True for s in SUITES)
        elif key == 'declaration':
            ready = ready and value.get('n_inputs') == 40 and value.get('n_base_units') == 20
        states[key] = {'ready': ready, 'path': str(path), 'sha256': sha(path)}
        data[key] = value
    return all(v['ready'] for v in states.values()), states, data


def table(heads, values):
    return ('<div class="scroll"><table><thead><tr>'
            + ''.join('<th>'+html.escape(str(v))+'</th>' for v in heads)
            + '</tr></thead><tbody>'
            + ''.join('<tr>'+''.join('<td>'+html.escape(str(v))+'</td>' for v in row)+'</tr>' for row in values)
            + '</tbody></table></div>')


def relative(path):
    return os.path.relpath(path, OUTPUT).replace('\\', '/')


def link(path, label):
    return '<a href="'+html.escape(relative(path), quote=True)+'">'+html.escape(label)+'</a>'


def comparison(main_suite, controller_suite):
    policies = controller_suite['policies']
    n = controller_suite['n']
    coverage = controller_suite['trained_outer_test_coverage']
    binary, tri = policies['Binary_LUE'], policies['Three_class']
    ci = controller_suite['uncertainty']['comparisons']['Three_class minus Binary_LUE']
    delta = 100*(tri['accuracy']-binary['accuracy'])
    complete_heads = coverage['Binary_LUE'] == n and coverage['Three_class'] == n
    if not complete_heads:
        claim = (f'二分类／三分类已训练头分别覆盖 {coverage["Binary_LUE"]}/{n}、{coverage["Three_class"]}/{n} 个留出实例；'
                 '其余按预先规则退回 A。当前不能把含回退的整行成绩称为完整训练出的三分类策略优势。')
    else:
        lo, hi = ci['paired_group_bootstrap_95_percentile_interval']
        if lo > 0:
            claim = '这批留出数据上三分类的标签一致率高于二分类；仍需未使用测试集确认。'
        elif hi < 0:
            claim = '这批留出数据上三分类的标签一致率低于二分类，本轮未达到改进目标。'
        else:
            claim = '差值区间包含 0，本轮尚未证明三分类稳定优于二分类。'
        claim += f'按标签计算的一致率差为 {delta:+.1f} 个百分点，探索性分组 95% 区间 {interval(ci["paired_group_bootstrap_95_percentile_interval"])}。'
        tri_fnr, binary_fnr = tri['FNR_strict_invalid_as_error'], binary['FNR_strict_invalid_as_error']
        if tri_fnr is not None and binary_fnr is not None:
            claim += ('三分类的标签漏报率上升，不能仅凭一致率称安全判断更好。' if tri_fnr > binary_fnr
                      else '本轮三分类的标签漏报率未高于二分类；这不等于已验证真实安全收益。')
    effect = main_suite['A_to_review']['B']
    extra = main_suite['extra_review_control_secondary']
    tool = main_suite['tool_full_frozen_population']['full_population_metrics']
    finding = (f'工具后复核相对初判，按原数据集标签计算：标签纠错 {effect["help"]} 例、标签致错 {effect["harm"]} 例、'
               f'有效配对中标签符合状态不变 {effect["neutral"]} 例。其中 {extra["B_unique_correction_A_and_C_wrong_valid"]} 例是 A/C 不符标签而 B 符合。'
               '这不证明工具找到了目标漏洞；空报告导致更多 false 回答也可能增加部分标签符合数。')
    if effect['invalid_pair']:
        finding += f'另有 {effect["invalid_pair"]} 个 A/B 配对无效，未强行标成效用类别。'
    return {'training_claim': claim, 'effect_finding': finding,
            'difference_pp': delta, 'interval': ci['paired_group_bootstrap_95_percentile_interval'],
            'both_utility_heads_fully_trained': complete_heads, 'tool_invalid': tool['invalid']}


def policy_rows(item):
    names = [('Never_A', 'A 直接分析'), ('Review_C', 'C 普通复核'), ('Always_B', 'B 工具后复核'),
             ('ScanFirst_D', 'D 直接代码＋报告'), ('Tool_only', '工具单独筛查'),
             ('Binary_LUE', '二分类标签效用'), ('Three_class', '三分类标签效用')]
    values = []
    for key, label in names:
        m = item['policies'][key]
        coverage = f'{item["trained_outer_test_coverage"][key]}/{item["n"]}' if key in ('Binary_LUE', 'Three_class') else '固定对照'
        if key in ('Binary_LUE', 'Three_class') and item['trained_outer_test_coverage'][key] < item['n']:
            label += '（含回退）'
        values.append([label, f'{m["correct"]}/{m["n"]} · {pct(m["accuracy"])}',
                       pct(m['FNR_strict_invalid_as_error']), pct(m['FPR_strict_invalid_as_error']),
                       pct(m['call_rate']), f'{m["pair_both_correct"]}/{m["paired_n"]}', coverage])
    return values


def posthoc_guards():
    """Optional, explicitly exploratory rule controls; never a readiness gate."""
    path = BASE/'post_call_guard_diagnostics/summary.json'
    if not path.exists():
        return None
    try:
        value = load(path)
    except (OSError, ValueError):
        return {'valid': False, 'path': path, 'warning': '附件尚不可读，未纳入主摘要；主表不受影响。'}
    if not value.get('complete'):
        return None
    if not value.get('registered_after_main_baseline_inspection') or value.get('confirmatory') is not False:
        return {'valid': False, 'path': path, 'warning': '附件缺少明确 posthoc／非确认性状态，未纳入主摘要。'}
    for suite in SUITES:
        manifest = BASE/('manifest_'+suite+'.json')
        if value['source_hashes']['manifest_'+suite] != sha(manifest):
            return {'valid': False, 'path': path, 'warning': '附件来源清单不匹配，未纳入主摘要：'+suite}
        for rule in ('G1', 'G2', 'G3'):
            if value['suites'][suite]['policies'][rule]['static_tool_call_rate'] != 1:
                return {'valid': False, 'path': path, 'warning': '附件扫描率与全扫描规则不一致，未纳入主摘要。'}
    rows = []
    for suite in SUITES:
        for rule in ('G1', 'G2', 'G3'):
            p = value['suites'][suite]['policies'][rule]
            m = p['metrics']
            rows.append([suite+'/'+rule, f'{m["correct"]}/{m["n"]} · {pct(m["accuracy"])}',
                         str(m['FN']), str(m['FP']), pct(p['static_tool_call_rate']),
                         pct(p['report_presentation_rate']), pct(p['second_model_review_rate'])])
    note = ('看过主基线后追加的 posthoc、假设生成诊断，不是预注册的确认性结果；三条全部并列，不按本批成绩选最优。'
            'G1：扫描失败保留 A，有效才用 B；G2：仅有效且目标代码范围有合格告警才用 B，否则 A；'
            'G3：先扫描，有有效告警就一次性用 D，否则一次性用 A。规则不读标签、真实 CWE、模型得分或分类器输出。'
            '三条都扫描 100% 的实例，低报告呈现率不等于低工具调用率；“有告警”也不证明命中数据集对应漏洞。'
            '这是对已有响应的离线重放，不能据与弱融合 B 的比较断言预调用预测器必要，仍需保留数据确认。')
    return {'valid': True, 'path': path, 'sha256': sha(path), 'rows': rows, 'note': note}


def build(data, states):
    main, controllers, cold, declaration = (data[k] for k in ('main', 'controllers', 'cold', 'declaration'))
    for suite in SUITES:
        for main_key, controller_key in (('A', 'Never_A'), ('B', 'Always_B'), ('C', 'Review_C'),
                                         ('D', 'ScanFirst_D'), ('tool', 'Tool_only')):
            left = main['suites'][suite]['policies'][main_key]
            right = controllers['suites'][suite]['policies'][controller_key]
            if any(left[key] != right[key] for key in ('n', 'correct', 'TP', 'TN', 'FP', 'FN', 'invalid')):
                raise RuntimeError('Main and controller fixed baselines disagree: '+suite+'/'+main_key)
    findings = {s: comparison(main['suites'][s], controllers['suites'][s]) for s in SUITES}
    prime = main['suites']['primevul']['dataset']
    juliet = main['suites']['juliet']['dataset']
    line = prime['official_extracted_snippet_lines']
    title = '静态安全工具何时值得调用？期中实验进展'
    lead = '本轮研究静态漏洞标签分析：模型能否在看到 Cppcheck 静态报告之前，预测反馈会让判断更符合数据集标签、偏离标签还是不变，再自主决定是否调用？'
    paras = [lead,
             '本轮限定 Qwen2.5-Coder-7B-Instruct Q4_K_M 与 Cppcheck 2.14.0 exhaustive，已完成两层固定数据的四条件实验、隐藏态提取与分组留出验证。下面是标签一致性成绩，不是对完整项目安全性的证明。',
             '这是原三分类报告效用预测主线，不是“直接推理／模拟／真实动态验证”三行动实验。旧 36 例动态 pilot 独立保存，未计入这里的样本、训练、成本或效果；本轮没有设置显式模拟执行条件，也没有运行基准程序、GDB 或 sanitizer。']
    text = [title, '', *paras]
    body = ['<h1>'+html.escape(title)+'</h1>', *['<p>'+html.escape(p)+'</p>' for p in paras]]
    observed = []
    for suite in SUITES:
        metrics_ = main['suites'][suite]['policies']
        a, b = metrics_['A'], metrics_['B']
        observed.append(f'{suite}：A→B 标签一致率 {pct(a["accuracy_strict"])}→{pct(b["accuracy_strict"])}，'
                        f'但按标签计的漏报 {a["FN"]}→{b["FN"]}，误报 {a["FP"]}→{b["FP"]}。')
    pmetrics = main['suites']['primevul']['policies']
    pair_note = ('对修复配对标签的区分也很弱：PrimeVul 的 A/B/D 分别只有 '
                 f'{pmetrics["A"]["pairs"]["both_correct"]}/300、{pmetrics["B"]["pairs"]["both_correct"]}/300、'
                 f'{pmetrics["D"]["pairs"]["both_correct"]}/300 组配对两侧都对。'
                 '所以接近 50% 的标签一致率不能解释成可靠漏洞检测。')
    primary_claims = []
    phead, jhead = controllers['suites']['primevul'], controllers['suites']['juliet']
    if findings['primevul']['both_utility_heads_fully_trained']:
        pt, pb = phead['policies']['Three_class'], phead['policies']['Binary_LUE']
        pinterval = findings['primevul']['interval']
        primary_claims.append(f'真实片段层：三分类 {pt["correct"]}/{pt["n"]}，二分类 {pb["correct"]}/{pb["n"]}。'
                              + ('真实层未支持三分类稳定改进。' if pinterval[0] <= 0 <= pinterval[1]
                                 else '仅据这一固定配置的分组结果，仍需保留测试集确认。'))
    else:
        primary_claims.append('真实片段层的训练覆盖不足，不能据回退行判断三分类相对二分类的算法胜负。')
    if findings['juliet']['both_utility_heads_fully_trained']:
        jt, jb, ja = (jhead['policies'][k] for k in ('Three_class', 'Binary_LUE', 'Never_A'))
        primary_claims.append(f'Juliet：三分类 {jt["correct"]}/{jt["n"]}，比二分类高 {100*(jt["accuracy"]-jb["accuracy"]):+.1f} 个百分点，'
                              f'但相对直接分析 A 的 {ja["correct"]}/{ja["n"]} 仅 {100*(jt["accuracy"]-ja["accuracy"]):+.1f} 个百分点。'
                              '不能只挑较弱二分类作参照就报告总体成功；这里也只有五类 CWE。')
    else:
        primary_claims.append('Juliet 的训练覆盖不足，按预设回退计分，不把回退称为学到的改进。')
    primary_claims.append(f'三分类的离线调用率：Juliet {pct(jhead["policies"]["Three_class"]["call_rate"])}、'
                          f'PrimeVul {pct(phead["policies"]["Three_class"]["call_rate"])}；采集时已运行所有分支，这不是已经在线省下的调用。')
    oracle_note = ('事后 oracle 知道真实标签后挑答案，不代表选择规律能被提前学会；'
                   '在“始终报有漏洞”和“始终报安全”两个常量之间，知道答案的 oracle 也能达到 100%。'
                   '本项目只把隔离留出预测及其按标签计算的漏报变化作为标签任务的学习效果证据。')
    body.append('<div class="notice"><strong>首要结论：真实层未支持稳定改进；受控层的小增量依赖比较对象</strong>'
                +''.join('<p>'+html.escape(p)+'</p>' for p in primary_claims)+'</div>')
    body.append('<p><strong>总体标签一致率还掩盖了漏报变化。</strong> '+html.escape(' '.join(observed))+'</p>')
    text += ['', '首要结论', *primary_claims, '', '总体标签一致率掩盖了标签漏报变化', *observed, pair_note, oracle_note, '']
    text.append('数据与方法')
    facts = [
        ('600 真实片段', f'300 漏洞／修复配对，{prime["n_evaluation_groups"]} 个仓库／CVE连通评估组，{len(prime["cwe_counts"])} 种 CWE。'
         f'官方提取片段 {int(line["min"])}–{int(line["max"]):,} 行，中位 {int(line["median"])} 行。'),
        ('500 受控视图', f'250 配对、{juliet["families"]} 个家族、5 种 CWE；{juliet["n_multifile_case_views"]} 个多文件视图。'
         f'目标 case 中位 {int(juliet["case_lines"]["median"])} 行，未把公共支持库算进复杂度。'),
        ('4,400 主分支', 'A 初判；B 从 A 读取真实报告后复核；C 从 A 普通复核；D 独立代码＋报告作答。B/C 独立分叉，D 不看 A。'),
    ]
    body.append('<div class="cards">'+''.join('<div><strong>'+html.escape(h)+'</strong><p>'+html.escape(p)+'</p></div>' for h, p in facts)+'</div>')
    for h, p in facts:
        text.append(h+'：'+p)
    method = ('模型为 Qwen2.5-Coder-7B-Instruct Q4_K_M，llama.cpp b11756，RTX 4080 Laptop 12GB；工具为 Cppcheck 2.14.0 exhaustive。'
              '预测器只读同一模型在 A 最后输入 token 的 3,584 维 final-RMSNorm 状态。二分类和三分类使用匹配的标准化、PCA 与逻辑回归；这不是原论文 MLP 的逐参数复现。'
              '“三分类”指标签纠错／标签致错／不变三种反馈结果，实际只在保留 A 或采用 B 之间选择；C/D 是采集对照。'
              '三分类在 P(标签纠错)−P(标签致错)>0 时调用，不设调用配额；这些概率不自动等于真实安全收益。')
    body.append('<p class="small">'+html.escape(method)+'</p>')
    text += [method, '', '主要结果']
    body.append('<h2>主要结果</h2>')
    for suite in SUITES:
        item, f = controllers['suites'][suite], findings[suite]
        heading = NAMES[suite]
        body += ['<h3>'+heading+'</h3>', '<p>'+html.escape(f['effect_finding'])+'</p>']
        heads = ['方式', '严格标签符合／总数', '标签漏报率', '标签误报率', '工具调用率', '配对标签双对', '已训练头覆盖']
        rows = policy_rows(item)
        body += [table(heads, rows), '<p class="takeaway">'+html.escape(f['training_claim'])+'</p>']
        text += [heading, f['effect_finding'], '\t'.join(heads), *['\t'.join(row) for row in rows], f['training_claim'], '']
        probe = item['policies']['Direct_label_probe']
        probe_note = (f'同隐藏态的直接标签探针（诊断）为 {probe["correct"]}/{probe["n"]}，'
                      f'标签一致率 {pct(probe["accuracy"])}；它直接预测漏洞标签，不选择工具，也不生成安全论证。'
                      '这个对照用于检查增加监督分类本身是否已经解释部分表现，不能把所有增量都归给调用策略。')
        body.append('<p class="small">'+html.escape(probe_note)+'</p>')
        text.append(probe_note)
    metric_note = ('两层数据正负各半，始终猜同一标签也能有 50% 标签一致率，但配对标签双对为 0。'
                   '所有 H/help、harm、FN/FP 都按原数据集标签定义，不能直接等同真实安全纠错、漏检或工具误报。'
                   '表中无效输出／分析按错计；标签漏报／误报采用保守 invalid-as-error 口径，无效不是已观测到的安全结论。'
                   '训练头覆盖不足时按预先门槛回退到 A；不能把回退称为学会了调用策略。调用比例是留出结果上的离线重放，采集阶段实际已跑全部分支。')
    body.append('<p class="small">'+html.escape(metric_note)+'</p>')
    body.append('<p class="small">'+html.escape(pair_note)+'</p>')
    body.append('<p class="small">'+html.escape(oracle_note)+'</p>')
    text += [metric_note]
    guards = posthoc_guards()
    if guards and guards['valid']:
        gheads = ['后调用规则', '标签一致／总数', '标签 FN', '标签 FP', '扫描率', '报告呈现率', '二轮复核率']
        body.append('<details><summary>次要诊断：三条固定后调用规则（posthoc，均扫描 100%）</summary><p class="small">'
                    +html.escape(guards['note'])+'</p>'+table(gheads, guards['rows'])+'</details>')
        text += ['次要诊断：固定后调用规则（posthoc，非确认性）', guards['note'],
                 '\t'.join(gheads), *['\t'.join(row) for row in guards['rows']], '']
    elif guards:
        body.append('<p class="small">'+html.escape(guards['warning'])+'</p>')
        text.append(guards['warning'])
    text += ['', '成本：分清实测条件与离线组成']
    cost_values = []
    for suite in SUITES:
        measured = cold['suites'][suite]['successful_case_request_seconds']
        item = controllers['suites'][suite]
        cost_values.append([suite, decimal(measured['AB_seconds']['mean']), decimal(measured['D_seconds']['mean']),
                            decimal(item['feature_acquisition_seconds']['mean']),
                            decimal(item['costs']['Three_class']['request_plus_execution_seconds']['mean'])+'／'+
                            decimal(item['costs']['Three_class']['deployment_necessary_composition_seconds']['mean'])])
    cost_heads = ['数据层', '冷 A→暖 B／秒', '冷 D／秒', '额外状态提取／秒', '三分类暖组成：全状态／必要']
    body += ['<h2>成本边界</h2>', table(cost_heads, cost_values)]
    cost_note = ('前两列是独立单槽服务各 50 例、源 KV 冷缓存的实际样本均值，模型权重和进程已加载；B 可合法复用本轮 A。'
                 '最后一列是暖缓存并发请求组成：先完整计入全部单独状态 forward，再列已知常量回退可禁用头时的必要组成；训练头始终计额外 forward。'
                 '它不能与冷条件直接横比，也不是实测在线路由或完整端到端节省。'
                 '静态扫描、模型加载、日志、训练和环境准备另列在完整报告；固定 A/B/C/D 基线不收预测器状态提取费用。')
    if not cold.get('cost_observation_complete', False) or not controllers.get('research_acquisition_cost', {}).get('all_hidden_state_costs_complete', False):
        cost_note += '部分失败尝试的成本尚不完整，因此不能宣称完整费用节省。'
    body.append('<p class="small">'+html.escape(cost_note)+'</p>')
    text += ['\t'.join(cost_heads), *['\t'.join(row) for row in cost_values], cost_note]
    main_wall = main['model_invocations']['recorded_invocation_wall_seconds_sum']
    budget = (f'主采集调用记录的墙钟时间合计约 {main_wall/60:.1f} 分钟；并发请求秒数不能相加当 GPU 小时。'
              '付费模型 API／租卡支出为 $0，使用本机 GPU，不计电费与设备折旧。')
    body.append('<p>'+html.escape(budget)+'</p>')
    text += [budget, '', '已查清的材料边界']
    audit_path = BASE/'realworld_pair_audit/audit_summary.json'
    audit = load(audit_path)
    source = audit['source_provenance']
    boundary = (f'PrimeVul 使用官方训练划分的提取片段，未进入 official validation/test 模型实验。上游盲审核对了 {source["verified_pairs"]} 组配对、'
                f'{source["comment_and_whitespace_independent_token_matches"]} 个片段，均与固定上游代码 token 匹配；其中 {source["pairs_with_omitted_declaration_prefix"]} 组省略了独立声明前缀。'
                '所以“没有被我们缩短”不等于“完整可编译函数／项目”。原输入和标签保留，未为得到好结果换样本。')
    body += ['<h2>材料边界与独立控制</h2>', '<p>'+html.escape(boundary)+'</p>']
    text.append(boundary)
    semantic_boundary = ('定性复核进一步区分了标签效用与真实安全价值：pngquant 的一个“标签纠错”引用了未初始化变量告警，'
                         '但对应补丁修的是乘法溢出，尚不能说工具定位了目标漏洞；GEGL 的一个“标签致错”涉及修复片段中另一项真实 UB 风险，'
                         '不能直接称为真实误报。另有分析失败后的 false 回答，其解释仍称“无法判断”、置信度很低。'
                         '当前 schema 强制二元输出，所以布尔 false 也可能压缩了未知，并不一律表示模型确认安全。'
                         '本轮保留原始标签与所有计分，不把这些例子擅自重标。')
    body.append('<p>标签效用不等于真实安全价值：告警可能指向另一个问题，布尔 false 也可能压缩“未知”。原标签和计分均未改。</p>')
    body.append('<details><summary>已实证的语义边界：目标归因与强制二元输出</summary><p>'+html.escape(semantic_boundary)+'</p></details>')
    text.append(semantic_boundary)
    tool_control = load(BASE/'realworld_pair_audit/declaration_control/summary.json')
    declaration_note = (f'另做 {declaration["n_inputs"]} 个输入的声明敏感性对照：同一 20 个官方片段各保留原版和按真实上游补前缀版，'
                        '原函数体不改，也不补造头文件。它不进入主训练或主标签一致率。仅补声明有时恢复解析，有时引入仍缺定义的真实宏；'
                        f'工具对照中有 {tool_control["status_changes"]} 个状态变化，忽略机械行号平移后的合格告警签名变化为 {tool_control["finding_changes_ignoring_location_shift"]}。')
    body.append('<details><summary>声明完整性控制：原函数体保持不变</summary><p>'+html.escape(declaration_note)+'</p></details>')
    text.append(declaration_note)
    original = declaration['variants']['original']
    restored = declaration['variants']['declaration_restored']
    drows = [[b, f'{original["branches"][b]["correct"]}/{original["n"]}',
              f'{restored["branches"][b]["correct"]}/{restored["n"]}',
              f'{declaration["same_input_negative_control"][b]["identical_valid_verdict"]}/{declaration["same_input_negative_control"][b]["n_pairs"]}']
             for b in ('A', 'B', 'C', 'D')]
    dheads = ['声明对照分支', '原片段标签符合数', '补前缀后标签符合数', '未改输入的重复判定一致']
    body.append('<details><summary>声明敏感性与重复阴性对照（只作小型方法控制）</summary>'+table(dheads, drows)+'</details>')
    text += ['\t'.join(dheads), *['\t'.join(row) for row in drows],
             '这些是预选十组配对的定性／方法学控制，不能估计整个数据集标签正确率；未变输入的抖动也不能归因于恢复声明。']
    next_step = '下一步：核查告警是否指向数据集对应的目标漏洞，保持原标签与冻结方法，再用保留的 official validation/test 做独立确认。'
    body += ['<p class="next">'+html.escape(next_step)+'</p>']
    text += ['', next_step, '', '材料入口']
    files = [
        (BASE/'analysis/report_zh.html', '全量固定策略与工具结果'),
        (BASE/'controllers/report_zh.html', '控制器逐折验证、门槛与成本'),
        (BASE/'controllers/independent_audit/report_zh.txt', '控制器独立复核'),
        (BASE/'analysis/per_case.csv', '主实验逐例 CSV'),
        (BASE/'controllers/per_view.csv', '留出策略预测 CSV'),
        (BASE/'cost_control/summary.json', '独立冷源缓存校准'),
        (BASE/'realworld_pair_audit/report_zh.txt', '十组上游源码盲审'),
        (BASE/'error_case_audit/report_zh.txt', '标签纠错／致错案例归因复核'),
        (BASE/'post_call_guard_diagnostics/report_zh.html', '三条固定后调用规则（posthoc）'),
        (BASE/'declaration_model_control/report_zh.txt', '声明敏感性模型结果'),
        (BASE/'source_scope_amendment.json', '材料范围澄清与原冻结措辞'),
    ]
    files = [(path, label) for path, label in files if path.exists()]
    body.append('<nav>'+ ' · '.join(link(p, label) for p, label in files)+'</nav>')
    text += [label+'：'+str(path) for path, label in files]
    for name, caption in [('dataset_characteristics', '数据规模与真实长度分布'),
                          ('measured_baselines', '全量固定策略比较'),
                          ('heldout_utility_policies', '留出策略比较（斜线含门槛回退）')]:
        path = FIGURES/(name+'.png')
        if path.exists():
            src = 'data:image/png;base64,'+base64.b64encode(path.read_bytes()).decode()
            body.append('<details class="figure"><summary>'+caption+'</summary><img alt="'+caption+'" src="'+src+'"></details>')
    body.append('<footer>所有数字由已完成的真实结果 JSON 构建；软件自测与预测数字不参与本页。单次 greedy、量化模型、公共代码预训练污染与标签／上下文噪声限制外推。Juliet 仅五种 CWE，相关区间不能证明对新机制普遍有效。</footer>')
    text += ['', '所有数字来自完成的真实结果；软件自测和预测值不参与本页。单次greedy、量化模型、公共代码预训练污染与标签/上下文噪声限制外推。']
    style = ('body{max-width:1240px;margin:30px auto;padding:0 24px;color:#172b42;background:#fafbfd;font:15px/1.65 system-ui,"Microsoft YaHei",sans-serif}'
             'h1{font-size:30px;line-height:1.3;margin:0 0 18px}h2{font-size:21px;margin:28px 0 12px}h3{font-size:17px;margin:24px 0 8px}'
             '.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}.cards>div{padding:14px 16px;background:#edf3f8;border:1px solid #dbe6ef;border-radius:8px}.cards strong{font-size:20px}.cards p{font-size:13px;margin:7px 0 0}'
             '.scroll{overflow:auto;border:1px solid #dce5ee;border-radius:7px;background:white}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px 9px;border-bottom:1px solid #e2e8ef;text-align:left;vertical-align:top}th{white-space:nowrap;background:#edf3f8}tr:last-child td{border-bottom:0}'
             '.small,footer{font-size:12px;color:#52657a}.notice{padding:13px 16px;border-left:4px solid #b76d32;background:#fff6e9;margin:16px 0}.notice p{margin:7px 0}.takeaway{border-left:3px solid #cc8a43;padding:8px 12px;background:#fff8ec}.next{font-weight:600;padding:12px 15px;background:#eaf5ee;border-radius:6px}'
             'nav{font-size:13px;margin:20px 0}a{color:#245c87}details{margin:14px 0}.figure img{width:100%;height:auto;margin-top:10px}footer{margin:20px 0 30px}'
             '@media(max-width:750px){.cards{grid-template-columns:1fr}}@media print{body{margin:0;background:white;font-size:11px}details{display:none}.cards{break-inside:avoid}h2,h3{break-after:avoid}table{font-size:10px}}')
    page = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+title+'</title><style>'+style+'</style></head><body>'+''.join(body)+'</body></html>'
    talk = [
        '两分钟分享稿（数字来自本轮完成结果）', '',
        '这轮是静态主线，不是动态模拟实验。我研究模型什么时候值得调用Cppcheck：按标签记录报告纠错、致错或不变三种结果，预测是否调用；三分类不是三种行动。',
        '这轮固定1100例：600个PrimeVul真实项目函数片段、500个Juliet受控视图，其中300个跨文件。真实片段中位165行，最长2929行。官方片段不等于完整项目，部分缺声明前缀，已另做上游还原控制。',
        '每例都跑了初判、普通复核、工具后复核，以及独立代码加报告四种条件，用来区分真实证据和单纯再想一遍。',
    ]
    for suite in SUITES:
        m = main['suites'][suite]
        c = controllers['suites'][suite]
        if findings[suite]['both_utility_heads_fully_trained']:
            result = (f'三分类留出标签一致率 {pct(c["policies"]["Three_class"]["accuracy"])}，'
                      f'二分类 {pct(c["policies"]["Binary_LUE"]["accuracy"])}；分组区间和标签漏报变化见表。')
        else:
            result = (f'三分类已训练头覆盖 {c["trained_outer_test_coverage"]["Three_class"]}/{c["n"]}，'
                      '其余按预设回退，不能把这行称作完整训练成果。')
        talk.append(f'{suite} 初判符合标签 {m["policies"]["A"]["correct"]}/{m["n_evaluated"]}，'
                    f'工具后复核 {m["policies"]["B"]["correct"]}/{m["n_evaluated"]}。'+result)
    talk += ['预测器只用调用前的同模型内部状态，按CWE或仓库关联组留出；调用比例自主决定。',
             '这些是标签任务成绩。无关警告也可能造成标签纠错，修复版也可能有另一项风险；false还可能表示强制二元输出下的未知，因此不能直接当真实安全收益。',
             '冷源缓存成本单独校准，额外状态提取也计费。目前是离线留出重放，不能称为已实现的在线调用节省。', next_step]
    projection = {'created_utc': datetime.now(timezone.utc).isoformat(), 'complete': True,
                  'sources': states, 'findings': findings, 'policy_tables': {s: policy_rows(controllers['suites'][s]) for s in SUITES},
                  'cost_table': cost_values,
                  'posthoc_guard_diagnostics': ({'path': str(guards['path']), 'sha256': guards['sha256'],
                                                 'confirmatory': False, 'rows': guards['rows']}
                                                if guards and guards['valid'] else
                                                {'included': False, 'warning': guards['warning']} if guards else None),
                  'scope': 'Concise projection of completed measured artifacts; no software-test scores.'}
    return page, '\n'.join(text)+'\n', '\n\n'.join(talk)+'\n', projection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    complete, states, data = readiness()
    print(json.dumps({'ready': complete, 'stages': states}, ensure_ascii=False, indent=2))
    if not complete:
        print('INCOMPLETE: no final midpoint brief was created or overwritten.')
        return
    page, text, talk, projection = build(data, states)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for suffix, value in [('.html', page), ('.txt', text), ('_talk_track_zh.txt', talk)]:
        (OUTPUT/(STEM+suffix)).write_text(value, encoding='utf-8', newline='\n')
    (OUTPUT/(STEM+'_data.json')).write_text(json.dumps(projection, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print('MIDPOINT BRIEF COMPLETE:', OUTPUT/(STEM+'.html'))


if __name__ == '__main__':
    main()
