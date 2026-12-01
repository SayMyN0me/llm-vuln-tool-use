# llm-vuln-tool-use

[English](README.md)

这个项目研究一个问题：**代码模型判断一段 C/C++ 程序有没有漏洞时，读一份安全工具的报告能不能让它答得更好？能不能事先知道哪些样本值得去调工具？**

模型是 Qwen2.5-Coder-7B-Instruct（Q4_K_M），用 llama.cpp 在本地提供服务。工具是 Cppcheck（静态分析）和 AddressSanitizer / UndefinedBehaviorSanitizer（真实运行得到的报告）。每个样本都从同一个起点出发，用几种方式各答一遍，这样报告的作用可以逐个样本对比出来：

| 分支 | 模型做什么 |
|---|---|
| **A** | 直接判断代码（初判） |
| **B** | 初判之后读工具报告，再判断一次 |
| **C** | 初判之后只是被要求复核一遍（不给报告） |
| **D** | 先读工具报告，再判断一次 |
| **S** | 初判之后不调工具，改为用文字推演程序的执行 |

C 是关键的对照：没有它，A 到 B 的任何变化都可能被算到报告头上，其实只是"多问了一遍"的效果。

## 结果

所有数字都是相对基准标签的严格准确率：回答"不确定"或格式不合法都算错。标签是平衡的，所以一律答"安全"或一律答"有漏洞"都是 50%。数字出自 [`experiments/results/`](experiments/results) 下保存的记录，每张表都注明了来源文件；`python scripts/verify.py` 会从逐例记录把每张表重新算一遍。

### 真实运行得到的 sanitizer 报告有用，单纯再问一遍没用

500 个 Juliet 入口，分 50 组。来源：`dynamic_vulnerability_2026_11_09` 下的 [`analysis/summary.json`](experiments/results/dynamic_vulnerability_2026_11_09/analysis/summary.json) 和 [`analysis/statistics_summary.json`](experiments/results/dynamic_vulnerability_2026_11_09/analysis/statistics_summary.json)。

![各分支的准确率及 bootstrap 区间](experiments/results/dynamic_vulnerability_2026_11_09/analysis/figures/fixed_flow_accuracy.png)

| 分支 | 准确率 | 工具调用率 |
|---|---|---|
| A 初判 | 45.6% | 0% |
| **B 读 ASan/UBSan 报告后** | **66.4%** | 100% |
| C 普通复核 | 45.6% | 0% |
| D 先读报告 | 48.4% | 100% |
| S 直接用文字推演 | 50.4% | 0% |
| S 按函数层次逐个推演（参考 MGDebugger） | 45.6% | 0% |
| 由模型自己决定要不要报告 | 61.4% | 89.6% |

和同一个样本的 A 相比，报告把 135 个错的答案改对了，把 31 个对的答案改错了，另外 334 个的对错没有变。净提升 20.8 个百分点，95% 区间是 16.2 到 25.2（按 50 个组做 bootstrap，重采样 1,000 次）。如果事后在 A 和 B 之间逐例择优，上限是 72.6%。

更早的一个实验用 5 个小型 C 库的 72 个固定输入，问的是另一个问题（这个输入跑起来会发生什么），方向相同：不给运行报告 44.4%，给了之后 77.8%（[`budget_curves.csv`](experiments/results/dynamic_budget_2026_11_09/analysis/budget_curves.csv)）。

### Cppcheck 的报告改变的是错在哪，不是错多少

500 个 Juliet 视图和 600 个 PrimeVul 函数视图，分开统计。来源：[`static_utility_main_2026_11_07/analysis/report_zh.txt`](experiments/results/static_utility_main_2026_11_07/analysis/report_zh.txt)。

| | Juliet（500） | PrimeVul（600） |
|---|---|---|
| A 初判 | 51.4% | 49.3% |
| B 读 Cppcheck 报告后 | 50.8% | 50.3% |
| C 普通复核 | 51.4% | 48.5% |
| D 先读报告 | 53.8% | 49.5% |
| 只看 Cppcheck | 51.4% | 45.3% |
| 报告改对 / 改错的答案数（B 对比 A） | 204 / 207 | 100 / 94 |

在 Juliet 上，报告改对了 204 个答案，改错了 207 个。模型从"把大多数程序判成有漏洞"（误报率 79.6%，漏报率 17.6%）变成了"把大多数判成安全"（36.0% 和 62.4%），准确率还是停在瞎猜的水平。在这两个基准上，模型、工具以及两者配合，都在 50% 附近。

### 事先预测"这次调用有没有用"，是还没解决的问题

如果能事先挑出有用的调用，A 和事后上限（sanitizer 实验里是 72.6%）之间的差距就能拿到。项目训练了两类在调用之前做决定的预测器；所有的标准化、分类器和阈值都只在训练折上拟合，相关的样本始终放在同一折里。

sanitizer 实验里，预测器看的是调用前就知道的 7 个数（模型自报的置信度、是否答了"不确定"、是否主动要工具，以及 4 个规模量）：

| 预测器 | 最终准确率 | 它发起的调用 |
|---|---|---|
| 二分类（有用 / 没用） | 46.6% | 4.4% |
| 三分类（有用 / 无影响 / 有害） | 61.0% | 87.8% |

两个都没有超过固定规则：二分类几乎不调用，结果贴近 A；三分类几乎总调用，结果低于 B。

调用率差这么多，两者没法直接比，所以又让它们调用同样多的次数：在每个留出的组里，各自调用自己排在最前面的那些样本。对照是每组调用次数相同的随机选择，取 100 次抽取的平均。

| 调用比例 | 二分类 | 三分类 | 随机 |
|---|---|---|---|
| 30% | 53.4% | 53.2% | 51.8% |
| **50%** | **56.8%** | **56.8%** | **56.0%** |
| 80% | 61.6% | 61.4% | 62.2% |

![相同调用预算下的准确率](experiments/results/dynamic_vulnerability_2026_11_09/analysis/figures/matched_call_budget_accuracy.png)

100 次随机抽取里，结果不低于二分类预测器的次数：调用 30% 时 6 次，50% 时 29 次，80% 时 74 次。

静态实验里，预测器读的是模型自己的隐藏状态（A 的提示最后一个 token 处的 3,584 维向量）。来源：[`static_utility_main_2026_11_07/controllers/report_zh.txt`](experiments/results/static_utility_main_2026_11_07/controllers/report_zh.txt)。

| | Juliet | PrimeVul |
|---|---|---|
| A，从不调用 | 51.4% | 49.3% |
| 二分类预测器 | 48.8% | 49.8% |
| 三分类预测器 | 52.2% | 49.7% |

在两个数据集上，每个预测器与"从不调用"之差的置信区间都包含 0。

## 不需要模型和数据就能试的部分

sanitizer 实验导出的预测器是很小的 JSON 文件，使用它的命令只依赖 Python 标准库：

```
python experiments/dynamic_vulnerability_router.py route \
    --model experiments/results/dynamic_vulnerability_2026_11_09/analysis/router_models/three_fold_0.json \
    --features docs/example_features.json
```

它会打印"有用 / 无影响 / 有害"的预测概率，以及决定：`keep_A`（保留初判）或 `acquire_dynamic_evidence`（去取动态报告）。

每个导出的模型都记录了导出脚本的 SHA-256，以及用来核对结果的分析脚本的 SHA-256。两者和本仓库里的文件一致（`exporter_sha256`、`source_analyzer_sha256` 分别对应 `dynamic_vulnerability_router.py` 和 `analyze_dynamic_vulnerability.py`）。

`python scripts/verify.py` 会把不需要模型和数据的检查都跑一遍，只用标准库：

- 所有脚本能编译
- 实验为自己记录的哈希和这里的文件一致（见下一节）
- 上面每张表从逐例记录重新计算，结果相同：静态实验的 1,100 行、它的预测器的逐例决定，以及 sanitizer 实验每个预测器的 500 个逐例决定
- `route` 对 10 个导出预测器都能给出决定

CI 在每次推送时运行它。

## 实验是怎么防止自己骗自己的

脚本的写法保证了结果不会悄悄依赖它不该依赖的东西：

- **输入和提示在调用模型之前就冻结。** 主要实验都有一个 `prepare` 步骤写出样本清单和确切的提示，`run` 步骤只读取它们。
- **每个采集脚本都记录自己的哈希。** 结果文件里带着写出它的脚本的 SHA-256，脚本的副本也保存在结果旁边（`runner_frozen.py`）。先导实验和静态主实验的那份副本，与本仓库里的脚本逐字节相同。
- **分析阶段不调用模型。** `analyze_*` 脚本只读保存下来的回答。预测器的设计在主实验的回答产生之前就写定了（`freeze_static_controller_design.py`）。sanitizer 实验的登记文件就在仓库里：[`controller_preregistration.json`](experiments/results/dynamic_vulnerability_2026_11_09/controller_preregistration.json) 的时间早于第一个模型回答，里面写着分析脚本的 SHA-256，而它正是这里的 `analyze_dynamic_vulnerability.py` 的哈希。
- **审计是单独的程序。** `audit_*` 脚本回到保存的文件上重新核对，不生成也不执行任何东西。
- **模型写出的任何内容都不会被执行**，静态实验也从不运行基准程序。收集 sanitizer 证据的脚本看不到标签。

## 从哪里开始读

| 想了解什么 | 先读 | 接着读 |
|---|---|---|
| Cppcheck 报告如何改变回答 | `static_security_utility_main.py`（四个分支） | `analyze_static_security_utility_main.py`（改对和改错的案例） |
| 真实运行的 sanitizer 报告是否有用 | `dynamic_vulnerability_study.py`（从同一个初判分出带报告和不带报告的复核） | `analyze_dynamic_vulnerability.py`（按独立标签评分） |
| 怎样决定要不要调用工具 | `train_static_utility_controllers.py`（基于隐藏状态的预测器） | `dynamic_vulnerability_router.py`（7 个数的预测器） |

所有脚本都在 [`experiments/`](experiments) 里。它们放在同一个文件夹，是因为每个脚本都按自己所在的位置去找数据。

### 静态实验（Cppcheck）

| 脚本 | 作用 |
|---|---|
| `run_baseline.py`、`run_castle_cppcheck.py` | 只用工具的基线：SecurityEval（Python）上跑 Bandit，CASTLE（C）上跑 Cppcheck |
| `prepare_local_pilot.py`、`run_local_model_pilot.py`、`build_local_pilot_report.py` | 20 个样本的先导实验，把流程从头到尾跑通 |
| `prepare_juliet_extension.py`、`prepare_juliet_complex_experiment.py`、`prepare_realworld_utility.py`、`run_primevul_utility_cppcheck.py` | 冻结 Juliet 入口和 PrimeVul 成对函数，隐藏会泄露标签的信息，运行 Cppcheck |
| `static_security_utility_main.py`、`analyze_static_security_utility_main.py` | 主实验：1,100 个样本上的 A、B、C、D 四个分支，以及分析 |
| `freeze_static_controller_design.py`、`extract_static_utility_hidden_states.py`、`train_static_utility_controllers.py` | 基于隐藏状态的预测器，按组做交叉验证 |
| `static_simulation_budgeted.py`、`analyze_static_simulation_budgeted.py`、`static_utility_cost_control.py` | 相同输出预算下的 S 分支，以及单独的成本校准 |
| `audit_primevul_pairs.py`、`prepare_primevul_declaration_control.py`、`run_static_declaration_control.py`、`analyze_static_guard_rules.py` | 针对 PrimeVul 的核查：上下文缺失，以及补上声明之后回答会不会变 |

### 动态实验（ASan / UBSan）

| 脚本 | 作用 |
|---|---|
| `prepare_dynamic_component_pilot.py`、`dynamic_component_pilot.py`、`analyze_dynamic_component_pilot.py` | 先导实验：cJSON、Parson、TinyExpr、picohttpparser、inih 上的 36 个固定输入 |
| `dynamic_budget_corpus.py`、`dynamic_budget_study.py`、`analyze_dynamic_budget.py`、`audit_dynamic_budget.py` | 同一条线扩到 72 个输入、八种流程 |
| `dynamic_vulnerability_native.py`、`dynamic_vulnerability_study.py` | 500 入口的实验：先收集 sanitizer 证据，再让每个初判分出各个分支 |
| `analyze_dynamic_vulnerability.py`、`audit_dynamic_vulnerability.py`、`dynamic_vulnerability_router.py` | 评分、证据审计、导出的预测器 |
| `dynamic_vulnerability_decomposed.py`、`analyze_dynamic_decomposed.py`、`audit_dynamic_decomposed.py` | 100 个配对入口上的扩展：两阶段结构化推演对比普通复核 |
| `measure_dynamic_vulnerability_sequential.py` | 串行计时对照；没有采到计时样本 |
| `prepare_arvo_dynamic.py`、`arvo_dynamic_model.py` | 面向 ARVO 真实程序的方案；写了草案并做过检查，没有做评测 |

其他文件：`plot_*.py` 画图，`package_*.py` 归档做完的实验，`build_*.py` 生成报告，`*.ps1` 在 Windows 上启动和停止本地模型服务。`prompts.txt` 是提示的第一版草稿，`static_utility_protocol_review.txt` 是对静态实验方法的一份独立审查。

## 运行实验

这个仓库保存的是代码、方案和登记文件、报告，以及计算各张表所用的逐例记录：静态实验里每个样本的标签和各分支的判断，sanitizer 实验里每个预测器的决定及其效果。它不包含重新运行实验所需要的东西：

- 模型权重（Qwen2.5-Coder-7B-Instruct，Q4_K_M GGUF）和 llama.cpp（b11756 版），放在 `experiments/models/` 和 `experiments/tools/` 下
- 基准数据（Juliet、PrimeVul、CASTLE、SecurityEval）和那 5 个 C 库，放在 `experiments/data/` 和 `experiments/vendor/` 下
- Cppcheck 2.14.0；动态实验还需要带 ASan 和 UBSan 的 Linux 或 WSL 编译工具链
- 原始运行的提示、模型的原始回答和 sanitizer 日志

Python 依赖在 `experiments/requirements.txt`（Bandit，用于 SecurityEval 基线）和 `experiments/requirements-dynamic-budget.txt`（NumPy、SciPy、scikit-learn、Matplotlib，用于分析、预测器和画图）。

文件保持实验留下的原样，只做了一类改动：4 个 PowerShell 脚本和 4 个结果文件（sanitizer 实验的 `statistics_summary.json`、`analyzer_freeze_receipt.json`、`DELIVERY_zh.txt`、`REPRODUCE_zh.txt`）里原机器的绝对路径改成了相对路径。别处为这 4 个结果文件记录的哈希，对应的是改动之前的版本。

## 局限

- **只有一个模型。** 70 亿参数、4 位量化。这里的结果说明不了更大的模型会怎样。
- **基准标签不等于真实代码的事实。** Juliet 是合成的。PrimeVul 的函数是从项目里截出来的，常常缺少判断所需的声明、宏和调用者。
- **Juliet 的 50 个组不是 50 个独立项目。** 结果描述的是这个模型在这个基准上的表现，不能说明对新代码的泛化。
- **sanitizer 报告只覆盖所选输入走到的路径。** 没报错不代表程序安全；报告也没有经过人工逐条对应到标注的漏洞类型。
- **成本是离线拼出来的**，按每一步记录的时间相加，不是对一个部署系统的端到端测量。

## 许可

本仓库的代码采用 MIT 许可，见 [LICENSE](LICENSE)。模型、基准数据和工具各有自己的许可，不包含在内。
