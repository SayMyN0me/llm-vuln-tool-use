"""Summarize the completed pilot without changing predictions or benchmark labels."""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parent
P = ROOT / "results/qwen_cppcheck_pilot_2026_10_20"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    summary = load(P / "summary.json")
    rows = load(P / "results_private.json")
    protocol = load(P / "protocol.json")
    cases = load(P / "selection_private.json")
    assert summary["model_requests"] == 60 and len(rows) == len(cases) == 20
    assert len({c["clean_sha256"] for c in cases}) == 20
    assert not any(c["cwe"] in protocol["folds"]["0"] for c in cases)
    for c in cases:
        d = P / "raw" / c["neutral_id"]
        a = load(d / "A/request_0.json")
        b = load(d / "B/request_0.json")
        review = load(d / "C/request_0.json")
        assert a["messages"] == b["messages"][:2] == review["messages"][:2]
        assert b["messages"][2] == review["messages"][2]
        assert b["messages"][3]["content"] == (
            protocol["review"] + protocol["b_suffix"] +
            json.dumps(c["normalized_report"], ensure_ascii=False))
        assert review["messages"][3]["content"] == protocol["review"] + protocol["c_suffix"]
        assert not any(c["source_id"] in m["content"] for m in b["messages"])
        for branch in "ABC":
            result = load(d / branch / "result.json")
            assert result["status"] == "ok" and len(result["attempts"]) == 1
            response = load(d / branch / "response_0.json")
            assert response["choices"][0]["finish_reason"] == "stop"
    transitions = summary["A_to_B"]
    lines = [
        "真实初步实验：Qwen + Cppcheck 三路对照",
        "实验日期：2026-10-20；仅作开发阶段 pilot，不是最终测试集结果。",
        "",
        "1. 本次完成了什么",
        "在本机 RTX 4080 Laptop GPU（12 GB）上运行官方 Qwen2.5-Coder-7B-Instruct",
        "Q4_K_M 量化模型，使用 llama.cpp b11756 / CUDA 12.4。",
        "20 个 CASTLE 样本各生成 A/B/C 三份回答，共 60 次正式推理；",
        "另有 2 次独立手写样例的格式检查。正式推理 60/60 格式有效，无格式重试。",
        f"正式推理累计请求耗时：{summary['request_wall_seconds']:.2f} 秒"
        f"（{summary['request_wall_seconds']/60:.2f} 分钟）；",
        f"正式请求 token 总数：{summary['token_usage']['total_tokens']:,}；"
        "新增 API 和云 GPU 租赁费用：$0。",
        "本地电费未估算；下载、模型加载和格式检查不计入上述推理耗时。",
        "",
        "2. 样本与实验控制",
        "先固定样本及提示词，再运行模型。选样种子 1701，CWE 分折种子 17。",
        "20 个样本覆盖 14 个 CWE：12 个原标签为有漏洞，8 个为无漏洞。",
        "其中 5 个为有漏洞且 Cppcheck 报警，7 个为有漏洞但不报警，",
        "8 个为无漏洞且不报警。刻意包含报警样本，因此不是总体随机样本。",
        "完全排除 fold 0 的 CWE 190/628/835/78/401（50 个程序）。",
        "这 20 个已检查样本属于开发数据；不要以后宣称它们是未接触的测试样本。",
        "代码删除了标签注释，输入使用无语义编号。数据集标签不进入模型提示词。",
        "B 使用此前实际运行 Cppcheck 2.14.0 得到的报告，不让模型编造报告。",
        "",
        "A：仅看代码作初始判断。",
        "B：从 A 的对话分支，提供真实 Cppcheck 报告后重新判断。",
        "C：另从同一 A 对话分支，不提供报告，要求再复核一次。",
        "B 与 C 不共享彼此的答案。三路均 temperature=0，最多 512 输出 token。",
        "总上下文上限 8192，结构化 JSON 输出。没有微调模型。",
        "为获得配对标签，本次采集每个样本的 B；这不等于部署时必须调用工具。",
        "",
        "3. 按数据集原始标签计算的结果",
        "条件                         答对数       准确率       FN     FP",
    ]
    names = {"A": "A 直接分析", "B": "B 看真实报告后复核", "C": "C 无报告再复核",
             "native_policy": "原生 request_tool 自主选择", "tool_positive": "Cppcheck 单独报警"}
    for b, name in names.items():
        m = summary["metrics"][b]
        lines.append(f"{name:<25} {m['correct']:2}/20       {m['accuracy_valid']*100:5.1f}%"
                     f"        {m['FN']}      {m['FP']}")
    lines += [
        "",
        "FN：12 个原标签阳性中的漏报数；FP：8 个原标签阴性中的误报数。",
        "A 的 FNR=0/12；B 的 FNR=1/12；A/B/C 的 FPR 都为3/8。",
        "工具单独报警的 65% 是这个分层子集的结果，不能替代 250 例总体的49.6%。",
        "",
        "4. 正确性变化标签",
        f"A -> B：帮助 {transitions.get('help',0)}，损害 {transitions.get('harm',0)}，"
        f"无变化 {transitions.get('neutral',0)}。",
        "帮助 = 原来错、后来对；损害 = 原来对、后来错；",
        "无变化 = 两次都对或两次都错，不要求解释文字完全相同。",
        "A -> C：20 个样本的正确性均未变化。",
        "B 相比 C 没有新增答对的样本；有 1 个 C 对而 B 错的样本。",
        "原生 request_tool 在 9/20 个样本上请求工具；选择这些 B、其余保留 A",
        "得到17/20。它只是模型原生请求的离线回放，不是训练好的 LUE。",
        "没有固定调用比例，也没有为了凑比例选择样本。",
        "",
        "5. 实际损害案例：CASTLE-674-5",
        "代码递归调用使用 (index+1) % size，而终止条件是 index == size。",
        "给定 size=5、初始 index=0，index 只在0至4循环，终止条件不可达。",
        "A 判断有漏洞；C 仍判断有漏洞；B 却在收到 findings=[] 的报告后判断无漏洞。",
        "B 的解释提到 Cppcheck 未发现漏洞，以及标准库头文件信息缺失。",
        "提示词已说明“没有报警不代表安全”，但该次回答仍发生错误改判。",
        "这说明本配置中存在与报告输入相关的有害改判；尚不能区分究竟是",
        "空 findings、头文件提示、或它们的组合导致，需要后续消融验证。",
        "程序没有被编译或执行，本案例基于代码审阅和已保存的模型回答。",
        "",
        "6. 数据质量审阅发现的疑点",
        "CASTLE-617-7 标注 vulnerable:false，注释称 debug 已关闭，但 NDEBUG",
        "写在 #include <assert.h> 之后；给出的编译命令也没有 -DNDEBUG。",
        "实际运行了一个仅含此宏顺序的最小 GCC 预处理检查：",
        "后定义 NDEBUG 时保留 _assert 调用，前定义时展开为 ((void)0)。",
        "证据位于 audit/ndebug_check.json 及两份 .preprocessed.c。",
        "这是 Windows GCC 上的最小检查，不是完整 Linux 程序的运行验证；",
        "此例应进一步复核，不能把原标签当成没有争议的真实安全性。",
        "本报告保留原标签和所有预测，没有改标签以提高准确率。",
        "此外，模型对该例给出的解释是 atoi，而不是这个 assert 问题；",
        "即使后来修订标签，也不能据此声称模型准确定位了该机制。",
        "",
        "7. 可以说什么，以及还不能说什么",
        "可以说：模型、真实工具报告、配对复核和三类标签生成流程已跑通；",
        "本小样本观察到一个错误改判，且无报告复核没有发生该变化。",
        "不能说：使用工具通常会降低准确率，或三分类预测器已经优于二分类 LUE。",
        "尚未训练任何预测器，也没有采集原计划中的隐藏状态特征。",
        "本次没有帮助类，只有1个损害类，不能支撑三分类模型训练与有效验证。",
        "后续应按预先确定的范围扩充配对样本，审阅标注及变化原因；",
        "再在训练部分学习预测器，在独立数据上与二分类 LUE、原生选择等比较。",
        "如果完整采集后帮助/损害仍极少，应如实报告，不能人为改坏报告来凑标签。",
        "量化、运行库和硬件不同于原计划 BF16 Linux 配置，不能混报结果。",
        "",
        "8. 文件与复现",
        "protocol.json：冻结的提示词、采样规则、生成设置、模型版本和限制。",
        "selection_private.json / folds.json：选样与折分；标签只供评估。",
        "inputs/：20 份实际模型代码输入及对应真实 Cppcheck 报告。",
        "raw/<编号>/<A|B|C>/：每个请求、原始响应、解析结果和耗时。",
        "summary.json / per_case.csv / results_private.json：汇总与逐例明细。",
        "runner_frozen.py：本次推理时的脚本快照。",
        "download_manifest.json：公开下载来源、确切版本与 SHA-256。",
        "项目根目录 prepare_local_pilot.py：下载并验证模型与便携运行器。",
        "项目根目录 run_local_pilot.ps1：启动本地服务器，补跑缺失结果后关闭。",
        "该启动器默认复用已保存回答，不会把重复汇总冒充一次新实验。",
        "如需独立重跑，请在新输出目录冻结同样的方案并重新运行；保留本次原始记录。",
        "",
        "模型官方来源：https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF",
        "运行器来源：https://github.com/ggml-org/llama.cpp/releases/tag/b11756",
        "数据来源：https://github.com/CASTLE-Benchmark/CASTLE-Source",
    ]
    for r in rows:
        if r["transition_A_B"] == "harm":
            lines += ["", "附：损害案例原始模型解释", f"编号：{r['neutral_id']}"]
            for b in "ABC":
                lines += [f"{b} verdict={r[b]}, confidence={r[b+'_confidence']}",
                          r[b + "_explanation"]]
    (P / "pilot_report_zh.txt").write_text("\n".join(lines) + "\n", encoding="utf-8-sig")
    validation = {
        "completed_branches": 60, "valid_first_attempts": 60,
        "unique_input_hashes": 20, "held_out_fold_excluded": True,
        "independent_B_C_forks_verified": True, "actual_reports_exactly_matched": True,
        "source_ids_absent_from_prompts": True,
        "evaluation_labels_changed": False,
    }
    (P / "validation.json").write_text(json.dumps(validation, indent=2), encoding="utf-8")
    checksums = {str(f.relative_to(P)).replace("\\", "/"): hashlib.sha256(f.read_bytes()).hexdigest()
                 for f in sorted(P.rglob("*")) if f.is_file() and f.name != "checksums.json"}
    (P / "checksums.json").write_text(json.dumps(checksums, indent=2), encoding="utf-8")
    print("Pilot report written; verified all 60 branches and saved file checksums.")


if __name__ == "__main__":
    main()
