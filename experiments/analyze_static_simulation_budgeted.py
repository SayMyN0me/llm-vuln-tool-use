"""Audit and analyze the frozen budget-controlled static simulation extension."""
from __future__ import annotations

from pathlib import Path
from datetime import datetime, timezone
import collections
import csv
import hashlib
import json
import math
import random
import statistics
import sys


ROOT = Path(__file__).resolve().parent
MAIN = ROOT / "results/static_utility_main_2026_11_07"
OUT = ROOT / "results/static_simulation_budgeted_2026_11_07"
SUITES = ("juliet", "primevul")
EXPECTED = {"juliet": 500, "primevul": 600}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def sha_bytes(value):
    return hashlib.sha256(value).hexdigest()


def file_sha(path):
    return sha_bytes(Path(path).read_bytes())


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def prediction(result):
    if result.get("status") != "ok":
        return None
    value = result.get("parsed", {}).get("vulnerable")
    return value if type(value) is bool else None


def attempt_cost(result):
    prompt = completion = 0
    seconds = 0.0
    for attempt in result.get("attempts", []):
        usage = attempt.get("usage", {}) or {}
        prompt += int(usage.get("prompt_tokens", 0) or 0)
        completion += int(usage.get("completion_tokens", 0) or 0)
        seconds += float(attempt.get("seconds", 0) or 0)
    return {
        "seconds": seconds,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "attempts": len(result.get("attempts", [])),
    }


def dist(values):
    values = sorted(float(value) for value in values)
    if not values:
        return {"n": 0, "mean": None, "median": None, "p95_nearest_rank": None, "sum": 0}
    return {
        "n": len(values),
        "mean": statistics.fmean(values),
        "median": statistics.median(values),
        "p95_nearest_rank": values[max(0, math.ceil(0.95 * len(values)) - 1)],
        "sum": sum(values),
    }


def confusion(rows, branch):
    tp = tn = fp = fn = invalid = correct = 0
    for row in rows:
        pred = row["predictions"][branch]
        truth = row["truth"]
        if pred is None:
            invalid += 1
            if truth:
                fn += 1
            else:
                fp += 1
            continue
        if pred == truth:
            correct += 1
        if truth and pred:
            tp += 1
        elif truth and not pred:
            fn += 1
        elif not truth and pred:
            fp += 1
        else:
            tn += 1
    positives = sum(row["truth"] for row in rows)
    negatives = len(rows) - positives
    return {
        "n": len(rows),
        "correct": correct,
        "accuracy_strict": correct / len(rows),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "invalid": invalid,
        "FNR_strict": fn / positives if positives else None,
        "FPR_strict": fp / negatives if negatives else None,
    }


def transition(rows, left, right):
    counts = collections.Counter()
    for row in rows:
        lp, rp = row["predictions"][left], row["predictions"][right]
        if lp is None or rp is None:
            counts["invalid_pair"] += 1
            continue
        lc, rc = lp == row["truth"], rp == row["truth"]
        if not lc and rc:
            counts["right_help"] += 1
        elif lc and not rc:
            counts["right_harm"] += 1
        elif lc and rc:
            counts["both_correct"] += 1
        else:
            counts["both_wrong"] += 1
    counts["strict_net"] = sum(
        int(row["predictions"][right] == row["truth"]) - int(row["predictions"][left] == row["truth"])
        for row in rows
    )
    return dict(counts)


def paired_correct(rows, branch):
    pairs = collections.defaultdict(list)
    for row in rows:
        pairs[row["pair_id"]].append(row)
    correct = 0
    complete = 0
    malformed = 0
    for pair_rows in pairs.values():
        if len(pair_rows) != 2 or {row["truth"] for row in pair_rows} != {False, True}:
            malformed += 1
            continue
        complete += 1
        if all(row["predictions"][branch] == row["truth"] for row in pair_rows):
            correct += 1
    return {"correct_pairs": correct, "complete_pairs": complete, "malformed_pairs": malformed}


def grouped_bootstrap(rows, left, right, iterations=5000):
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row["group_id"]].append(row)
    keys = sorted(groups)
    rng = random.Random(1701)

    def delta(sample_rows):
        return statistics.fmean(
            int(row["predictions"][left] == row["truth"]) - int(row["predictions"][right] == row["truth"])
            for row in sample_rows
        )

    observed = delta(rows)
    values = []
    for _ in range(iterations):
        sample = []
        for key in rng.choices(keys, k=len(keys)):
            sample.extend(groups[key])
        values.append(delta(sample))
    values.sort()
    return {
        "left": left,
        "right": right,
        "observed_accuracy_delta": observed,
        "group_count": len(keys),
        "iterations": iterations,
        "conditional_95_interval": [values[int(0.025 * iterations)], values[int(0.975 * iterations) - 1]],
        "note": "Resamples frozen group_id predictions without retraining; Juliet has 50 family groups but only five CWE mechanisms.",
    }


def audit_and_rows():
    protocol_path = OUT / "protocol.json"
    amendment_path = OUT / "protocol_amendment_no_warmup.json"
    protocol = load(protocol_path)
    amendment = load(amendment_path)
    if amendment["base_protocol_sha256"] != file_sha(protocol_path):
        raise RuntimeError("Amendment/base protocol hash mismatch")
    main_protocol_path = ROOT / protocol["main_protocol"]["path"]
    if file_sha(main_protocol_path) != protocol["main_protocol"]["sha256"]:
        raise RuntimeError("Main protocol changed")
    settings = load(main_protocol_path)["settings"]
    generation = settings["generation"]
    if generation["max_tokens"] != protocol["budget_contract"]["same_max_output_tokens"]:
        raise RuntimeError("Generation ceiling mismatch")

    audit = collections.Counter()
    rows_by_suite = {}
    for suite in SUITES:
        manifest_info = protocol["main_manifests"][suite]
        manifest_path = ROOT / manifest_info["path"]
        if file_sha(manifest_path) != manifest_info["sha256"]:
            raise RuntimeError(f"Manifest changed: {suite}")
        manifest = load(manifest_path)
        rows = []
        for unit in manifest["units"]:
            ident = unit["id"]
            if ident not in protocol["unit_ids"][suite]:
                raise RuntimeError("Unexpected unit")
            prompt_path = MAIN / unit["prompt_path"] / "A_user.txt"
            if file_sha(prompt_path) != unit["A_user_sha256"]:
                raise RuntimeError("Frozen A prompt changed")
            main_results = {}
            for branch in ("A", "B", "C", "D"):
                path = MAIN / "model_raw" / suite / ident / branch / "result.json"
                main_results[branch] = load(path)
                audit[f"main_{branch}_result"] += 1
            s_dir = OUT / "model_raw" / suite / ident / "S"
            s_path = s_dir / "result.json"
            if not s_path.exists():
                raise RuntimeError(f"Formal S result missing: {suite}/{ident}")
            s_result = load(s_path)
            initial = [
                {"role": "system", "content": settings["system"]},
                {"role": "user", "content": prompt_path.read_bytes().decode("utf-8")},
            ]
            messages = initial + [
                {"role": "assistant", "content": main_results["A"]["content"]},
                {"role": "user", "content": protocol["S_suffix"]},
            ]
            expected_signature = sha_bytes(canonical({"generation": generation, "messages": messages}))
            if s_result.get("request_signature") != expected_signature:
                raise RuntimeError(f"S request signature mismatch: {suite}/{ident}")
            requests = sorted(s_dir.glob("request_*.json"))
            if not 1 <= len(requests) <= 2:
                raise RuntimeError("Unexpected S request attempt count")
            first_request = load(requests[0])
            if first_request != dict(generation, messages=messages):
                raise RuntimeError(f"First S request differs from protocol: {suite}/{ident}")
            for request_path in requests:
                request = load(request_path)
                if request.get("max_tokens") != 512:
                    raise RuntimeError("S request exceeded/fell below frozen output ceiling")
                audit["S_request_max_tokens_512"] += 1
            cost = attempt_cost(s_result)
            if cost["completion_tokens"] > 512 * cost["attempts"]:
                raise RuntimeError("Completion usage exceeds request ceilings")
            audit["S_result"] += 1
            audit["S_format_retry"] += max(0, cost["attempts"] - 1)
            predictions = {branch: prediction(result) for branch, result in main_results.items()}
            predictions["S"] = prediction(s_result)
            main_costs = {branch: attempt_cost(result) for branch, result in main_results.items()}
            rows.append(
                {
                    "suite": suite,
                    "id": ident,
                    "pair_id": unit["pair_id"],
                    "group_id": unit["group_id"],
                    "truth": bool(unit["truth"]),
                    "predictions": predictions,
                    "statuses": {**{branch: result.get("status") for branch, result in main_results.items()}, "S": s_result.get("status")},
                    "costs": {**main_costs, "S": cost},
                    "S_result_sha256": file_sha(s_path),
                    "S_style_long": bool(s_result.get("style_long_explanation")),
                }
            )
        if len(rows) != EXPECTED[suite]:
            raise RuntimeError(f"Wrong completed population: {suite}")
        rows_by_suite[suite] = rows
    return protocol, amendment, dict(audit), rows_by_suite


def suite_summary(rows):
    branches = ("A", "B", "C", "D", "S")
    policies = {branch: confusion(rows, branch) for branch in branches}
    transitions = {
        "A_to_S": transition(rows, "A", "S"),
        "C_to_S": transition(rows, "C", "S"),
        "B_to_S": transition(rows, "B", "S"),
    }
    pair_metrics = {branch: paired_correct(rows, branch) for branch in branches}
    costs = {
        "incremental": {
            branch: {field: dist([row["costs"][branch][field] for row in rows]) for field in ("seconds", "prompt_tokens", "completion_tokens")}
            for branch in ("B", "C", "S")
        },
        "workflow": {},
    }
    for name, second in (("A_plus_B", "B"), ("A_plus_C", "C"), ("A_plus_S", "S")):
        costs["workflow"][name] = {
            field: dist([row["costs"]["A"][field] + row["costs"][second][field] for row in rows])
            for field in ("seconds", "prompt_tokens", "completion_tokens")
        }
    bootstrap = {
        "S_minus_A": grouped_bootstrap(rows, "S", "A"),
        "S_minus_C": grouped_bootstrap(rows, "S", "C"),
        "S_minus_B": grouped_bootstrap(rows, "S", "B"),
    }
    return {
        "n": len(rows),
        "policies": policies,
        "transitions": transitions,
        "pair_metrics": pair_metrics,
        "costs": costs,
        "grouped_bootstrap": bootstrap,
        "strict_oracles": {
            "A_S": sum(any(row["predictions"][b] == row["truth"] for b in ("A", "S")) for row in rows),
            "A_B_C_S": sum(any(row["predictions"][b] == row["truth"] for b in ("A", "B", "C", "S")) for row in rows),
        },
        "S_style_long_count": sum(row["S_style_long"] for row in rows),
    }


def pct(value):
    return f"{100*value:.1f}%"


def report(summary):
    lines = [
        "固定预算显式路径模拟：静态安全实验结果",
        f"生成时间：{summary['analysis_utc']}",
        "",
        "S从冻结A独立分叉，与B/C使用相同模型、采样设置、JSON结构和512-token最大输出上限。",
        "相同上限不等于相同实际成本；S在修订后以冷源码前缀采集，时间不能与早期暖缓存B/C作严格等时因果比较。",
        "PrimeVul缺调用者与项目上下文，因此S是有界符号路径推演，不是真实执行。Juliet与PrimeVul不合并计算准确率。",
        "",
    ]
    for suite in SUITES:
        value = summary["suites"][suite]
        lines += [suite.upper(), "策略\t严格正确/总\t准确率\tFNR\tFPR\t配对双对"]
        labels = {"A": "A直接判断", "B": "B工具复核", "C": "C普通复核", "D": "D先扫描", "S": "S显式路径模拟"}
        for branch in ("A", "B", "C", "D", "S"):
            cm = value["policies"][branch]
            pair = value["pair_metrics"][branch]
            lines.append(
                f"{labels[branch]}\t{cm['correct']}/{cm['n']}\t{pct(cm['accuracy_strict'])}\t"
                f"{pct(cm['FNR_strict'])}\t{pct(cm['FPR_strict'])}\t{pair['correct_pairs']}/{pair['complete_pairs']}"
            )
        lines += ["", "逐例比较（右侧方法相对左侧）"]
        for key, label in (("A_to_S", "S相对A"), ("C_to_S", "S相对C"), ("B_to_S", "S相对B")):
            tr = value["transitions"][key]
            lines.append(
                f"{label}：帮助 {tr.get('right_help',0)}，损害 {tr.get('right_harm',0)}，"
                f"均对 {tr.get('both_correct',0)}，均错 {tr.get('both_wrong',0)}，"
                f"无效 {tr.get('invalid_pair',0)}，严格净变化 {tr.get('strict_net',0):+d}/{value['n']}。"
            )
        lines += ["", "分组bootstrap准确率差（条件于冻结预测）"]
        for key in ("S_minus_A", "S_minus_C", "S_minus_B"):
            item = value["grouped_bootstrap"][key]
            interval = item["conditional_95_interval"]
            lines.append(
                f"{key}: {item['observed_accuracy_delta']:+.3f}，95%区间 "
                f"[{interval[0]:+.3f}, {interval[1]:+.3f}]，组数={item['group_count']}。"
            )
        lines += ["", "实际成本记录"]
        for branch in ("B", "C", "S"):
            cost = value["costs"]["incremental"][branch]
            lines.append(
                f"{branch}增量调用：平均 {cost['seconds']['mean']:.3f} 秒，"
                f"平均输入 {cost['prompt_tokens']['mean']:.1f} tokens，平均输出 {cost['completion_tokens']['mean']:.1f} tokens。"
            )
        for workflow in ("A_plus_B", "A_plus_C", "A_plus_S"):
            cost = value["costs"]["workflow"][workflow]
            lines.append(
                f"{workflow}记录组成：平均 {cost['seconds']['mean']:.3f} 秒，"
                f"平均输入 {cost['prompt_tokens']['mean']:.1f} tokens，平均输出 {cost['completion_tokens']['mean']:.1f} tokens。"
            )
        lines += [
            "",
            f"事后oracle(A,S)={value['strict_oracles']['A_S']}/{value['n']}；"
            f"oracle(A,B,C,S)={value['strict_oracles']['A_B_C_S']}/{value['n']}。这是使用答案的上限，不是可实现路由器。",
            "",
        ]
    lines += [
        "审计",
        f"所有正式S结果数={summary['audit'].get('S_result',0)}；所有请求max_tokens=512检查数={summary['audit'].get('S_request_max_tokens_512',0)}；格式重试={summary['audit'].get('S_format_retry',0)}。",
        "正式结果不读取pre_amendment_model_raw；该目录仅保留吞吐预检和中断运行的原始产物。",
        "",
        "解释边界",
        "- 准确率是与benchmark二分类标签一致，不是漏洞存在/不存在的形式证明。",
        "- 显式写出状态文本不证明模型真正执行了代码；未做逐状态真实轨迹核验。",
        "- 相同512-token上限只控制最大生成预算。不同提示长度、提前停止、缓存状态和工具进程导致实际成本不同。",
        "- B/C来自早期双槽暖缓存运行，S来自后续冷源码前缀运行；秒数只作观测，不能把差值全部归因于方法。",
        "- PrimeVul官方函数提取可能缺声明、调用者、宏和依赖；模拟错误同时反映部分可观测性。",
        "- Juliet按50个family分组bootstrap，但只覆盖五种CWE机制；区间不能证明对新漏洞机制广泛泛化。",
    ]
    return "\n".join(lines) + "\n"


def main():
    protocol, amendment, audit, rows_by_suite = audit_and_rows()
    summary = {
        "analysis_utc": datetime.now(timezone.utc).isoformat(),
        "protocol_sha256": file_sha(OUT / "protocol.json"),
        "amendment_sha256": file_sha(OUT / "protocol_amendment_no_warmup.json"),
        "analysis_script_sha256": file_sha(Path(__file__)),
        "audit": audit,
        "suites": {suite: suite_summary(rows) for suite, rows in rows_by_suite.items()},
    }
    analysis = OUT / "analysis"
    dump(analysis / "summary.json", summary)
    fields = ["suite", "id", "pair_id", "group_id", "truth", "A", "B", "C", "D", "S", "S_status", "S_seconds", "S_prompt_tokens", "S_completion_tokens", "S_result_sha256"]
    with (analysis / "per_case.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for suite in SUITES:
            for row in rows_by_suite[suite]:
                writer.writerow(
                    {
                        "suite": suite,
                        "id": row["id"],
                        "pair_id": row["pair_id"],
                        "group_id": row["group_id"],
                        "truth": row["truth"],
                        **{branch: row["predictions"][branch] for branch in ("A", "B", "C", "D", "S")},
                        "S_status": row["statuses"]["S"],
                        "S_seconds": row["costs"]["S"]["seconds"],
                        "S_prompt_tokens": row["costs"]["S"]["prompt_tokens"],
                        "S_completion_tokens": row["costs"]["S"]["completion_tokens"],
                        "S_result_sha256": row["S_result_sha256"],
                    }
                )
    text = report(summary)
    (analysis / "report_zh.txt").write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.buffer.write(text.encode("utf-8"))


if __name__ == "__main__":
    main()
