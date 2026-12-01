"""Read-only analysis of the frozen A/S/C/R component pilot.

The default invocation never publishes partial results. No inference, execution,
source edits, network request, or server control is performed by this script.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import hashlib
import html
import io
import json
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_BASE = ROOT / "results/dynamic_component_pilot_2026_11_07"
BRANCHES = ("A", "S", "C", "R")
OUTCOMES = ("completed", "rejected", "memory_error", "timeout", "other_error")
NAMES = {"A": "初次推理", "S": "显式执行模拟", "C": "普通自我复核", "R": "真实运行报告后复核"}


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def ratio(n, d):
    return n / d if d else None


def avg(values):
    return statistics.mean(values) if values else None


def med(values):
    return statistics.median(values) if values else None


def distribution(values):
    return {"n": len(values), "sum": sum(values), "mean": avg(values), "median": med(values),
            "minimum": min(values) if values else None, "maximum": max(values) if values else None}


def pct(value):
    return "N/A" if value is None else f"{100 * value:.1f}%"


def num(value, places=3):
    return "N/A" if value is None else f"{value:.{places}f}"


def progress(base, cases):
    records, counts, missing, unreadable = {}, collections.Counter(), [], []
    for case in cases:
        ident = case["id"]
        for branch in BRANCHES:
            path = base / "model_raw" / ident / branch / "result.json"
            if not path.exists():
                missing.append(f"{ident}/{branch}")
                continue
            try:
                result = read_json(path)
                if result.get("status") not in ("ok", "format_error"):
                    raise ValueError("unrecognized result status")
                if result["status"] == "ok":
                    p = result["parsed"]
                    if p["outcome"] not in OUTCOMES or type(p["memory_error"]) is not bool:
                        raise ValueError("invalid prediction")
                    if not isinstance(p["predicted_stdout"], str):
                        raise ValueError("invalid stdout")
                    if type(p["confidence"]) not in (int, float) or not 0 <= p["confidence"] <= 1:
                        raise ValueError("invalid confidence")
                records[ident, branch] = result
                counts[branch] += 1
            except (OSError, ValueError, KeyError, TypeError) as exc:
                unreadable.append({"path": str(path), "error": str(exc)})
    skipped = []
    # The runner deliberately never calls S/C/R after terminal A formatting failure.
    # Such unattempted branches must be reported as skipped, not waited on forever.
    for case in cases:
        ident = case["id"]
        if records.get((ident, "A"), {}).get("status") == "format_error":
            for b in ("S", "C", "R"):
                key = f"{ident}/{b}"
                if key in missing:
                    missing.remove(key)
                    skipped.append(key)
                    records[ident, b] = {"status": "skipped_due_to_A_format_error", "attempts": [], "seconds": 0}
    state = {"complete": len(records) == len(cases) * len(BRANCHES),
             "completed_results": sum(counts.values()), "expected_results": len(cases) * len(BRANCHES),
             "terminal_results_including_skipped": len(records), "skipped_due_to_A_format_error": skipped,
             "per_branch": {b: {"completed": counts[b], "skipped": sum(x.endswith("/"+b) for x in skipped), "expected": len(cases)} for b in BRANCHES},
             "missing_results": missing, "unreadable_results": unreadable}
    return records, state


def audit_requests(base, protocol, cases, results, native_map):
    checks, responses = [], []
    retry = {"role": "user", "content": "Return complete JSON only. Keep observations concise and explanation at most 80 words. Do not add markdown. Keep your answer within the output limit."}
    for case in cases:
        initial = [{"role": "system", "content": protocol["system"]},
                   {"role": "user", "content": (base / case["prompt_path"]).read_bytes().decode()}]
        a = results[case["id"], "A"]
        for b in BRANCHES:
            result = results[case["id"], b]
            if result["status"] == "skipped_due_to_A_format_error":
                continue
            expected = initial
            if b != "A":
                suffix = protocol["review_prompts"][b]
                if b == "R":
                    suffix += json.dumps(native_map[case["id"]]["feedback"], ensure_ascii=False)
                expected = initial+[{"role": "assistant", "content": a["content"]}, {"role": "user", "content": suffix}]
            directory = base / "model_raw" / case["id"] / b
            for path in sorted(directory.glob("request_*.json")):
                req = read_json(path)
                index = int(path.stem.split("_")[-1])
                checks.append({"file": str(path.relative_to(base)),
                               "messages_exact_match": req.get("messages") == expected+([retry] if index else []),
                               "max_tokens_match": req.get("max_tokens") == (512 if b == "A" else 1200),
                               "model_match": req.get("model") == protocol["generation"]["model"]})
            for path in sorted(directory.glob("response_*.json")):
                resp = read_json(path)
                usage = resp.get("usage", {})
                total = usage.get("prompt_tokens", 0)+usage.get("completion_tokens", 0)
                responses.append({"file": str(path.relative_to(base)), "prompt_plus_completion": total,
                                  "within_context": total <= protocol["context_size"],
                                  "finish_reason": resp.get("choices", [{}])[0].get("finish_reason"),
                                  "branch_final_status": result["status"],
                                  "is_last_attempt": int(path.stem.split("_")[-1]) == len(result.get("attempts", []))-1})
    return {"all_requests_match": all(all(v for k, v in c.items() if k != "file") for c in checks),
            "all_responses_within_context": all(c["within_context"] for c in responses),
            "request_checks": checks, "response_checks": responses,
            "note": "逐 attempt 检查精确 system/source/A 内容；S/C 无真实报告，R 报告与 native feedback 完全一致。非 stop 或超长解释的失败重试保留。"}


def verify_frozen_inputs(base, cases, programs):
    checks = []
    for p in programs:
        for f in p["source_files"]:
            path = base / "sources" / p["program_key"] / f["name"]
            actual = sha(path) if path.exists() else None
            checks.append({"kind": "source_or_separate_harness", "path": str(path.relative_to(base)),
                           "expected_sha256": f["sha256"], "actual_sha256": actual,
                           "matches": actual == f["sha256"]})
    for case in cases:
        for kind, relative, expected in (("prompt", case["prompt_path"], case["prompt_sha256"]),
                                         ("input", case["input_path"], case["input_descriptor"]["sha256"])):
            path = base / relative
            actual = sha(path) if path.exists() else None
            checks.append({"kind": kind, "path": relative, "expected_sha256": expected,
                           "actual_sha256": actual, "matches": actual == expected})
    manifest_path = base / "source_manifest.json"
    if manifest_path.exists():
        manifest = read_json(manifest_path)
        for p in manifest["programs"]:
            for f in p["files"]:
                path = base / f["path"]
                actual = sha(path) if path.exists() else None
                checks.append({"kind": "upstream_original", "path": f["path"],
                               "expected_sha256": f["sha256"], "actual_sha256": actual,
                               "matches": actual == f["sha256"]})
    else:
        manifest = None
    return {"all_match": all(c["matches"] for c in checks), "checks": checks}, manifest


def telemetry(base, ident, branch, result):
    attempts = result.get("attempts", [])
    response_files = sorted((base / "model_raw" / ident / branch).glob("response_*.json"))
    response_audit = []
    for path in response_files:
        response = read_json(path)
        response_audit.append({"file": str(path.relative_to(base)), "usage": response.get("usage", {}),
                               "timings": response.get("timings", {}),
                               "finish_reason": response.get("choices", [{}])[0].get("finish_reason")})
    # Attempts include every formatting retry; counting only the final response understates cost.
    return {
        "seconds": result.get("seconds", sum(a.get("seconds", 0) for a in attempts)),
        "attempts": len(attempts), "response_count": len(response_files),
        "prompt_tokens": sum(a.get("usage", {}).get("prompt_tokens", 0) for a in attempts),
        "completion_tokens": sum(a.get("usage", {}).get("completion_tokens", 0) for a in attempts),
        "total_tokens": sum(a.get("usage", {}).get("total_tokens", 0) for a in attempts),
        "cached_tokens": sum(a.get("usage", {}).get("prompt_tokens_details", {}).get("cached_tokens",
                             a.get("timings", {}).get("cache_n", 0)) for a in attempts),
        "uncached_prefill_tokens": sum(a.get("timings", {}).get("prompt_n", 0) for a in attempts),
        "prefill_seconds": sum(a.get("timings", {}).get("prompt_ms", 0) / 1000 for a in attempts),
        "decode_seconds": sum(a.get("timings", {}).get("predicted_ms", 0) / 1000 for a in attempts),
        "response_audit": response_audit,
    }


def observed_native(base, record):
    first = record["runs"][0]
    directory = base / "native" / record["program_key"] / record["id"]
    stderr = (directory / "run_0.stderr.txt").read_text(encoding="utf-8")
    stdout = (directory / "run_0.stdout.txt").read_text(encoding="utf-8")
    rc = first["returncode"]
    event = bool(re.search(r"AddressSanitizer|runtime error:", stderr)) or rc in (-11, -7)
    outcome = ("timeout" if rc is None else "memory_error" if event else "completed" if rc == 0
               else "rejected" if rc == 2 and stdout.startswith("REJECT") else "other_error")
    return {"memory_error": event, "outcome": outcome, "stdout": stdout}


def branch_metrics(rows, branch):
    n, tp, tn, fp, fn, ip, ine, valid = len(rows), 0, 0, 0, 0, 0, 0, 0
    matrix = {x: {y: 0 for y in (*OUTCOMES, "invalid")} for x in OUTCOMES}
    outcome_correct = memory_correct = stdout_correct = stdout_n = 0
    confidences, correct_conf, wrong_conf, high_conf = [], [], [], []
    requests = inconsistent = 0
    for row in rows:
        truth, p = row["truth"], row["predictions"][branch]
        stdout_eligible = row["stable_labels"] and truth["outcome"] in ("completed", "rejected")
        stdout_n += int(stdout_eligible)
        if p is None:
            ip += int(truth["memory_error"])
            ine += int(not truth["memory_error"])
            matrix[truth["outcome"]]["invalid"] += 1
            continue
        valid += 1
        actual, predicted = truth["memory_error"], p["memory_error"]
        tp += int(actual and predicted)
        tn += int(not actual and not predicted)
        fp += int(not actual and predicted)
        fn += int(actual and not predicted)
        mc, oc = predicted == actual, p["outcome"] == truth["outcome"]
        memory_correct += int(mc)
        outcome_correct += int(oc)
        matrix[truth["outcome"]][p["outcome"]] += 1
        stdout_correct += int(stdout_eligible and p["predicted_stdout"] == truth["stdout"])
        confidence = p["confidence"]
        confidences.append(confidence)
        (correct_conf if oc else wrong_conf).append(confidence)
        if confidence >= .9:
            high_conf.append(oc)
        requests += int(p.get("request_execution") is True)
        inconsistent += int((p["outcome"] == "memory_error") != predicted)
    return {
        "n": n, "valid": valid, "invalid": n-valid,
        "memory": {"correct": memory_correct, "accuracy": ratio(memory_correct, n),
                   "TP": tp, "TN": tn, "FP": fp, "FN": fn,
                   "invalid_positive": ip, "invalid_negative": ine,
                   "FNR_valid_only": ratio(fn, tp+fn), "FPR_valid_only": ratio(fp, tn+fp),
                   "FNR_invalid_as_error": ratio(fn+ip, tp+fn+ip),
                   "FPR_invalid_as_error": ratio(fp+ine, tn+fp+ine),
                   "precision_valid_only": ratio(tp, tp+fp), "recall_valid_only": ratio(tp, tp+fn)},
        "outcome": {"correct": outcome_correct, "accuracy": ratio(outcome_correct, n), "confusion": matrix},
        "stdout": {"correct": stdout_correct, "n": stdout_n, "exact_match": ratio(stdout_correct, stdout_n)},
        "confidence": {"n": len(confidences), "mean": avg(confidences),
                       "mean_on_correct_outcome": avg(correct_conf), "mean_on_wrong_outcome": avg(wrong_conf),
                       "high_confidence_n": len(high_conf),
                       "high_confidence_outcome_error_rate": ratio(sum(not v for v in high_conf), len(high_conf)),
                       "note": "输出对五类 outcome 的自报置信度；仅描述，不训练、不校准、不作为路由器。"},
        "request_execution": {"true": requests, "valid": valid, "fraction": ratio(requests, valid)},
        "internal_memory_outcome_inconsistencies": inconsistent,
    }


def correct(row, branch, metric):
    p = row["predictions"][branch]
    if p is None:
        return False
    if metric == "memory":
        return p["memory_error"] == row["truth"]["memory_error"]
    return p["outcome"] == row["truth"]["outcome"]


def transitions(rows, metric):
    result = {}
    for branch in ("S", "C", "R"):
        counts = collections.Counter()
        for row in rows:
            if row["predictions"]["A"] is None or row["predictions"][branch] is None:
                counts["invalid_pair"] += 1
            else:
                a, b = correct(row, "A", metric), correct(row, branch, metric)
                counts["help" if not a and b else "harm" if a and not b else "neutral_correct" if a else "neutral_wrong"] += 1
        result[branch] = {key: counts[key] for key in ("help", "harm", "neutral_correct", "neutral_wrong", "invalid_pair")}
        result[branch]["neutral"] = counts["neutral_correct"] + counts["neutral_wrong"]
        result[branch]["net_correct_gain"] = counts["help"]-counts["harm"]
        result[branch]["strict_net_correct_gain"] = sum(correct(row, branch, metric) for row in rows) - sum(correct(row, "A", metric) for row in rows)
    return result


def complementary(rows, metric):
    counts = collections.Counter()
    for row in rows:
        if row["predictions"]["S"] is None or row["predictions"]["R"] is None:
            counts["invalid_pair"] += 1
        else:
            s, r = correct(row, "S", metric), correct(row, "R", metric)
            counts["S_wrong_R_right" if not s and r else "S_right_R_wrong" if s and not r
                   else "both_right" if s else "both_wrong"] += 1
    fixed = {b: sum(correct(row, b, metric) for row in rows) for b in ("A", "S", "R")}
    best = max(fixed.values(), default=0)
    oracle = sum(any(correct(row, b, metric) for b in ("A", "S", "R")) for row in rows)
    return {"S_R_pairs": {k: counts[k] for k in ("S_wrong_R_right", "S_right_R_wrong", "both_right", "both_wrong", "invalid_pair")},
            "A_S_R_fixed_correct": fixed, "best_fixed_branches": [b for b, v in fixed.items() if v == best],
            "best_fixed_correct": best, "best_fixed_accuracy": ratio(best, len(rows)),
            "hindsight_oracle_correct": oracle, "hindsight_oracle_accuracy": ratio(oracle, len(rows)),
            "oracle_gain_over_best_fixed": oracle-best,
            "note": "事后选对分支的可达上限，不是训练完成的策略，也不包含直接读取日志的 tool-only。"}


def cost_summary(rows, builds):
    incremental, deployment = {}, {}
    fields = ("seconds", "prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens",
              "uncached_prefill_tokens", "prefill_seconds", "decode_seconds", "attempts")
    for branch in BRANCHES:
        incremental[branch] = {f: distribution([row["costs"][branch][f] for row in rows]) for f in fields}
        seconds, tokens, generated = [], [], []
        for row in rows:
            a, x = row["costs"]["A"], row["costs"][branch]
            native = row["native_median_seconds"] if branch == "R" else 0
            seconds.append(x["seconds"]+native+(a["seconds"] if branch != "A" else 0))
            tokens.append(x["total_tokens"]+(a["total_tokens"] if branch != "A" else 0))
            generated.append(x["completion_tokens"]+(a["completion_tokens"] if branch != "A" else 0))
        deployment[branch] = {"definition": "A" if branch == "A" else "A+"+branch+("+一次真实执行（三次中位数）" if branch == "R" else ""),
                              "seconds": distribution(seconds), "total_tokens": distribution(tokens),
                              "completion_tokens": distribution(generated)}
    return {"branch_incremental": incremental, "deployment": deployment,
            "native_one_execution_median_per_case": distribution([r["native_median_seconds"] for r in rows]),
            "native_first_execution": distribution([r["native_runs"][0]["seconds"] for r in rows]),
            "native_later_executions": distribution([v["seconds"] for r in rows for v in r["native_runs"][1:]]),
            "native_all_validation_repeats_seconds": sum(v["seconds"] for r in rows for v in r["native_runs"]),
            "compilation_once": {"total_seconds": sum(b["seconds"] for b in builds), "per_configuration": builds},
            "experiment_model_seconds": sum(r["costs"][b]["seconds"] for r in rows for b in BRANCHES),
            "external_API_dollars": 0,
            "notes": ["全部为本机实际调用，未使用付费模型 API；电费与设备折旧未估计。",
                      "模型 seconds 为每次 HTTP 请求的实测等待时间，含格式重试；部署表是请求时间与一次原生运行的合计，不含请求落盘、外层调度、模型加载、下载与环境安装，不能称为完整端到端耗时。",
                      "启用 cache_prompt，程序组连续执行且复核顺序随机；复核可复用完整源码与 A，耗时不是独立冷启动延迟。",
                      "prompt_tokens 含缓存部分，cached_tokens 与实际新 prefill tokens 另列；重试的全部 tokens/耗时计入。",
                      "S/C/R 独立分叉于 A，部署成本只计一次 A，不把三分支相加作为单个策略成本。",
                      "R 部署成本加一次真实执行的三次中位数；三次验证总成本与六次一次性编译另列，均未混入在线推理。",
                      "本实验没有实际 S 后升级 R 的轨迹；不能把 A+S+R 相加当作已经测得的级联策略。"]}


def length_relaxed_sensitivity(base, rows):
    relaxed, recovered = copy.deepcopy(rows), []
    for row in relaxed:
        for b in BRANCHES:
            if row["statuses"][b] != "format_error":
                continue
            paths = sorted((base / "model_raw" / row["id"] / b).glob("response_*.json"))
            if not paths:
                continue
            try:
                response = read_json(paths[-1])
                choice = response["choices"][0]
                p = json.loads(choice["message"]["content"])
                valid = (choice["finish_reason"] == "stop" and p["outcome"] in OUTCOMES
                         and type(p["memory_error"]) is bool and isinstance(p["predicted_stdout"], str)
                         and type(p["confidence"]) in (int, float) and 0 <= p["confidence"] <= 1
                         and type(p["request_execution"]) is bool and isinstance(p["explanation"], str)
                         and isinstance(p["observations"], list) and len(p["observations"]) <= 8
                         and all(isinstance(s, str) for s in p["observations"]))
                if valid and len(p["explanation"].split()) > 80:
                    row["predictions"][b] = p
                    recovered.append({"id": row["id"], "branch": b,
                                      "explanation_words": len(p["explanation"].split()), "response_file": str(paths[-1].relative_to(base))})
            except (KeyError, TypeError, ValueError):
                pass
    return {"note": "仅敏感性分析：既定主表仍把格式失败算错；只恢复最后一次完整 stop 响应中核心字段类型合规但解释超过 80 词的输出。没有重跑模型或改写原始结果。",
            "recovered_outputs": recovered, "branches": {b: branch_metrics(relaxed, b) for b in BRANCHES},
            "transitions": {m: transitions(relaxed, m) for m in ("memory", "outcome")},
            "complementarity_and_upper_bounds": {m: complementary(relaxed, m) for m in ("memory", "outcome")}}


def analyze(base, protocol, cases, results, programs, preflight, native, environment, builds, integrity, manifest):
    native_map = {r["id"]: r for r in native}
    rows = []
    for case in cases:
        record = native_map[case["id"]]
        predictions = {b: results[case["id"], b].get("parsed") if results[case["id"], b]["status"] == "ok" else None for b in BRANCHES}
        rows.append({"id": case["id"], "program_key": case["program_key"], "index": case["index"], "mode": case["mode"],
                     "development_note": case["development_note"], "input_bytes": case["input_descriptor"]["length_bytes"],
                     "review_order": case["review_order"], "truth": record["truth"], "stable_labels": record["stable_labels"],
                     "native_runs": record["runs"], "native_median_seconds": med([r["seconds"] for r in record["runs"]]),
                     "tool_only": observed_native(base, record), "predictions": predictions,
                     "statuses": {b: results[case["id"], b]["status"] for b in BRANCHES},
                     "costs": {b: telemetry(base, case["id"], b, results[case["id"], b]) for b in BRANCHES}})
    def tool_score(metric):
        key = "memory_error" if metric == "memory" else metric
        return sum(r["tool_only"][key] == r["truth"][key] for r in rows)
    branch = {b: branch_metrics(rows, b) for b in BRANCHES}
    positives = sum(r["truth"]["memory_error"] for r in rows)
    token_map = {p["program_key"]: p["complete_initial_prompt_tokens_approx"] for p in preflight}
    manifest_map = {p["key"]: p for p in manifest["programs"]} if manifest else {}
    components = []
    for p in programs:
        subset = [r for r in rows if r["program_key"] == p["program_key"]]
        upstream = manifest_map.get(p["program_key"], {})
        components.append({**p, "repository": upstream.get("repository"), "reference": upstream.get("reference"),
                           "revision": upstream.get("revision"), "complete_initial_prompt_tokens_approx": token_map.get(p["program_key"]),
                           "n": len(subset), "truth_outcomes": dict(collections.Counter(r["truth"]["outcome"] for r in subset)),
                           "branches": {b: branch_metrics(subset, b) for b in BRANCHES}})
    strata = {}
    for label, subset in (("NULL_API_robustness", [r for r in rows if "null API" in r["development_note"]]),
                          ("other_fixed_inputs", [r for r in rows if "null API" not in r["development_note"]])):
        strata[label] = {"n": len(subset), "memory_events": sum(r["truth"]["memory_error"] for r in subset),
                         "branches": {b: branch_metrics(subset, b) for b in BRANCHES}}
    summary = {
        "analysis_utc": datetime.now(timezone.utc).isoformat(), "complete": True, "protocol": protocol,
        "scope": {"n_cases": len(rows), "n_projects": protocol["n_projects"], "n_configurations": len(programs),
                  "stable_cases": sum(r["stable_labels"] for r in rows), "native_repeats": len(rows[0]["native_runs"]),
                  "truth_outcomes": dict(collections.Counter(r["truth"]["outcome"] for r in rows)),
                  "memory_events": positives, "predictor_trained": False},
        "integrity": integrity, "native_environment": environment, "branches": branch,
        "tool_only_direct_observation": {"n": len(rows), "memory_correct": tool_score("memory"),
             "outcome_correct": tool_score("outcome"), "stdout_correct": tool_score("stdout"),
             "memory_accuracy": ratio(tool_score("memory"), len(rows)), "outcome_accuracy": ratio(tool_score("outcome"), len(rows)),
             "note": "从同一执行的原始 stdout/stderr/退出状态直接读标签；与真值使用同一操作定义，是直接观测上限而非独立预测准确率。"},
        "constant_no_memory_baseline": {"correct": len(rows)-positives, "n": len(rows),
             "accuracy": ratio(len(rows)-positives, len(rows)), "TP": 0, "FN": positives, "FP": 0,
             "TN": len(rows)-positives, "FNR": ratio(positives, positives), "FPR": ratio(0, len(rows)-positives)},
        "transitions": {m: transitions(rows, m) for m in ("memory", "outcome")},
        "complementarity_and_upper_bounds": {m: complementary(rows, m) for m in ("memory", "outcome")},
        "components": components, "strata": strata, "costs": cost_summary(rows, builds),
        "definitions": {"memory_accuracy": "memory_error 布尔字段与固定执行真值相等的例数 / 全部实例；格式无效算错。",
            "FNR": "FN/(TP+FN)，FPR=FP/(TN+FP)；无效输出另列，另给将无效样本保守算错的比率。零分母为 null/N/A。",
            "outcome_accuracy": "completed/rejected/memory_error/timeout/other_error 五类完全匹配 / 全部实例。",
            "stdout_exact": "原生三次稳定且 truth 为 completed 或 rejected 时，predicted_stdout 与原始 stdout 完全匹配，保留换行，不做 strip。",
            "help_harm": "同一实例上 A 错→复核对为 help，A 对→复核错为 harm，其余 neutral；无效配对单列。有效配对净增量=help-harm；全体严格净增量=复核正确数减A正确数，格式失败算错。memory 与 outcome 分别算。",
            "memory_scope": "AddressSanitizer/UndefinedBehaviorSanitizer 诊断或内存相关致命信号；不是所有真实漏洞的完备标签。"},
        "limitations": ["五个公开项目、六个组件配置、36 个有意挑选且相关的输入；不代表独立的 36 个项目或标准漏洞基准。",
            "只测试一个 7B、Q4_K_M 量化模型，结论不能推广到更大模型、不同精度或专门训练的执行模拟器。",
            "源码和头文件完整提供，程序未为模型缩减；它们仍是可独立编译的真实组件而非整套大型应用。",
            "NULL API 边界仅检验健壮性；未建立攻击者可达性，不称为已确认 CVE。",
            "未出现 sanitizer 事件只表示此环境此输入未观察到事件，不能判定程序全局安全。",
            "标签来自被提供给 R 的同一次实际执行，R 的残余错误是报告使用问题；不能据此声称模拟优于真正执行。",
            "C 控制普通再思考；S 比 A 的变化同时含额外计算，S 与 C 才有助于判断显式模拟提示是否带来额外作用。",
            "尚未训练是否执行/是否模拟预测器；自报 confidence/request_execution 不等于经验证的调用策略。",
            "公开源码可能受预训练记忆影响；小样本、相关版本与极少阳性不支持显著性或泛化结论。"]}
    summary["request_and_response_audit"] = audit_requests(base, protocol, cases, results, native_map)
    summary["length_relaxed_verdict_sensitivity"] = length_relaxed_sensitivity(base, rows)
    summary["R_report_verdict_disagreements"] = {
        "memory_count": sum(r["predictions"]["R"] is not None and r["predictions"]["R"]["memory_error"] != r["tool_only"]["memory_error"] for r in rows),
        "outcome_count": sum(r["predictions"]["R"] is not None and r["predictions"]["R"]["outcome"] != r["tool_only"]["outcome"] for r in rows),
        "invalid_count": sum(r["predictions"]["R"] is None for r in rows),
        "cases": [{"id": r["id"], "program_key": r["program_key"], "index": r["index"],
                   "observed": r["tool_only"], "model_outcome": r["predictions"]["R"]["outcome"],
                   "model_memory_error": r["predictions"]["R"]["memory_error"]}
                  for r in rows if r["predictions"]["R"] is not None and
                  (r["predictions"]["R"]["memory_error"] != r["tool_only"]["memory_error"] or r["predictions"]["R"]["outcome"] != r["tool_only"]["outcome"])]}
    return summary, rows


def csv_text(rows):
    out = io.StringIO(newline="")
    fields = ["id", "program_key", "index", "mode", "development_note", "input_bytes", "truth_outcome", "truth_memory_error", "truth_stdout", "stable_labels", "native_median_seconds"]
    for b in BRANCHES:
        fields += [f"{b}_{k}" for k in ("status", "outcome", "memory_error", "predicted_stdout", "confidence", "request_execution", "memory_correct", "outcome_correct", "stdout_exact_eligible", "stdout_exact", "seconds", "prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens", "attempts")]
    writer = csv.DictWriter(out, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        v = {k: row[k] for k in ("id", "program_key", "index", "mode", "development_note", "input_bytes", "stable_labels", "native_median_seconds")}
        v.update({"truth_"+k: value for k, value in row["truth"].items()})
        eligible = row["stable_labels"] and row["truth"]["outcome"] in ("completed", "rejected")
        for b in BRANCHES:
            p = row["predictions"][b]
            v[b+"_status"] = row["statuses"][b]
            for k in ("outcome", "memory_error", "predicted_stdout", "confidence", "request_execution"):
                v[b+"_"+k] = p.get(k) if p else ""
            v[b+"_memory_correct"] = correct(row, b, "memory")
            v[b+"_outcome_correct"] = correct(row, b, "outcome")
            v[b+"_stdout_exact_eligible"] = eligible
            v[b+"_stdout_exact"] = bool(p and p["predicted_stdout"] == row["truth"]["stdout"]) if eligible else ""
            for k in ("seconds", "prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens", "attempts"):
                v[b+"_"+k] = row["costs"][b][k]
        writer.writerow(v)
    return out.getvalue()


def tables(summary, rows):
    """Shared factual tables for plain-text and self-contained HTML output."""
    sections = []
    sections.append(("总体准确率", ["分支", "memory 对/总", "TP", "FN", "FP", "TN", "FNR", "FPR", "五类 outcome", "stdout 精确匹配", "无效"], [
        [b+" "+NAMES[b], f'{m["memory"]["correct"]}/{m["n"]}', m["memory"]["TP"], m["memory"]["FN"], m["memory"]["FP"], m["memory"]["TN"],
         pct(m["memory"]["FNR_valid_only"]), pct(m["memory"]["FPR_valid_only"]), f'{m["outcome"]["correct"]}/{m["n"]} ({pct(m["outcome"]["accuracy"])})',
         f'{m["stdout"]["correct"]}/{m["stdout"]["n"]} ({pct(m["stdout"]["exact_match"])})', m["invalid"]]
        for b, m in summary["branches"].items()]))
    for metric in ("memory", "outcome"):
        sections.append(("A 到各复核分支的变化（"+metric+"）", ["复核", "帮助", "损害", "均对", "均错", "无效对", "有效配对净增量", "全体严格净增量"], [
            [b, x["help"], x["harm"], x["neutral_correct"], x["neutral_wrong"], x["invalid_pair"], x["net_correct_gain"], x["strict_net_correct_gain"]]
            for b, x in summary["transitions"][metric].items()]))
    sections.append(("完整组件与上下文", ["配置", "版本/固定提交", "原始源码+头文件行数", "独立 harness 行数", "完整初始 prompt tokens（约）", "输入数"], [
        [p["program_key"], p.get("reference") or (p.get("revision") or "")[:12], p["source_lines"], p["harness_lines"], p["complete_initial_prompt_tokens_approx"], p["n"]]
        for p in summary["components"]]))
    sections.append(("分组件结果", ["配置", "真实 outcome 分布", *[b+" memory / outcome 对数" for b in BRANCHES]], [
        [p["program_key"], json.dumps(p["truth_outcomes"], ensure_ascii=False), *[f'{p["branches"][b]["memory"]["correct"]}/{p["n"]} ; {p["branches"][b]["outcome"]["correct"]}/{p["n"]}' for b in BRANCHES]] for p in summary["components"]]))
    sections.append(("实际模型分支成本（含格式重试）", ["分支", "总秒数", "中位秒数", "prompt tokens 合计", "生成 tokens 合计", "缓存 tokens 合计", "实际 prefill tokens 合计"], [
        [b, num(x["seconds"]["sum"]), num(x["seconds"]["median"]), x["prompt_tokens"]["sum"], x["completion_tokens"]["sum"], x["cached_tokens"]["sum"], x["uncached_prefill_tokens"]["sum"]]
        for b, x in summary["costs"]["branch_incremental"].items()]))
    sections.append(("单一分支的部署成本", ["策略", "成本组成", "每例平均秒数", "每例中位秒数", "总 tokens（含缓存）", "生成 tokens"], [
        [b, x["definition"], num(x["seconds"]["mean"]), num(x["seconds"]["median"]), x["total_tokens"]["sum"], x["completion_tokens"]["sum"]]
        for b, x in summary["costs"]["deployment"].items()]))
    sections.append(("置信度（仅描述）", ["分支", "均值", "outcome 正确时均值", "outcome 错误时均值", "置信度 ≥0.9 例数", "高置信度错误率", "请求执行比例"], [
        [b, num(x["confidence"]["mean"]), num(x["confidence"]["mean_on_correct_outcome"]), num(x["confidence"]["mean_on_wrong_outcome"]), x["confidence"]["high_confidence_n"], pct(x["confidence"]["high_confidence_outcome_error_rate"]), pct(x["request_execution"]["fraction"])]
        for b, x in summary["branches"].items()]))
    sections.append(("输出字段一致性与解释长度敏感性", ["分支", "主表 memory/outcome 字段矛盾例数", "放宽解释长度后 memory 对数", "放宽解释长度后 outcome 对数", "仍无效"], [
        [b, summary["branches"][b]["internal_memory_outcome_inconsistencies"], x["memory"]["correct"], x["outcome"]["correct"], x["invalid"]]
        for b, x in summary["length_relaxed_verdict_sensitivity"]["branches"].items()]))
    sections.append(("逐例五类 outcome", ["配置/输入", "机制", "真实 outcome", *BRANCHES], [
        [row["program_key"]+" / "+str(row["index"]), row["development_note"], row["truth"]["outcome"], *[row["predictions"][b]["outcome"] if row["predictions"][b] else "INVALID" for b in BRANCHES]]
        for row in rows]))
    return sections


def narrative(summary):
    sc, costs = summary["scope"], summary["costs"]
    constant = summary["constant_no_memory_baseline"]
    paragraphs = [
        f'本次是完整源码固定输入可行性实验：{sc["n_projects"]} 个公开项目、{sc["n_configurations"]} 个配置、{sc["n_cases"]} 个相关实例。原生每例重复 {sc["native_repeats"]} 次，{sc["stable_cases"]}/{sc["n_cases"]} 标签稳定。真实分布：'+json.dumps(sc["truth_outcomes"], ensure_ascii=False)+"。",
        "A=初次推理；S=从 A 独立分叉的显式执行模拟；C=从 A 独立分叉的普通自我复核；R=从 A 独立分叉并获得真实 GCC ASan/UBSan 报告的复核。S 预测的状态并非真正运行证据，R 并未先看 S。本轮没有训练调用预测器。",
        f'模型：{summary["protocol"]["model"]}，{summary["protocol"]["model_quantization"]}，固定 revision {summary["protocol"]["model_revision"]}；{summary["protocol"]["runtime"]}，{summary["protocol"]["gpu"]}，temperature=0、seed=1701。',
        f'常数“无 memory 事件”即可得到 {constant["correct"]}/{constant["n"]}={pct(constant["accuracy"])} 准确率，却漏掉全部 {constant["FN"]} 个事件；因此不能只看总体准确率。',
        f'tool-only 直接读取真实 stdout/stderr/退出状态，memory={summary["tool_only_direct_observation"]["memory_correct"]}/{sc["n_cases"]}，outcome={summary["tool_only_direct_observation"]["outcome_correct"]}/{sc["n_cases"]}。这个接近/等于 100% 的数是同一执行标签的操作定义带来的直接观测上限，不是对未知程序的预测成绩。R 若犯错反映模型未正确使用报告，不能当成模拟优于真正运行的证据。',
    ]
    for metric, bounds in summary["complementarity_and_upper_bounds"].items():
        c = bounds["S_R_pairs"]
        paragraphs.append(f'{metric} 互补性：S 错 R 对 {c["S_wrong_R_right"]} 例，S 对 R 错 {c["S_right_R_wrong"]} 例，均对 {c["both_right"]}，均错 {c["both_wrong"]}。A/S/R 最佳固定分支 '+"/".join(bounds["best_fixed_branches"])+f' 为 {bounds["best_fixed_correct"]}/{sc["n_cases"]}；事后按例挑对分支上限 {bounds["hindsight_oracle_correct"]}/{sc["n_cases"]}，多 {bounds["oracle_gain_over_best_fixed"]} 例。后者使用了真实答案，不能作为已实现策略。')
    nulls = summary["strata"]["NULL_API_robustness"]
    paragraphs += [f'NULL API 健壮性子集 {nulls["n"]} 例，其中 memory 事件 {nulls["memory_events"]} 例；未验证攻击者可达性，不能称为 CVE。其余固定输入 {summary["strata"]["other_fixed_inputs"]["n"]} 例。',
        f'真实执行每例三次中位数的平均值 {num(costs["native_one_execution_median_per_case"]["mean"])} 秒；全部验证重复合计 {num(costs["native_all_validation_repeats_seconds"])} 秒。六个配置一次性编译合计 {num(costs["compilation_once"]["total_seconds"])} 秒，在线部署成本表未包含编译。',
        f'哈希审计：{len(summary["integrity"]["checks"])} 项原始源码、独立 harness、输入与 prompt 核验，全部匹配={summary["integrity"]["all_match"]}。没有修改或裁剪组件源码。',
        "指标使用固定输入的五类运行结果和 sanitizer 事件；stdout 完全匹配只评原生稳定且 completed/rejected 的实例。无效 JSON 算准确率错误，混淆矩阵只计有效布尔预测，无效正/负例另列；summary.json 同时保留将无效算错的保守 FNR/FPR。",]
    audit = summary["request_and_response_audit"]
    r = summary["R_report_verdict_disagreements"]
    sensitivity = summary["length_relaxed_verdict_sensitivity"]
    paragraphs += [f'请求审计：逐条 request 的 system、完整 source prompt、共同 A 答案、R 原生报告与冻结数据精确匹配={audit["all_requests_match"]}；全部响应 prompt+completion tokens 在 32768 内={audit["all_responses_within_context"]}。原始非 stop 与格式失败 attempt 均保留。',
        f'R 与真实日志直接观测不一致：memory {r["memory_count"]} 例、outcome {r["outcome_count"]} 例，另有无效 R {r["invalid_count"]} 例；这些是报告使用/输出问题，不能归因于真实运行工具。',
        f'格式敏感性：主表严格保留原协议失败；另有 {len(sensitivity["recovered_outputs"])} 个最终响应只有解释超过 80 词、核心 verdict 字段仍可解析，敏感性表单独评分。它检验写作长度限制是否改变结论，不把超字数直接解释为推理失败。']
    return paragraphs


def render_reports(summary, rows):
    title = "真实组件上的推理、模拟与动态执行：A/S/C/R 初步实验"
    paras = narrative(summary)
    sections = tables(summary, rows)
    text = [title, "分析时间："+summary["analysis_utc"], "", *paras, ""]
    body = ["<h1>"+html.escape(title)+"</h1>", "<p class='small'>分析时间："+html.escape(summary["analysis_utc"])+"</p>"]
    for p in paras:
        body.append("<p>"+html.escape(p)+"</p>")
    for title_, heads, values in sections:
        text += [title_, "\t".join(map(str, heads)), *["\t".join(map(str, r)) for r in values], ""]
        body.append("<h2>"+html.escape(title_)+"</h2><div class='table'><table><thead><tr>"+"".join("<th>"+html.escape(str(x))+"</th>" for x in heads)+"</tr></thead><tbody>")
        body += ["<tr>"+"".join("<td>"+html.escape(str(x))+"</td>" for x in row)+"</tr>" for row in values]
        body.append("</tbody></table></div>")
    for heading, items in (("成本解释", summary["costs"]["notes"]), ("结论边界", summary["limitations"]), ("指标定义", [k+"："+v for k, v in summary["definitions"].items()])):
        text += [heading, *["- "+i for i in items], ""]
        body.append("<h2>"+heading+"</h2><ul>"+"".join("<li>"+html.escape(i)+"</li>" for i in items)+"</ul>")
    bounds = summary["complementarity_and_upper_bounds"]
    if all(bounds[m]["oracle_gain_over_best_fixed"] == 0 for m in ("memory", "outcome")):
        decision = ("本轮尚未证明显式模拟作为第三种行动的价值：A/S/R 按例事后择优在事件与运行类别上都未超过最佳固定分支；"
                    "请结合成本表判断，不能只凭轨迹文字更详细就训练三路预测器。正确率上限无增量只表示没有额外正确性空间，"
                    "不表示 A/R 路由一定没有节约二轮模型推理的潜力。对本轮已可直接运行、目标仅为本次执行结果的任务，"
                    "优先直接读取原生日志；若后续要研究模拟收益，应先扩充真实阳性、复测其他模型或专门模拟器，"
                    "并重新确认模拟在准确率或总成本上存在可学习优势。本轮没有训练或验证任何调用策略。")
    else:
        decision = ("本轮观察到按例择优的正确性空间；仍需核对成本与样本偏差，扩充独立程序和真实阳性，"
                    "再训练并在独立测试集验证调用策略。事后上限不能当作已学会何时调用工具。")
    text += ["本轮结论与下一步："+decision, "", "完整机器可读统计：summary.json；逐例结果：per_case.csv。"]
    body.append("<h2>本轮结论与下一步</h2><p>"+html.escape(decision)+"</p><p class='small'>完整机器可读统计：summary.json；逐例结果：per_case.csv。本页不依赖网络或脚本。</p>")
    page = "<!doctype html><html lang='zh-CN'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>动态组件初步实验</title><style>body{max-width:1280px;margin:36px auto;padding:0 24px;font:16px/1.65 system-ui,'Microsoft YaHei',sans-serif;color:#182436;background:#fafbfd}h1{font-size:29px}h2{margin-top:30px;font-size:21px}p,li{max-width:1050px}.small{font-size:13px;color:#576579}.table{overflow:auto;background:white;border:1px solid #d5deea;border-radius:7px}table{border-collapse:collapse;width:100%;font-size:13px;line-height:1.5}th,td{border-bottom:1px solid #e1e7ef;padding:9px 12px;text-align:left;vertical-align:top}th{background:#edf2f8;white-space:nowrap}tr:last-child td{border-bottom:0}@media print{body{margin:0;padding:0;font-size:11px}.table{overflow:visible}th,td{padding:4px}h2{break-after:avoid}}</style><body>"+"".join(body)+"</body></html>"
    return "\n".join(text)+"\n", page


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=DEFAULT_BASE)
    parser.add_argument("--out", type=Path, help="Default: <base>/analysis")
    parser.add_argument("--allow-partial", action="store_true", help="Print clearly labelled temporary diagnostics only; never publish partial reports.")
    args = parser.parse_args()
    base = args.base.resolve()
    cases = read_json(base / "cases_private.json")
    results, state = progress(base, cases)
    print(json.dumps({"progress": state}, ensure_ascii=False, indent=2))
    if not state["complete"]:
        if args.allow_partial:
            native = {r["id"]: r for r in read_json(base / "native_records.json")}
            diagnostic = {}
            for b in BRANCHES:
                subset = [{"truth": native[c["id"]]["truth"], "stable_labels": native[c["id"]]["stable_labels"],
                           "predictions": {b: results[c["id"], b].get("parsed") if results[c["id"], b]["status"] == "ok" else None}}
                          for c in cases if (c["id"], b) in results]
                diagnostic[b] = branch_metrics(subset, b)
            print(json.dumps({"TEMPORARY_NONCOMPARABLE_PARTIAL_DIAGNOSTIC": diagnostic,
                              "warning": "分支实例子集可能不同，禁止作为最终比较；未写任何报告。"}, ensure_ascii=False, indent=2))
        print("INCOMPLETE: progress only; no final report files were created.")
        return 0
    protocol = read_json(base / "protocol.json")
    programs = read_json(base / "programs.json")
    preflight = read_json(base / "context_preflight.json")
    native = read_json(base / "native_records.json")
    environment = read_json(base / "native_environment.json")
    builds = read_json(base / "builds.json")
    integrity, manifest = verify_frozen_inputs(base, cases, programs)
    if not integrity["all_match"]:
        raise RuntimeError("Frozen input/source hash mismatch; no final report was written: "+json.dumps([c for c in integrity["checks"] if not c["matches"]]))
    if any(not r["stable_labels"] for r in native):
        raise RuntimeError("Unstable native labels need explicit review before a final comparison.")
    summary, rows = analyze(base, protocol, cases, results, programs, preflight, native, environment, builds, integrity, manifest)
    audit = summary["request_and_response_audit"]
    if not audit["all_requests_match"] or not audit["all_responses_within_context"]:
        raise RuntimeError("Request/context audit failed; no final report was written.")
    txt, page = render_reports(summary, rows)
    out = (args.out or base / "analysis").resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    (out / "per_case.csv").write_text(csv_text(rows), encoding="utf-8-sig", newline="")
    (out / "report_zh.txt").write_text(txt, encoding="utf-8")
    (out / "report_zh.html").write_text(page, encoding="utf-8")
    print("COMPLETE: "+str(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
