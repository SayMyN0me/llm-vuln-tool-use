"""Analyze the dynamic-budget study without executing targets or calling models.

The final report requires terminal results for every frozen case and branch.
Partial work is published only under analysis/partial.  All policy latencies are
offline compositions, never claims of measured live routing speedups.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import math
import random
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "results/dynamic_budget_2026_11_09"
BRANCHES = ("A", "C", "C2", "R", "D", "S_plain", "S_mg", "E_report")
OUTCOMES = ("completed", "rejected", "memory_error", "timeout", "other_error")
NAMES = {"A": "直接预测", "C": "普通复核", "C2": "两阶段普通复核", "R": "真实动态报告后复核",
         "D": "真实报告后一次判断", "S_plain": "仅要求模拟",
         "S_mg": "分解与逐步模拟", "E_report": "模拟工具报告后判断"}
RATES = (0.0, 0.25, 0.5, 0.75, 1.0)
LAMBDAS = (0.0, 0.01, 0.05, 0.1)
MODEL_SHA256 = "509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c"
DESIGN = {
    "status": "exploratory_small_sample_not_confirmatory",
    "primary_target": "five-class fixed-input outcome, strict accuracy",
    "utility": "help=A wrong/R right; harm=A right/R wrong; neutral=otherwise, only valid A/R/truth",
    "outer_split": "leave one complete project out; related versions/inputs never cross projects",
    "inner_split": "leave one project out within outer training only",
    "training_gate": {"minimum_per_required_class": 5, "minimum_projects_per_required_class": 2,
                      "note": "exploratory feasibility gate, not sufficient statistical power"},
    "features": "pre-tool A outcome/confidence/request/explanation length; source/input sizes; no report/label/project features",
    "hidden_features": "optional full-cohort verified pre-tool same-model vectors, separate cost included",
    "classifier": "StandardScaler + L2 LogisticRegression(C=1,lbfgs,max_iter=2000,class_weight=None)",
    "binary": "help versus nonhelp; inner OOF threshold maximizing policy accuracy, then fewer calls, then higher threshold",
    "three_class": "help/harm/neutral; call when P(help)-P(harm)>0",
    "cost_penalties": {"lambda_values": list(LAMBDAS),
                       "rule": "three-class score > lambda * outer TRAINING-fold mean incremental(native+R) cost; no test future costs",
                       "selection": "report all prespecified lambda values; never select winner on outer test"},
    "fallback": "retain A if training gate fails; explicitly report trained test coverage",
    "budgets": list(RATES),
    "ranking": "within each held-out project, fixed batch quotas; no outer label-based threshold selection",
    "random_baseline": "100 fixed seeds 1701..1800, exactly matched per-project quotas",
    "cost": "A once + selected final/stage calls + one native run; feature pass only for trained heads; training excluded",
    "cost_matching": "equal call count is not equal total time; plot actual composed costs, no manufactured delay",
}
UNKNOWN_SENSITIVITY_DESIGN = {
    "status": "posthoc_exploratory_sensitivity_not_preregistered_confirmation",
    "timing": "Added after the first acquired model outputs included a legal A=unknown followed by a known R outcome.",
    "preserved_primary": "Known-outcome-only utility and all original controller_design.json rules stay unchanged.",
    "additional_utility": "Only status=ok A/R with one of the five known outcomes or legal unknown; unknown is wrong under strict accuracy; formatting failures remain excluded.",
    "same_training": "Identical primary LOPO/inner threshold/gates/features/budgets/lambda settings, only utility eligibility changes.",
    "simple_baselines": {"Model_request": "Call R iff the pre-tool valid A request_execution flag is true.",
                         "Unknown_escalate": "Call R iff the pre-tool valid A outcome equals unknown."},
    "output": "Separate analysis/unknown_sensitivity; never replace primary labels, scores or model outputs.",
}
OUTPUT_DIAGNOSTIC_DESIGN = {
    "status": "posthoc_exploratory_diagnostics_no_rescoring",
    "timing": "Added after acquired S_mg/E_report outputs contained completed with REJECT-prefixed stdout.",
    "outcome_stdout_contradictions": "Count completed + stdout starting REJECT, or rejected + stdout starting OK; do not apply this rule to sanitizer/memory outcomes.",
    "E_report_consumption": "On native completed/rejected cases, count explicitly parseable simulated returncode and stdout both matching the real run while final outcome is wrong.",
    "preserved": "Raw outputs, primary strict accuracy, utility labels, controller design and thresholds are unchanged.",
}


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def safe_number(value, default=0.0):
    return float(value) if type(value) in (int, float) and math.isfinite(value) else default


def ratio(n, d):
    return n / d if d else None


def stats(values):
    values = [float(x) for x in values]
    if not values:
        return {"n": 0, "sum": 0.0, "mean": None, "median": None, "p95": None}
    return {"n": len(values), "sum": sum(values), "mean": statistics.mean(values),
            "median": statistics.median(values), "p95": sorted(values)[math.ceil(.95 * len(values)) - 1]}


def pct(value):
    return "N/A" if value is None else f"{100 * value:.1f}%"


def num(value):
    return "N/A" if value is None else f"{value:.3f}"


def prediction(result):
    return result.get("parsed", {}) if result.get("status") == "ok" else {}


def valid_outcome(pred):
    return pred.get("outcome") in OUTCOMES


def correct(row, pred, metric="outcome"):
    if not row["truth_usable"]:
        return False
    if metric == "outcome":
        return valid_outcome(pred) and pred["outcome"] == row["truth"]["outcome"]
    return type(pred.get("memory_error")) is bool and pred["memory_error"] == row["truth"]["memory_error"]


def utility(row):
    a, r = row["predictions"]["A"], row["predictions"]["R"]
    if not row["truth_usable"] or not valid_outcome(a) or not valid_outcome(r):
        return None
    ca, cr = correct(row, a), correct(row, r)
    return "help" if not ca and cr else "harm" if ca and not cr else "neutral"


def unknown_inclusive_utility(row):
    a, r = row["predictions"]["A"], row["predictions"]["R"]
    if not row["truth_usable"] or row["results"]["A"].get("status") != "ok" or row["results"]["R"].get("status") != "ok":
        return None
    if a.get("outcome") not in (*OUTCOMES, "unknown") or r.get("outcome") not in (*OUTCOMES, "unknown"):
        return None
    ca, cr = correct(row, a), correct(row, r)
    return "help" if not ca and cr else "harm" if ca and not cr else "neutral"


def telemetry(result):
    """Stage records are extra unless the runner explicitly marks inclusion."""
    attempts = result.get("attempts", [])
    final_seconds = safe_number(result.get("seconds"), sum(safe_number(a.get("seconds")) for a in attempts))
    stages = result.get("stage_costs", [])
    stage_seconds = sum(safe_number(s.get("seconds")) for s in stages)
    seconds = final_seconds if result.get("stage_costs_included_in_seconds") else final_seconds + stage_seconds
    usage = collections.Counter()
    for item in attempts:
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            usage[key] += int(safe_number(item.get("usage", {}).get(key)))
    # A stage's usage covers its own retries; stage costs never contain A.
    for stage in stages:
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            usage[key] += int(safe_number(stage.get("usage", {}).get(key)))
    return {"seconds": seconds, "final_seconds": final_seconds, "stage_seconds": stage_seconds,
            "prompt_tokens": usage["prompt_tokens"], "completion_tokens": usage["completion_tokens"],
            "n_final_attempts": len(attempts), "n_stages": len(stages)}


def workflow_cost(row, branch):
    native = row["native_seconds"] if branch in ("R", "D") else 0.0
    a = row["telemetry"]["A"]["seconds"] if branch not in ("A", "D") else 0.0
    return a + row["telemetry"][branch]["seconds"] + native


def metrics(rows, predictions, calls=None, costs=None):
    n = len(rows)
    confusion = collections.Counter()
    mem = collections.Counter()
    inv_pos = inv_neg = stdout_n = stdout_correct = contradictions = unknown = stdout_contradictions = 0
    for row, pred in zip(rows, predictions):
        truth = row["truth"]
        outcome = pred.get("outcome", "INVALID")
        if not valid_outcome(pred):
            unknown += 1
        if row["truth_usable"]:
            confusion[truth["outcome"], outcome] += 1
        target = truth.get("memory_error")
        observed = pred.get("memory_error")
        if row["truth_usable"] and type(observed) is bool:
            mem["TP" if target and observed else "FN" if target else "FP" if observed else "TN"] += 1
        elif target is True:
            inv_pos += 1
        elif target is False:
            inv_neg += 1
        if row["truth_usable"] and truth["outcome"] in ("completed", "rejected"):
            stdout_n += 1
            stdout_correct += isinstance(pred.get("predicted_stdout"), str) and pred["predicted_stdout"] == truth.get("stdout")
        if valid_outcome(pred) and type(observed) is bool:
            contradictions += (outcome == "memory_error") != observed
        stdout = pred.get("predicted_stdout")
        if isinstance(stdout, str):
            stdout_contradictions += outcome == "completed" and stdout.startswith("REJECT") or outcome == "rejected" and stdout.startswith("OK")
    outcome_correct = sum(correct(row, pred) for row, pred in zip(rows, predictions))
    memory_correct = sum(correct(row, pred, "memory") for row, pred in zip(rows, predictions))
    transitions = collections.Counter()
    for row, pred in zip(rows, predictions):
        ca, cb = correct(row, row["predictions"]["A"]), correct(row, pred)
        transitions["help" if not ca and cb else "harm" if ca and not cb else "both_correct" if ca else "both_wrong"] += 1
    paired = collections.defaultdict(list)
    for row, pred in zip(rows, predictions):
        if row.get("pair_id"):
            paired[row["pair_id"]].append((row, pred))
    # Only actual two-view pairs declared in the source manifest count as pairs.
    valid_pairs = [items for items in paired.values() if len(items) == 2]
    pair_correct = sum(all(correct(r, p) for r, p in items) for items in valid_pairs)
    result = {"n": n, "outcome_correct": outcome_correct, "outcome_accuracy": ratio(outcome_correct, n),
              "memory_correct": memory_correct, "memory_accuracy": ratio(memory_correct, n),
              "outcome_unknown_or_invalid": unknown, "native_truth_unusable": sum(not r["truth_usable"] for r in rows),
              "memory_confusion": {key: mem[key] for key in ("TP", "FN", "FP", "TN")},
              "memory_invalid_positive": inv_pos, "memory_invalid_negative": inv_neg,
              "memory_FNR_valid": ratio(mem["FN"], mem["TP"] + mem["FN"]),
              "memory_FPR_valid": ratio(mem["FP"], mem["TN"] + mem["FP"]),
              "memory_FNR_strict": ratio(mem["FN"] + inv_pos, mem["TP"] + mem["FN"] + inv_pos),
              "memory_FPR_strict": ratio(mem["FP"] + inv_neg, mem["TN"] + mem["FP"] + inv_neg),
              "stdout_correct": stdout_correct, "stdout_eligible": stdout_n, "stdout_exact": ratio(stdout_correct, stdout_n),
              "outcome_memory_contradictions": contradictions, "A_transitions": dict(transitions),
              "outcome_stdout_contradictions": stdout_contradictions,
              "outcome_confusion": [{"truth": t, "prediction": p, "count": c} for (t, p), c in sorted(confusion.items())],
              "declared_pairs": len(valid_pairs), "pair_both_outcome_correct": pair_correct,
              "pair_both_outcome_correct_rate": ratio(pair_correct, len(valid_pairs))}
    if calls is not None:
        result.update(calls=sum(calls), call_rate=ratio(sum(calls), n),
                      called_utility=dict(collections.Counter(row["utility"] or "undefined" for row, call in zip(rows, calls) if call)))
    if costs is not None:
        result["workflow_seconds"] = stats(costs)
    return result


def read_study(base, required=BRANCHES):
    cases = load(base / "cases.json")
    if isinstance(cases, dict):
        cases = cases["cases"]
    native_list = load(base / "native_records.json") if (base / "native_records.json").exists() else []
    if isinstance(native_list, dict):
        native_list = native_list.get("records", [])
    native = {row["id"]: row for row in native_list}
    rows, missing, corrupt = [], [], []
    source_checks = {}
    for case in cases:
        ident = case["id"]
        real = native.get(ident, {})
        if not real:
            missing.append(ident + "/native")
        truth = real.get("truth", {})
        usable = real.get("stable_labels", False) and truth.get("outcome") in OUTCOMES and type(truth.get("memory_error")) is bool
        data = {}
        for branch in required:
            path = base / "model_raw" / ident / branch / "result.json"
            if not path.exists():
                missing.append(ident + "/" + branch)
                data[branch] = {"status": "missing", "seconds": 0}
                continue
            try:
                result = load(path)
                if not isinstance(result.get("status"), str):
                    raise ValueError("result lacks terminal status")
                if result["status"] in ("running", "started", "pending"):
                    missing.append(ident + "/" + branch)
                if result["status"] == "ok" and not isinstance(result.get("parsed"), dict):
                    raise ValueError("ok result lacks parsed object")
                data[branch] = result
            except (ValueError, OSError, TypeError) as exc:
                corrupt.append({"id": ident, "branch": branch, "error": str(exc)})
                data[branch] = {"status": "corrupt", "seconds": 0}
        for source in case.get("source_files", []):
            source_path = ROOT / source["path"]
            if str(source_path) not in source_checks:
                actual = hashlib.sha256(source_path.read_bytes()).hexdigest() if source_path.exists() else None
                source_checks[str(source_path)] = {"path": str(source_path), "matches": actual == source.get("sha256")}
        input_path = ROOT / case.get("input_path", "MISSING")
        input_sha = case.get("input_descriptor", {}).get("sha256")
        if input_sha:
            source_checks[str(input_path)] = {"path": str(input_path), "matches": input_path.exists() and hashlib.sha256(input_path.read_bytes()).hexdigest() == input_sha}
        native_secs = real.get("warm_execution_seconds")
        if native_secs is None:
            native_secs = statistics.median([safe_number(run.get("seconds")) for run in real.get("runs", [])]) if real.get("runs") else 0.0
        project = case.get("project", case.get("group_id", case.get("program_key", "unknown")))
        row = {"id": ident, "project": project, "group_id": case.get("group_id", project),
               "program_key": case.get("program_key", project), "pair_id": case.get("pair_id"), "case": case,
               "truth": truth, "truth_usable": bool(usable), "native": real, "native_seconds": safe_number(native_secs),
               "build_seconds": safe_number(real.get("build_seconds")), "results": data,
               "predictions": {b: prediction(data[b]) for b in required},
               "telemetry": {b: telemetry(data[b]) for b in required}}
        row["utility"] = utility(row)
        rows.append(row)
    return rows, {"complete": not missing and not corrupt and bool(rows), "n_cases": len(rows), "required_branches": list(required),
                  "n_projects": len({r["project"] for r in rows}), "missing": missing, "corrupt": corrupt,
                  "source_input_hash_checks": list(source_checks.values()),
                  "all_source_input_hashes_match": all(c["matches"] for c in source_checks.values())}


def cheap_features(row):
    pred = row["predictions"]["A"]
    case = row["case"]
    outcome = pred.get("outcome")
    return ([float(outcome == value) for value in (*OUTCOMES, "unknown")] +
            [safe_number(pred.get("confidence"), -1), float(pred.get("request_execution") is True),
             math.log1p(len(str(pred.get("explanation", "")))),
             math.log1p(safe_number(case.get("source_lines", case.get("source_line_count", 0)))),
             math.log1p(safe_number(case.get("input_descriptor", {}).get("length_bytes", 0))),
             math.log1p(len(json.dumps(pred.get("observations", []), ensure_ascii=False)))])


def learning_imports():
    sys.path.insert(0, str(ROOT / "vendor/static_utility_learning"))
    global np, Pipeline, StandardScaler, LogisticRegression, threadpool_limits
    import numpy as np
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.linear_model import LogisticRegression
    from threadpoolctl import threadpool_limits


def gate(rows, indices, head):
    classes = ("help", "nonhelp") if head == "binary" else ("help", "harm", "neutral")
    counts, groups = collections.Counter(), collections.defaultdict(set)
    for i in indices:
        label = rows[i]["utility"]
        if label is None:
            continue
        if head == "binary":
            label = "help" if label == "help" else "nonhelp"
        counts[label] += 1
        groups[label].add(rows[i]["project"])
    passed = all(counts[c] >= 5 and len(groups[c]) >= 2 for c in classes)
    return {"passed": passed, "class_counts": dict(counts), "projects_per_class": {c: len(groups[c]) for c in classes},
            "required_classes": list(classes), "minimum_count": 5, "minimum_projects": 2}


def fit_head(rows, X, indices, head):
    indices = [i for i in indices if rows[i]["utility"] is not None]
    labels = [rows[i]["utility"] if head == "three" else "help" if rows[i]["utility"] == "help" else "nonhelp" for i in indices]
    estimator = Pipeline([("scale", StandardScaler()), ("head", LogisticRegression(C=1, solver="lbfgs", max_iter=2000,
                                                                                  class_weight=None, random_state=1701))])
    estimator.fit(X[indices], labels)
    return estimator, indices


def score_head(estimator, X, indices, head):
    probabilities = estimator.predict_proba(X[indices])
    names = list(estimator.named_steps["head"].classes_)
    phelp = probabilities[:, names.index("help")]
    score = phelp if head == "binary" else phelp - probabilities[:, names.index("harm")]
    return score, [{name: float(probability) for name, probability in zip(names, pp)} for pp in probabilities]


def inner_threshold(rows, X, train, head):
    if head == "three":
        return 0.0, []
    scores = {}
    records = []
    for project in sorted({rows[i]["project"] for i in train}):
        fit = [i for i in train if rows[i]["project"] != project]
        val = [i for i in train if rows[i]["project"] == project]
        state = gate(rows, fit, head)
        record = {"validation_project": project, "train_ids": [rows[i]["id"] for i in fit],
                  "validation_ids": [rows[i]["id"] for i in val], "gate": state}
        assert {rows[i]["project"] for i in fit}.isdisjoint({rows[i]["project"] for i in val})
        if state["passed"]:
            estimator, _ = fit_head(rows, X, fit, head)
            prob, _ = score_head(estimator, X, val, head)
            scores.update(zip(val, map(float, prob)))
        records.append(record)
    # Failed inner folds retain A for every threshold; no validation rows disappear.
    best = None
    for threshold in [*map(lambda i: i / 20, range(21)), 1.01]:
        calls = [scores.get(i, -1.0) > threshold for i in train]
        total = sum(correct(rows[i], rows[i]["predictions"]["R" if call else "A"]) for i, call in zip(train, calls))
        objective = (total, -sum(calls), threshold)
        if best is None or objective > best[0]:
            best = objective, threshold
    return best[1], records


def controller(rows, X, feature_seconds, head, feature_name):
    n = len(rows)
    scores, calls, trained, probabilities, overhead = [None] * n, [False] * n, [False] * n, [None] * n, [0.0] * n
    folds = []
    training_incremental_cost = [None] * n
    training_start = time.perf_counter()
    for heldout in sorted({row["project"] for row in rows}):
        train = [i for i, row in enumerate(rows) if row["project"] != heldout]
        test = [i for i, row in enumerate(rows) if row["project"] == heldout]
        assert {rows[i]["project"] for i in train}.isdisjoint({rows[i]["project"] for i in test})
        state = gate(rows, train, head)
        record = {"heldout_project": heldout, "train_ids": [rows[i]["id"] for i in train],
                  "test_ids": [rows[i]["id"] for i in test], "gate": state, "threshold": None,
                  "fit_training_ids": [], "inner_folds": []}
        mean_increment = statistics.mean(rows[i]["telemetry"]["R"]["seconds"] + rows[i]["native_seconds"] for i in train)
        record["training_mean_incremental_R_seconds"] = mean_increment
        for i in test:
            training_incremental_cost[i] = mean_increment
        if state["passed"]:
            threshold, inner = inner_threshold(rows, X, train, head)
            estimator, fit_indices = fit_head(rows, X, train, head)
            started = time.perf_counter()
            values, probs = score_head(estimator, X, test, head)
            cpu = (time.perf_counter() - started) / len(test)
            for i, value, probability in zip(test, values, probs):
                scores[i], calls[i], trained[i], probabilities[i], overhead[i] = float(value), bool(value > threshold), True, probability, cpu
            record.update(threshold=threshold, inner_folds=inner, fit_training_ids=[rows[i]["id"] for i in fit_indices],
                          fit_classes=list(estimator.named_steps["head"].classes_),
                          fitted_model={"scaler_mean": estimator.named_steps["scale"].mean_.tolist(),
                                        "scaler_scale": estimator.named_steps["scale"].scale_.tolist(),
                                        "coef": estimator.named_steps["head"].coef_.tolist(),
                                        "intercept": estimator.named_steps["head"].intercept_.tolist(),
                                        "classes": list(estimator.named_steps["head"].classes_)})
        folds.append(record)
    preds = [row["predictions"]["R" if call else "A"] for row, call in zip(rows, calls)]
    costs = [workflow_cost(row, "R" if call else "A") + (feature_seconds[i] + overhead[i] if trained[i] else 0.0)
             for i, (row, call) in enumerate(zip(rows, calls))]
    result = metrics(rows, preds, calls, costs)
    result.update(head=head, feature_name=feature_name, trained_test_coverage=sum(trained), fallback_test_coverage=n - sum(trained),
                  folds=folds, training_and_evaluation_seconds=time.perf_counter() - training_start,
                  feature_cost=stats([feature_seconds[i] if trained[i] else 0.0 for i in range(n)]),
                  note="A constant Never fallback skips deployment feature extraction; offline acquisition remains separately recorded.")
    return result, {"scores": scores, "calls": calls, "trained": trained, "probabilities": probabilities,
                    "feature_seconds": feature_seconds, "routing_seconds": overhead,
                    "training_mean_incremental_R_seconds": training_incremental_cost}


def cost_penalty_policies(rows, internals):
    results = {}
    for name, detail in internals.items():
        if not name.endswith("_three"):
            continue
        for penalty in LAMBDAS:
            mask = [bool(trained and score > penalty * train_cost) for trained, score, train_cost in
                    zip(detail["trained"], detail["scores"], detail["training_mean_incremental_R_seconds"])]
            features = [(f + c) if trained else 0.0 for f, c, trained in
                        zip(detail["feature_seconds"], detail["routing_seconds"], detail["trained"])]
            metric = replay_mask(rows, mask, features)
            metric.update(lambda_value=penalty, trained_test_coverage=sum(detail["trained"]),
                          cost_source="Only outer training-fold mean(native + final/stage R); no held-out actual cost enters decision.",
                          calls_by_id={row["id"]: call for row, call in zip(rows, mask)})
            results[f"{name}_lambda_{penalty:g}"] = metric
    return results


def quota(groups, rate):
    """Largest-remainder allocation gives exactly round(rate*N) shared calls."""
    raw = {group: len(indices) * rate for group, indices in groups.items()}
    counts = {group: math.floor(value) for group, value in raw.items()}
    remaining = round(sum(len(indices) for indices in groups.values()) * rate) - sum(counts.values())
    for group in sorted(groups, key=lambda g: (-(raw[g] - counts[g]), str(g)))[:remaining]:
        counts[group] += 1
    return counts


def budget_mask(rows, rate, scores=None, seed=None):
    groups = collections.defaultdict(list)
    for i, row in enumerate(rows):
        groups[row["project"]].append(i)
    counts = quota(groups, rate)
    mask = [False] * len(rows)
    rng = random.Random(seed)
    for group, indices in sorted(groups.items()):
        if seed is not None:
            ordered = list(indices)
            rng.shuffle(ordered)
        else:
            ordered = sorted(indices, key=lambda i: (-scores[i], rows[i]["id"]))
        for i in ordered[:counts[group]]:
            mask[i] = True
    assert sum(mask) == round(rate * len(rows))
    return mask


def replay_mask(rows, mask, feature_costs=None):
    pred = [r["predictions"]["R" if call else "A"] for r, call in zip(rows, mask)]
    costs = [workflow_cost(r, "R" if call else "A") + (feature_costs[i] if feature_costs else 0.0)
             for i, (r, call) in enumerate(zip(rows, mask))]
    return metrics(rows, pred, mask, costs)


def budget_curves(rows, internals):
    curves = []
    cheap_scores = [-safe_number(r["predictions"]["A"].get("confidence"), 0) for r in rows]
    for rate in RATES:
        trials = [replay_mask(rows, budget_mask(rows, rate, seed=seed)) for seed in range(1701, 1801)]
        random_point = trials[0].copy()
        random_point.update(method="Random", rate=rate, trials=100,
                            outcome_accuracy=statistics.mean(x["outcome_accuracy"] for x in trials),
                            random_accuracy_min=min(x["outcome_accuracy"] for x in trials),
                            random_accuracy_max=max(x["outcome_accuracy"] for x in trials),
                            random_accuracy_sd=statistics.pstdev(x["outcome_accuracy"] for x in trials),
                            memory_accuracy=statistics.mean(x["memory_accuracy"] for x in trials),
                            memory_FNR_strict=statistics.mean(x["memory_FNR_strict"] for x in trials) if all(x["memory_FNR_strict"] is not None for x in trials) else None,
                            memory_FPR_strict=statistics.mean(x["memory_FPR_strict"] for x in trials) if all(x["memory_FPR_strict"] is not None for x in trials) else None,
                            workflow_seconds={"mean": statistics.mean(x["workflow_seconds"]["mean"] for x in trials)},
                            note="Other integer fields are seed1701 examples; accuracy/error rates/time are averages across 100 masks.")
        curves.append(random_point)
        point = replay_mask(rows, budget_mask(rows, rate, cheap_scores))
        point.update(method="Low_confidence", rate=rate, trained_test_coverage=None)
        curves.append(point)
        for name, detail in internals.items():
            coverage = sum(detail["trained"])
            if coverage != len(rows) and 0 < rate < 1:
                curves.append({"method": name, "rate": rate, "available": False, "trained_test_coverage": coverage,
                               "reason": "A matched ranking is undefined where the required head cannot be trained; no invented fallback scores."})
                continue
            # At endpoints the known constant policy needs no learned features.
            feature_costs = [f + c for f, c in zip(detail["feature_seconds"], detail["routing_seconds"])] if 0 < rate < 1 else None
            mask = [rate == 1] * len(rows) if rate in (0, 1) else budget_mask(rows, rate, detail["scores"])
            point = replay_mask(rows, mask, feature_costs)
            point.update(method=name, rate=rate, trained_test_coverage=coverage, available=True)
            if rate in (0, 1):
                point["endpoint_note"] = "Known constant A/R endpoint, no learned scores or feature pass needed."
            curves.append(point)
    return curves


def bootstrap_difference(rows, first, second, count=2000):
    groups = sorted({r["project"] for r in rows})
    by_group = {g: [i for i, r in enumerate(rows) if r["project"] == g] for g in groups}
    changes = [int(correct(r, p)) - int(correct(r, q)) for r, p, q in zip(rows, first, second)]
    rng = random.Random(1701)
    samples = []
    for _ in range(count):
        indices = [i for g in rng.choices(groups, k=len(groups)) for i in by_group[g]]
        samples.append(sum(changes[i] for i in indices) / len(indices))
    samples.sort()
    paired = collections.Counter("first_only_correct" if correct(r, p) and not correct(r, q) else
                                 "second_only_correct" if correct(r, q) and not correct(r, p) else
                                 "both_correct" if correct(r, p) else "both_wrong"
                                 for r, p, q in zip(rows, first, second))
    return {"mean_difference": statistics.mean(changes), "ci95": [samples[int(.025 * count)], samples[min(count - 1, int(.975 * count))]],
            "n_project_clusters": len(groups), "resamples": count, "paired_counts": dict(paired),
            "note": "Conditional on frozen OOF predictions, heads not retrained per bootstrap; five projects have limited inferential power."}


def optional_hidden(base, rows):
    paths = [base / "features" / (r["id"] + ".npy") for r in rows]
    if not all(p.exists() and p.with_suffix(".json").exists() for p in paths):
        return None, None, {"available": False, "reason": "Full-cohort verified hidden-state features not present."}
    vectors, seconds, checks = [], [], []
    for row, path in zip(rows, paths):
        meta = load(path.with_suffix(".json"))
        vector = np.load(path, allow_pickle=False)
        if vector.shape != (3584,) or vector.dtype != np.float32 or not np.isfinite(vector).all():
            raise RuntimeError("Invalid hidden vector: " + str(path))
        if meta.get("stage") not in ("pre_tool", "A_input", "before_A_answer") and not meta.get("input_stage", "").startswith("complete frozen A prompt"):
            raise RuntimeError("Hidden-state pre-tool provenance missing: " + str(path))
        expected_prompt = base / "prompts" / row["id"] / "A_formatted.txt"
        if not expected_prompt.exists():
            raise RuntimeError("Exact per-case frozen A_formatted.txt missing: " + str(expected_prompt))
        prompt_sha = hashlib.sha256(expected_prompt.read_bytes()).hexdigest()
        if meta.get("source_sha256", meta.get("formatted_sha256")) != prompt_sha:
            raise RuntimeError("Hidden-state prompt hash does not match this case's exact A input: " + str(path))
        if meta.get("model_sha256") != MODEL_SHA256:
            raise RuntimeError("Hidden-state model hash is not the study Qwen model: " + str(path))
        if meta.get("dimension", meta.get("dim")) != 3584:
            raise RuntimeError("Hidden-state metadata dimension must be 3584: " + str(path))
        expected = meta.get("state_sha256")
        if not expected or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError("Hidden-state hash mismatch: " + str(path))
        vectors.append(vector)
        seconds.append(safe_number(meta.get("seconds")))
        checks.append({"id": row["id"], "dimension": len(vector), "seconds": seconds[-1], "exact_A_prompt_sha256": prompt_sha,
                       "same_model_sha256": MODEL_SHA256, "state_sha256": expected})
    return np.asarray(vectors), seconds, {"available": True, "checks": checks,
                                       "note": "Same supplied pre-tool state pass charged to each learned deployment, no extra labels/reports as features."}


def write_csv(path, rows):
    keys = list(dict.fromkeys(k for row in rows for k in row))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for k, v in row.items()})


def simulated_report_fidelity(base, rows):
    """Score only explicitly parseable report fields, never infer unseen text."""
    details = []
    recognized = {"returncode", "stdout", "stderr", "timed_out", "outcome", "memory_error"}
    for row in rows:
        root = base / "model_raw" / row["id"] / "E_report"
        candidates = [root / "stage_plan" / "result.json"]
        candidates.extend(sorted(root.glob("*/result.json")))
        report_value = None
        source = None
        for path in dict.fromkeys(candidates):
            if not path.exists():
                continue
            stage = load(path)
            if stage.get("status") not in ("ok", "text_complete"):
                continue
            value = stage.get("parsed", stage.get("content"))
            if isinstance(value, dict):
                for key in ("simulated_report", "report", "runtime_report", "tool_report"):
                    if key in value:
                        value = value[key]
                        break
            if isinstance(value, str):
                text = value.strip()
                if text.startswith("```"):
                    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
                try:
                    value = json.loads(text)
                except ValueError:
                    continue
            if isinstance(value, dict) and recognized.intersection(value):
                report_value, source = value, str(path.relative_to(base))
                break
        value = {"id": row["id"], "parseable": report_value is not None, "source": source, "fields": {},
                 "requested_report_fields_present": bool(report_value is not None and all(k in report_value for k in ("returncode", "stdout", "stderr", "timed_out")))}
        if report_value is not None:
            actual = row["native"].get("feedback", {})
            truth = row["truth"]
            for key in ("returncode", "stdout", "timed_out"):
                expected_type = bool if key == "timed_out" else str if key == "stdout" else int
                if key in report_value and (type(report_value[key]) is expected_type or key == "returncode" and report_value[key] is None):
                    value["fields"][key] = {"prediction": report_value[key], "actual": actual.get(key), "correct": report_value[key] == actual.get(key)}
            if report_value.get("outcome") in OUTCOMES:
                value["fields"]["outcome"] = {"prediction": report_value["outcome"], "actual": truth.get("outcome"), "correct": report_value["outcome"] == truth.get("outcome")}
            if type(report_value.get("memory_error")) is bool:
                value["fields"]["memory_error"] = {"prediction": report_value["memory_error"], "actual": truth.get("memory_error"), "correct": report_value["memory_error"] == truth.get("memory_error")}
            if isinstance(report_value.get("stderr"), str):
                event = bool(re.search(r"ERROR:\s*AddressSanitizer:|SUMMARY:\s*AddressSanitizer:|AddressSanitizer:DEADLYSIGNAL|UndefinedBehaviorSanitizer:DEADLYSIGNAL|runtime error:", report_value["stderr"]))
                value["fields"]["stderr_event_marker"] = {"prediction": event, "actual": truth.get("memory_error"), "correct": event == truth.get("memory_error")}
        core_eligible = row.get("truth_usable", True) and row["truth"].get("outcome") in ("completed", "rejected") and all(k in value["fields"] for k in ("returncode", "stdout"))
        core_correct = bool(core_eligible and all(value["fields"][k]["correct"] for k in ("returncode", "stdout")))
        final_pred = row.get("predictions", {}).get("E_report", {})
        final_wrong = row["truth"].get("outcome") != final_pred.get("outcome")
        value.update(report_returncode_stdout_eligible=bool(core_eligible), report_returncode_stdout_correct=core_correct,
                     final_outcome=final_pred.get("outcome"),
                     final_status=row.get("results", {}).get("E_report", {}).get("status"),
                     report_returncode_stdout_correct_but_final_outcome_wrong=core_correct and final_wrong)
        details.append(value)
    field_scores = {}
    for field in sorted({key for value in details for key in value["fields"]}):
        eligible = [value["fields"][field] for value in details if field in value["fields"]]
        field_scores[field] = {"eligible": len(eligible), "correct": sum(x["correct"] for x in eligible),
                               "accuracy": ratio(sum(x["correct"] for x in eligible), len(eligible))}
    return {"n": len(rows), "parseable_reports": sum(x["parseable"] for x in details),
            "all_requested_report_fields_present": sum(x["requested_report_fields_present"] for x in details),
            "unparseable_or_missing_reports": sum(not x["parseable"] for x in details),
            "report_returncode_stdout_eligible": sum(x["report_returncode_stdout_eligible"] for x in details),
            "report_returncode_stdout_correct": sum(x["report_returncode_stdout_correct"] for x in details),
            "report_returncode_stdout_correct_but_final_outcome_wrong": sum(x["report_returncode_stdout_correct_but_final_outcome_wrong"] for x in details),
            "fields": field_scores, "per_case": details,
            "note": "Only literal JSON report fields are scored. Unparseable prose is not converted into invented outputs. stderr marker presence is an event-content check, not exact trace equivalence."}


def plots(output, curves, branches, observed=None):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return {"created": False, "reason": "matplotlib unavailable; numeric curves.csv/json retain all data"}
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))
    methods = list(dict.fromkeys(x["method"] for x in curves))
    for method in methods:
        points = [x for x in curves if x["method"] == method and x.get("outcome_accuracy") is not None]
        if not points:
            continue
        complete_curve = len(points) == len(RATES) and all(p.get("available", True) for p in points)
        if complete_curve:
            axes[0].plot([p["rate"] * 100 for p in points], [p["outcome_accuracy"] * 100 for p in points], marker="o", label=method)
            axes[1].plot([p["workflow_seconds"]["mean"] for p in points], [p["outcome_accuracy"] * 100 for p in points], marker="o", label=method)
        else:
            label = method + " (endpoints; no trained ranking)"
            axes[0].scatter([p["rate"] * 100 for p in points], [p["outcome_accuracy"] * 100 for p in points], marker="o", label=label)
            axes[1].scatter([p["workflow_seconds"]["mean"] for p in points], [p["outcome_accuracy"] * 100 for p in points], marker="o", label=label)
    for branch in ("A", "R", "D", "C", "C2", "S_plain", "S_mg", "E_report"):
        value = branches[branch]
        axes[1].scatter(value["workflow_seconds"]["mean"], value["outcome_accuracy"] * 100, marker="x", s=50)
        axes[1].annotate(branch, (value["workflow_seconds"]["mean"], value["outcome_accuracy"] * 100), fontsize=8)
    if observed is not None:
        axes[1].scatter(observed["workflow_seconds"]["mean"], observed["outcome_accuracy"] * 100,
                        marker="*", s=95, color="black", label="Tool-observed (target-defining)")
        axes[1].annotate("Tool-observed*", (observed["workflow_seconds"]["mean"], observed["outcome_accuracy"] * 100), fontsize=7,
                         xytext=(5, -10), textcoords="offset points")
    axes[0].set_xlabel("True execution call budget (%)")
    axes[1].set_xlabel("Composed mean seconds / case")
    for ax in axes:
        ax.set_ylabel("Fixed-input outcome accuracy (%)")
        ax.grid(alpha=.25)
        ax.legend(fontsize=6)
    fig.suptitle("Exploratory held-out-project replay; equal calls are not equal time")
    fig.text(.02, .015, "* Direct observation defines this execution target; this is not independent vulnerability-prediction accuracy.", fontsize=8)
    fig.tight_layout(rect=(0, .06, 1, .97))
    for extension in ("png", "svg"):
        fig.savefig(output / ("budget_curves." + extension), dpi=170)
    plt.close(fig)
    return {"created": True, "files": ["budget_curves.png", "budget_curves.svg"]}


def unknown_sensitivity(base, output, rows, branches, complete, train=True, observed=None):
    """A separately registered posthoc analysis; primary row labels are untouched."""
    registration = base / "unknown_sensitivity_design.json"
    if not registration.exists():
        raise RuntimeError("Register the explicitly posthoc unknown sensitivity before running it")
    registered = load(registration)
    if registered.get("design") != UNKNOWN_SENSITIVITY_DESIGN:
        raise RuntimeError("Unknown sensitivity design differs from its saved registration")
    sensitivity_rows = [{**row, "utility": unknown_inclusive_utility(row)} for row in rows]
    changed = [{"id": row["id"], "project": row["project"], "A_outcome": row["predictions"]["A"].get("outcome"),
                "R_outcome": row["predictions"]["R"].get("outcome"), "primary_utility": row["utility"],
                "sensitivity_utility": new["utility"]}
               for row, new in zip(rows, sensitivity_rows) if row["utility"] != new["utility"]]
    baselines = {}
    for name in ("Model_request", "Unknown_escalate"):
        calls = [row["results"]["A"].get("status") == "ok" and
                 (row["predictions"]["A"].get("request_execution") is True if name == "Model_request"
                  else row["predictions"]["A"].get("outcome") == "unknown") for row in rows]
        item = replay_mask(sensitivity_rows, calls)
        item.update(status="posthoc_exploratory_baseline", feature_source="Pre-tool A schema fields only, no hidden-state extraction.",
                    calls_by_id={row["id"]: call for row, call in zip(rows, calls)})
        baselines[name] = item
    result = {"created_utc": now(), "complete": complete, "design": registered,
              "n": len(rows), "primary_utility_counts": dict(collections.Counter(r["utility"] or "undefined" for r in rows)),
              "sensitivity_utility_counts": dict(collections.Counter(r["utility"] or "undefined" for r in sensitivity_rows)),
              "changed_eligibility_count": len(changed), "changed_cases": changed,
              "A_schema_unknown": sum(r["results"]["A"].get("status") == "ok" and r["predictions"]["A"].get("outcome") == "unknown" for r in rows),
              "R_schema_unknown": sum(r["results"]["R"].get("status") == "ok" and r["predictions"]["R"].get("outcome") == "unknown" for r in rows),
              "simple_baselines": baselines, "controllers": {}, "controller_status": "not_run"}
    internals = {}
    if complete and train:
        try:
            learning_imports()
            started = time.perf_counter()
            X = np.asarray([cheap_features(row) for row in sensitivity_rows])
            cheap_seconds = [(time.perf_counter() - started) / len(rows)] * len(rows)
            with threadpool_limits(limits=1):
                for head in ("binary", "three"):
                    name = "Cheap_" + head
                    result["controllers"][name], internals[name] = controller(sensitivity_rows, X, cheap_seconds, head, "cheap_pre_call")
                hidden, hidden_seconds, proof = optional_hidden(base, sensitivity_rows)
                result["hidden_features"] = proof
                if hidden is not None:
                    for head in ("binary", "three"):
                        name = "Hidden_" + head
                        result["controllers"][name], internals[name] = controller(sensitivity_rows, hidden, hidden_seconds, head, "same_model_hidden")
            result["controller_status"] = "evaluated_including_explicit_gate_fallbacks"
        except ImportError as exc:
            result.update(controller_status="dependencies_unavailable", controller_error=str(exc))
    result["training_feasibility"] = {
        head: {project: gate(sensitivity_rows, [i for i, row in enumerate(rows) if row["project"] != project], head)
               for project in sorted({row["project"] for row in rows})}
        for head in ("binary", "three")}
    result["budget_curves"] = budget_curves(sensitivity_rows, internals)
    result["cost_penalty_policies"] = cost_penalty_policies(sensitivity_rows, internals)
    result["plot_status"] = plots(output, result["budget_curves"], branches, observed)
    dump(output / "summary.json", result)
    write_csv(output / "changed_cases.csv", changed)
    write_csv(output / "budget_curves.csv", result["budget_curves"])
    dump(output / "controller_predictions.json", {
        name: [{"id": row["id"], **{key: values[key][i] for key in ("scores", "calls", "trained", "probabilities", "feature_seconds", "routing_seconds")}}
               for i, row in enumerate(rows)] for name, values in internals.items()})
    lines = ["合法unknown的后验探索性敏感性分析", "",
             "本分析是在首批模型输出已出现A=unknown后追加，不属于预注册确认性结果。",
             "原known-only效用标签与主控制器结果全部保留。本附件将合法unknown按严格accuracy的错误处理，格式失败仍不用于训练。",
             f"效用训练资格变化：{len(changed)}/{len(rows)}。",
             "原标签：" + json.dumps(result["primary_utility_counts"], ensure_ascii=False),
             "敏感性标签：" + json.dumps(result["sensitivity_utility_counts"], ensure_ascii=False), "",
             "策略\t运行类别准确率\t调用率\t平均组成秒\t训练覆盖"]
    for name, value in {**baselines, **result["controllers"]}.items():
        lines.append(f"{name}\t{pct(value['outcome_accuracy'])}\t{pct(value['call_rate'])}\t{num(value['workflow_seconds']['mean'])}\t{value.get('trained_test_coverage', '无需训练')}")
    lines.extend(["", "相同调用预算下的后验探索性排序\t调用率\t运行类别准确率\t平均组成秒\t训练覆盖"])
    for point in result["budget_curves"]:
        lines.append(f"{point['method']}\t{pct(point['rate'])}\t{pct(point.get('outcome_accuracy'))}\t"
                     f"{num(point.get('workflow_seconds', {}).get('mean'))}\t{point.get('trained_test_coverage', '-')}")
    lines.extend(["", "Model_request仅看A的request_execution；Unknown_escalate仅在合法unknown时升级R。二者不读取工具报告或真实标签。",
                  "这些简单基线是在观察首批输出后追加，同样属于后验探索性对照。",
                  "训练、内层阈值、整项目留出、门槛、预算和成本惩罚均沿用原设计，未按外层结果挑赢家。",
                  "只有五个项目、三个内存事件，训练门槛或置信区间不能当作充分统计功效。", ""])
    (output / "report_zh.txt").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return {"path": str(output), "complete": complete, "changed_eligibility_count": len(changed),
            "controller_status": result["controller_status"], "posthoc": True}


def analyze(base, output=None, allow_partial=False, skip_controllers=False):
    output = output or base / "analysis"
    rows, readiness = read_study(base)
    if not readiness["complete"] and not allow_partial:
        print(json.dumps(readiness, ensure_ascii=False, indent=2))
        print("INCOMPLETE: final report not written. Use --allow-partial for separately labelled diagnostics.")
        return {"complete": False, "readiness": readiness}
    if not readiness["all_source_input_hashes_match"]:
        raise RuntimeError("Source or input hashes changed; refusing final analysis")
    if not readiness["complete"]:
        output = output / "partial"
    output.mkdir(parents=True, exist_ok=True)
    branches = {}
    for branch in BRANCHES:
        costs = [workflow_cost(r, branch) for r in rows]
        preds = [r["predictions"][branch] for r in rows]
        branches[branch] = metrics(rows, preds, [branch in ("R", "D")] * len(rows), costs)
        branches[branch]["model_telemetry"] = {key: stats([r["telemetry"][branch][key] for r in rows])
                                               for key in ("seconds", "stage_seconds", "prompt_tokens", "completion_tokens", "n_final_attempts", "n_stages")}
        stages = [stage for r in rows for stage in r["results"][branch].get("stage_costs", [])]
        branches[branch]["stage_completion"] = {
            "n_planning_stages": len(stages),
            "planning_finished_stop": sum(stage.get("finish_reason") == "stop" for stage in stages),
            "planning_hit_token_limit": sum(stage.get("finish_reason") == "length" for stage in stages),
            "final_attempts_hit_token_limit": sum(attempt.get("finish_reason") == "length" for r in rows for attempt in r["results"][branch].get("attempts", []))}
        branches[branch]["cold_build_workflow_seconds_scenario"] = stats([cost + (r["build_seconds"] if branch in ("R", "D") else 0) for r, cost in zip(rows, costs)])
    observed_preds = [{"outcome": r["truth"].get("outcome"), "memory_error": r["truth"].get("memory_error"),
                       "predicted_stdout": r["truth"].get("stdout")} for r in rows]
    observed = metrics(rows, observed_preds, [True] * len(rows), [r["native_seconds"] for r in rows])
    observed["interpretation"] = "Direct observation of the same run defines these labels; not an independent prediction/general-security score."
    observed["cold_build_workflow_seconds_scenario"] = stats([r["native_seconds"] + r["build_seconds"] for r in rows])
    summary = {"created_utc": now(), "complete": readiness["complete"], "design": DESIGN, "readiness": readiness,
               "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "n": len(rows), "n_projects": len({r["project"] for r in rows}),
               "outcome_distribution": dict(collections.Counter(r["truth"].get("outcome", "missing") for r in rows)),
               "utility_labels": dict(collections.Counter(r["utility"] or "undefined" for r in rows)),
               "branches": branches, "tool_observed": observed,
               "R_report_interpretation_errors": {"outcome": sum(r["truth_usable"] and not correct(r, r["predictions"]["R"]) for r in rows),
                                                   "memory": sum(r["truth_usable"] and not correct(r, r["predictions"]["R"], "memory") for r in rows)},
               "native_execution_seconds": stats([r["native_seconds"] for r in rows]),
               "controllers": {}, "controller_status": "not_run", "hidden_features": {"available": False},
               "paired_version_note": "Declared cJSON pairs share input across versions; pair-both-correct is not a verified vulnerability/fix detection metric."}
    summary["constant_baselines"] = {outcome: sum(r["truth_usable"] and r["truth"]["outcome"] == outcome for r in rows) / len(rows) for outcome in OUTCOMES}
    by_program = collections.defaultdict(list)
    for row in rows:
        by_program[row["program_key"]].append(row)
    summary["per_component"] = {key: {branch: metrics(items, [r["predictions"][branch] for r in items],
                                                   costs=[workflow_cost(r, branch) for r in items]) for branch in BRANCHES}
                                for key, items in by_program.items()}
    summary["descriptive_input_scopes"] = {
        scope: {"n": len(items),
                "truth_distribution": dict(collections.Counter(r["truth"].get("outcome") for r in items)),
                "branches": {branch: metrics(items, [r["predictions"][branch] for r in items],
                                             costs=[workflow_cost(r, branch) for r in items]) for branch in BRANCHES}}
        for scope in sorted({r["case"].get("scope", "unknown") for r in rows})
        for items in [[r for r in rows if r["case"].get("scope", "unknown") == scope]]}
    summary["paired_comparisons"] = {f"{branch}_minus_C": bootstrap_difference(rows, [r["predictions"][branch] for r in rows], [r["predictions"]["C"] for r in rows])
                                     for branch in ("S_plain", "S_mg", "E_report", "R")}
    summary["paired_comparisons"]["S_mg_minus_C2"] = bootstrap_difference(rows, [r["predictions"]["S_mg"] for r in rows], [r["predictions"]["C2"] for r in rows])
    extra = sum(r["telemetry"][b]["seconds"] for r in rows for b in BRANCHES)
    summary["research_acquisition"] = {"all_recorded_model_request_seconds": extra,
                                       "native_validation_repeats_seconds": sum(safe_number(run.get("seconds")) for r in rows for run in r["native"].get("runs", [])),
                                       "unique_configuration_build_seconds": sum(max(r["build_seconds"] for r in items) for items in by_program.values()),
                                       "note": "No parallel wall time inference. Three validation repeats and builds are acquisition costs, not charged three times online."}
    internals = {}
    if readiness["complete"] and not skip_controllers:
        try:
            learning_imports()
            start = time.perf_counter()
            cheap = [cheap_features(r) for r in rows]
            feature_seconds = [(time.perf_counter() - start) / max(1, len(rows))] * len(rows)
            X = np.asarray(cheap, dtype=float)
            with threadpool_limits(limits=1):
                for head in ("binary", "three"):
                    name = "Cheap_" + head
                    summary["controllers"][name], internals[name] = controller(rows, X, feature_seconds, head, "cheap_pre_call")
                hidden, hidden_secs, proof = optional_hidden(base, rows)
                summary["hidden_features"] = proof
                summary["research_acquisition"]["hidden_state_recorded_seconds"] = sum(hidden_secs) if hidden_secs is not None else None
                summary["research_acquisition"]["hidden_state_note"] = "All acquired hidden-state passes are recorded here, even when a gate-failed constant deployment would not need them."
                if hidden is not None:
                    for head in ("binary", "three"):
                        name = "Hidden_" + head
                        summary["controllers"][name], internals[name] = controller(rows, hidden, hidden_secs, head, "same_model_hidden")
            summary["controller_status"] = "evaluated_including_explicit_gate_fallbacks"
        except ImportError as exc:
            summary["controller_status"] = "dependencies_unavailable"
            summary["controller_error"] = str(exc)
    curves = budget_curves(rows, internals)
    summary["budget_curves"] = curves
    summary["cost_penalty_policies"] = cost_penalty_policies(rows, internals)
    summary["simulated_report_fidelity"] = simulated_report_fidelity(base, rows)
    if (base / "output_consistency_diagnostic_design.json").exists():
        summary["output_consistency_diagnostic_registration"] = load(base / "output_consistency_diagnostic_design.json")
    if (base / "unknown_sensitivity_design.json").exists():
        sensitivity_output = output / "unknown_sensitivity"
        sensitivity_output.mkdir(parents=True, exist_ok=True)
        summary["unknown_sensitivity_attachment"] = unknown_sensitivity(base, sensitivity_output, rows, branches, readiness["complete"], not skip_controllers, observed)
    per_case = []
    for i, row in enumerate(rows):
        value = {"id": row["id"], "project": row["project"], "program_key": row["program_key"],
                 "truth": row["truth"], "truth_usable": row["truth_usable"], "utility": row["utility"],
                 "native_seconds": row["native_seconds"], "build_seconds": row["build_seconds"]}
        for branch in BRANCHES:
            value[branch + "_prediction"] = row["predictions"][branch]
            value[branch + "_correct"] = correct(row, row["predictions"][branch])
            value[branch + "_workflow_seconds"] = workflow_cost(row, branch)
        for name, detail in internals.items():
            value[name] = {key: detail[key][i] for key in ("scores", "calls", "trained", "probabilities", "feature_seconds", "routing_seconds")}
        per_case.append(value)
    summary["plot_status"] = plots(output, curves, branches, observed)
    dump(output / "summary.json", summary)
    dump(output / "per_case.json", per_case)
    dump(output / "simulated_report_fidelity.json", summary["simulated_report_fidelity"])
    write_csv(output / "per_case.csv", per_case)
    write_csv(output / "budget_curves.csv", curves)
    write_csv(output / "cost_penalty_policies.csv", [{"method": key, **{k: v for k, v in value.items() if k != "calls_by_id"}}
                                                   for key, value in summary["cost_penalty_policies"].items()])
    (output / "report_zh.txt").write_text(report(summary), encoding="utf-8", newline="\n")
    print("ANALYSIS COMPLETE" if readiness["complete"] else "PARTIAL DIAGNOSTICS", str(output))
    return summary


def report(summary):
    lines = ["动态工具、模拟与调用预算：" + ("完整结果" if summary["complete"] else "未完成的临时诊断"),
             "生成时间：" + summary["created_utc"], "",
             f"{summary['n']}个固定输入，{summary['n_projects']}个项目；版本和输入变体相关，整项目留出。",
             "目标是本次固定输入的运行类别、sanitizer事件及stdout；无事件不表示程序整体安全。",
             "真实日志直接读取定义了本轮操作性真值，Tool-observed不是未知程序的独立预测成绩；R的残余错误是模型报告使用错误。",
             "实际执行成本没有人为sleep或无意义重复；三次执行用于稳定性核验，在线成本只计一次。",
             "分支阶段的全部请求、格式重试与模型生成的模拟报告成本计入；不运行模拟产生的脚本。", "",
             "真实类别分布：" + json.dumps(summary["outcome_distribution"], ensure_ascii=False),
             "恒预测completed的运行类别准确率：" + pct(summary["constant_baselines"]["completed"]) + "；需超过该基线才能说明比多数类猜测更好。",
             "恒预测无sanitizer事件的事件准确率：" + pct(summary["tool_observed"]["memory_confusion"]["TN"] / summary["n"]) + "；该策略漏掉全部真实阳性。",
             "A到R的效用标签：" + json.dumps(summary["utility_labels"], ensure_ascii=False), "",
             "固定策略\t运行类别正确/总\t内存事件正确/总\t漏报率\t误报率\tstdout精确\t平均秒\t中位秒\tP95秒"]
    for branch, item in [*summary["branches"].items(), ("Tool-observed", summary["tool_observed"])]:
        c = item["workflow_seconds"]
        lines.append(f"{branch} {NAMES.get(branch, '直接读取日志')}\t{item['outcome_correct']}/{item['n']} ({pct(item['outcome_accuracy'])})\t"
                     f"{item['memory_correct']}/{item['n']}\t{pct(item['memory_FNR_strict'])}\t{pct(item['memory_FPR_strict'])}\t"
                     f"{item['stdout_correct']}/{item['stdout_eligible']}\t{num(c['mean'])}\t{num(c['median'])}\t{num(c['p95'])}")
    lines.extend(["", "规划阶段完成情况（预算诊断，不改评分）"])
    for branch in ("S_mg", "C2", "E_report"):
        stage = summary["branches"][branch]["stage_completion"]
        lines.append(f"{branch}：{stage['planning_finished_stop']}/{stage['n_planning_stages']}正常结束，{stage['planning_hit_token_limit']}次达到中间阶段token上限。")
    lines.append("达到上限的预测笔记可能不完整；本轮结果只反映这一固定生成预算下的适配，不能代表原MGDebugger完整方法。")
    lines.extend(["表内事件漏报/误报采用严格操作性口径：null、unknown及无效字段在相应正/负例上按失败计；它们不是已观测到的布尔误报。有效回答的FNR/FPR与覆盖、混淆矩阵另存JSON。",
                  "memory_error沿用旧接口名称，覆盖ASan/UBSan诊断及相关致命信号；其中整数UB或资源深度事件不自动等于可利用的内存漏洞。"])
    lines.extend(["", "成本口径", "A计一次；C/R/S/E是A加各自分支，D为fresh报告输入加一次原生执行。分解/报告生成阶段另加且不重复计算A。",
                  "平均秒来自已记录调用的离线组成；不是实际现场路由端到端延迟。训练用时另存JSON，但服务加载、部分准备及日志写入等开销未全部计入。",
                  "本机使用本地模型，预算报告为调用数、token和实测时间；未将电费、设备折旧等换算为货币成本，不能解释成等金额实验。",
                  "冷构建情景只在真实执行策略上加实测单配置编译时间；是假设每次新构建的成本情景，不是重复测得的在线延迟。",
                  "调用预算相等不等于总时间相等；尤其模拟和隐藏态提取会增加模型计算。", "",
                  "调用控制器（标签为outcome帮助/损害/中性）\t准确率\t工具调用率\t训练覆盖\t平均组成秒"])
    for name, value in summary["controllers"].items():
        lines.append(f"{name}\t{pct(value['outcome_accuracy'])}\t{pct(value['call_rate'])}\t{value['trained_test_coverage']}/{value['n']}\t{num(value['workflow_seconds']['mean'])}")
        for fold in value["folds"]:
            lines.append("  heldout=" + str(fold["heldout_project"]) + "; gate=" + json.dumps(fold["gate"], ensure_ascii=False) + "; threshold=" + str(fold["threshold"]))
    lines.extend(["控制器状态：" + summary["controller_status"],
                  "原注册主效用训练只纳入A/R均为五类已知outcome的案例；合法unknown在严格accuracy中算错，但不进入主效用头训练。",
                  "若help/harm/neutral不足每类5例、跨至少2训练项目，三分类训练不成立，保留A并显式记回退；绝不人工制造损害。",
                  "该门槛是小样本探索门槛，不表示统计功效充分；所有阈值仅在内层训练/验证选，外层项目保持隔离。",
                  "三分类预测效用的三类结果，实际动作仍为保留A或获取真实报告R。", "",
                  "预设成本惩罚策略\tλ\t运行类别准确率\t调用率\t平均秒"])
    for name, value in summary["cost_penalty_policies"].items():
        lines.append(f"{name}\t{value['lambda_value']}\t{pct(value['outcome_accuracy'])}\t{pct(value['call_rate'])}\t{num(value['workflow_seconds']['mean'])}")
    lines.extend(["调用条件为P(help)-P(harm)>λ×外层训练折的平均增量R成本；λ={0,.01,.05,.1}全部并列，不按测试结果挑最佳。",
                  "成本估计不读取本例真实工具未来耗时；评价时才用保存的真实耗时组成成本。", "",
                  "等调用率曲线\t调用预算\t运行类别准确率\t平均组成秒\t可用训练覆盖"])
    for value in summary["budget_curves"]:
        lines.append(f"{value['method']}\t{pct(value['rate'])}\t{pct(value.get('outcome_accuracy'))}\t"
                     f"{num(value.get('workflow_seconds', {}).get('mean'))}\t{value.get('trained_test_coverage', '-')}")
    lines.extend(["随机选择100个固定seed，匹配每个留出项目内调用数；曲线是带批量配额的探索性分析，不等于已部署在线阈值。",
                  "训练覆盖不足时不伪造排名分数，所以对应学习曲线明确不可用。0/100%端点不需要分类器特征成本。", "",
                  "模拟相对普通复核的项目分组bootstrap（条件于本轮冻结预测，未在每个bootstrap重训）"])
    for name, value in summary["paired_comparisons"].items():
        lines.append(name + "：" + json.dumps(value, ensure_ascii=False))
    fidelity = summary["simulated_report_fidelity"]
    lines.extend(["", f"模拟工具报告保真：{fidelity['parseable_reports']}/{fidelity['n']}可解析；其余{fidelity['unparseable_or_missing_reports']}为未解析或缺失，不推测其含义。",
                  f"包含全部四个要求字段的报告：{fidelity['all_requested_report_fields_present']}/{fidelity['n']}；返回码与stdout同时正确：{fidelity['report_returncode_stdout_correct']}/{fidelity['n']}（全体分母）。",
                  "只对实际出现的JSON字段评分；stderr仅检查诊断事件标记，不声称逐栈/逐状态一致。"])
    for field, value in fidelity["fields"].items():
        lines.append(field + ": " + str(value["correct"]) + "/" + str(value["eligible"]) + " = " + pct(value["accuracy"]))
    lines.extend(["", "输出一致性后验诊断：在首批输出发现矛盾后追加，只计数，不更改答案或分数。",
                  "仅统计completed但stdout以REJECT开头、rejected但stdout以OK开头；不对memory/sanitizer事件套该规则。"])
    for branch, value in summary["branches"].items():
        lines.append(branch + " outcome/stdout矛盾=" + str(value["outcome_stdout_contradictions"]))
    lines.append("E_report模拟报告returncode和stdout同时正确、但最终outcome错误=" +
                 str(fidelity["report_returncode_stdout_correct_but_final_outcome_wrong"]) + "; 该条件下报告核心字段正确共" + str(fidelity["report_returncode_stdout_correct"]) + "例。")
    lines.append("该分层只证明这些显式核心字段与最终类别使用不一致，不证明整份模拟报告或全部执行轨迹正确；最终格式失败也单列在逐例记录。")
    if "unknown_sensitivity_attachment" in summary:
        lines.extend(["", "合法unknown的后验敏感性与简单基线另存unknown_sensitivity/report_zh.txt。",
                      "附件把合法unknown纳入效用训练，并报告Model_request和Unknown_escalate；该分析是在首批unknown输出出现后追加，不替代本主结果。"])
    lines.extend(["", "局限", "只有五个相关项目、一个量化7B模型；全量案例不是独立项目数。恒预测基线、少阳性和逐项目结果必须一起解释。",
                  "一次运行事件不是整个程序漏洞真值；NULL参数属于API健壮性，深度输入属于资源压力，不能自动称作可利用漏洞。",
                  "较详细的模拟文字不能证明逐状态保真；模型可能产生脚本式文本，但本轮所有模拟分支都没有实际执行工具。",
                  "E_report与R的报告来源、格式和阶段数不同；C2控制额外推理调用，但这些比较不能单独识别报告真实性的因果作用。",
                  "cJSON同输入两版本配对是版本行为配对，不能直接称为漏洞版/修复版双对率。",
                  "旧36例已经用于开发/解释，当前扩展不是完全未见的确认性测试。需要新项目/独立留出再确认任何优势。",
                  "公开源码可能存在预训练记忆；模型仅使用一次固定seed回答，未测量工具效用标签的跨seed稳定性。",
                  "如某个运行标签不稳定，原始案例保留，truth_usable=false并单列，不用其训练效用头。",
                  "全部机器统计见summary.json，逐例结果见per_case.json/csv，预算曲线见budget_curves.csv。", ""])
    return "\n".join(lines)


def self_test(base):
    learning_imports()
    fixture = []
    for project in range(5):
        for j in range(18):
            label = ("help", "harm", "neutral")[j % 3]
            truth = {"outcome": "completed" if j % 2 else "memory_error", "memory_error": not bool(j % 2), "stdout": "OK\n" if j % 2 else ""}
            wrong = {"outcome": "rejected", "memory_error": False, "predicted_stdout": "wrong"}
            right = {"outcome": truth["outcome"], "memory_error": truth["memory_error"], "predicted_stdout": truth["stdout"]}
            a = wrong if label == "help" else right
            r = wrong if label == "harm" else right
            pred = {branch: dict(r if branch in ("R", "D") else a, confidence=.4 + .1 * (j % 3), request_execution=j % 2 == 0) for branch in BRANCHES}
            tele = {branch: {"seconds": 3.0 if branch != "A" else 2.0, "stage_seconds": 0.0} for branch in BRANCHES}
            row = {"id": f"fixture_{project}_{j}", "project": f"p{project}", "group_id": f"p{project}", "case": {"source_lines": 20, "input_descriptor": {"length_bytes": j + 1}},
                   "truth": truth, "truth_usable": True, "predictions": pred, "telemetry": tele, "native_seconds": .2,
                   "build_seconds": .5, "pair_id": None,
                   "results": {branch: {"status": "ok", "parsed": value} for branch, value in pred.items()}}
            row["utility"] = utility(row)
            assert row["utility"] == label
            fixture.append(row)
    tests = ["help/harm/neutral exact outcome transitions"]
    unknown_row = {**fixture[0], "predictions": {**fixture[0]["predictions"], "A": {"outcome": "unknown"}}}
    assert utility(unknown_row) is None and unknown_inclusive_utility(unknown_row) == "help"
    invalid_row = {**unknown_row, "results": {**unknown_row["results"], "A": {"status": "format_error"}}}
    assert unknown_inclusive_utility(invalid_row) is None
    assert fixture[0]["utility"] == "help" and fixture[0]["predictions"]["A"]["outcome"] != "unknown"
    tests.append("posthoc unknown-inclusive labels include legal abstention as wrong, exclude formatting failures, preserve primary rows")
    contradictory = [{"outcome": "completed", "memory_error": False, "predicted_stdout": "REJECT parse\n"},
                     {"outcome": "rejected", "memory_error": False, "predicted_stdout": "OK\n"},
                     {"outcome": "memory_error", "memory_error": True, "predicted_stdout": "REJECT parse\n"}]
    consistency = metrics(fixture[:3], contradictory)
    assert consistency["outcome_stdout_contradictions"] == 2
    assert consistency["outcome_correct"] == sum(correct(row, pred) for row, pred in zip(fixture[:3], contradictory))
    tests.append("outcome/stdout contradictions are counted without rescoring and exclude memory-event outcomes")
    assert workflow_cost(fixture[0], "R") == 5.2
    assert workflow_cost(fixture[0], "D") == 3.2
    assert workflow_cost(fixture[0], "A") == 2
    assert telemetry({"seconds": 3, "attempts": [], "stage_costs": [{"seconds": 4}]})["seconds"] == 7
    assert telemetry({"seconds": 7, "stage_costs_included_in_seconds": True, "stage_costs": [{"seconds": 4}]})["seconds"] == 7
    assert telemetry({"seconds": 3, "attempts": [{"usage": {"prompt_tokens": 2, "completion_tokens": 1}}],
                      "stage_costs": [{"seconds": 4, "usage": {"prompt_tokens": 3, "completion_tokens": 2}}]})["completion_tokens"] == 3
    tests.append("A charged once; fresh D excludes A; all extra stage costs counted once")
    for rate in RATES:
        for seed in range(1701, 1801):
            assert sum(budget_mask(fixture, rate, seed=seed)) == round(rate * len(fixture))
    tests.append("100 random seeds exactly match requested per-project/global call quotas")
    X = np.asarray([cheap_features(row) for row in fixture])
    with threadpool_limits(limits=1):
        for head in ("binary", "three"):
            summary, _ = controller(fixture, X, [.01] * len(fixture), head, "software_fixture")
            assert summary["trained_test_coverage"] == len(fixture)
            for fold in summary["folds"]:
                assert set(fold["train_ids"]).isdisjoint(fold["test_ids"])
                for inner in fold["inner_folds"]:
                    assert set(inner["train_ids"]).isdisjoint(inner["validation_ids"])
                    assert set(inner["train_ids"] + inner["validation_ids"]).issubset(fold["train_ids"])
    tests.append("nested LOPO excludes every outer project from fitting and threshold selection")
    for row in fixture:
        row["predictions"]["R"] = row["predictions"]["A"]
        row["utility"] = utility(row)
    summary, detail = controller(fixture, X, [.01] * len(fixture), "three", "software_fixture")
    assert summary["trained_test_coverage"] == 0 and not any(detail["calls"])
    assert summary["workflow_seconds"]["mean"] == 2
    three_curve = [x for x in budget_curves(fixture, {"Three": detail}) if x["method"] == "Three"]
    assert not any(x.get("available", True) for x in three_curve if 0 < x["rate"] < 1)
    assert all(x["available"] for x in three_curve if x["rate"] in (0, 1))
    tests.append("missing harm/help classes disable training/ranking and use explicit constant fallback")
    fidelity_root = base / "analysis_software_tests" / "fidelity_fixture"
    dump(fidelity_root / "model_raw" / "json" / "E_report" / "stage_plan" / "result.json",
         {"status": "text_complete", "content": '{"stdout":"OK\\n","returncode":0,"timed_out":false}'})
    dump(fidelity_root / "model_raw" / "prose" / "E_report" / "stage_plan" / "result.json",
         {"status": "ok", "content": "I think the program probably succeeds."})
    fidelity_rows = [{"id": ident, "truth": {"outcome": "completed", "memory_error": False},
                      "native": {"feedback": {"stdout": "OK\n", "returncode": 0, "timed_out": False}},
                      "predictions": {"E_report": {"outcome": "rejected"}}}
                     for ident in ("json", "prose")]
    fidelity = simulated_report_fidelity(fidelity_root, fidelity_rows)
    assert fidelity["parseable_reports"] == 1 and fidelity["unparseable_or_missing_reports"] == 1
    assert fidelity["fields"]["stdout"]["correct"] == 1
    assert fidelity["report_returncode_stdout_correct_but_final_outcome_wrong"] == 1
    tests.append("simulation fidelity scores literal JSON fields and preserves unparseable prose as unparseable")
    result = {"passed": True, "kind": "synthetic_software_tests_not_research_results", "created_utc": now(), "tests": tests}
    dump(base / "analysis_software_tests" / "self_test.json", result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def freeze_design(base):
    path = base / "controller_design.json"
    if path.exists():
        previous = load(path)
        if previous.get("design") != DESIGN:
            raise RuntimeError("Existing controller design differs; refusing to overwrite frozen research design")
        print("Existing design preserved:", path)
        return previous
    started = any((base / "model_raw").glob("**/response_*.json")) if (base / "model_raw").exists() else False
    value = {"frozen_utc": now(), "before_first_formal_model_response": not started, "design": DESIGN,
             "analysis_script_sha256_at_registration": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    dump(path, value)
    print(json.dumps(value, ensure_ascii=False, indent=2))
    return value


def register_unknown_sensitivity(base):
    path = base / "unknown_sensitivity_design.json"
    if path.exists():
        previous = load(path)
        if previous.get("design") != UNKNOWN_SENSITIVITY_DESIGN:
            raise RuntimeError("Saved unknown sensitivity differs; refusing overwrite")
        print("Existing posthoc sensitivity registration preserved:", path)
        return previous
    observed = []
    for result_path in sorted((base / "model_raw").glob("*/A/result.json")):
        value = load(result_path)
        if value.get("status") == "ok" and value.get("parsed", {}).get("outcome") == "unknown":
            observed.append(str(result_path.relative_to(base)))
    primary = base / "controller_design.json"
    value = {"registered_utc": now(), "after_first_model_output_inspection": True,
             "reason": "Parent observed a legal A unknown becoming R rejected under strict accuracy; preserve frozen known-only primary and add sensitivity.",
             "observed_A_unknown_count_at_registration": len(observed), "observed_A_unknown_paths_at_registration": observed,
             "primary_controller_design_sha256": hashlib.sha256(primary.read_bytes()).hexdigest() if primary.exists() else None,
             "design": UNKNOWN_SENSITIVITY_DESIGN}
    dump(path, value)
    print(json.dumps(value, ensure_ascii=False, indent=2))
    return value


def register_output_diagnostics(base):
    path = base / "output_consistency_diagnostic_design.json"
    if path.exists():
        previous = load(path)
        if previous.get("design") != OUTPUT_DIAGNOSTIC_DESIGN:
            raise RuntimeError("Saved output consistency diagnostic differs; refusing overwrite")
        print("Existing posthoc output diagnostic registration preserved:", path)
        return previous
    observed = []
    for result_path in sorted((base / "model_raw").glob("*/*/result.json")):
        result = load(result_path)
        pred = prediction(result)
        stdout, outcome = pred.get("predicted_stdout"), pred.get("outcome")
        if isinstance(stdout, str) and ((outcome == "completed" and stdout.startswith("REJECT")) or (outcome == "rejected" and stdout.startswith("OK"))):
            observed.append({"path": str(result_path.relative_to(base)), "outcome": outcome, "stdout_prefix": stdout[:40]})
    value = {"registered_utc": now(), "after_first_model_output_inspection": True, "design": OUTPUT_DIAGNOSTIC_DESIGN,
             "observed_contradictions_at_registration": observed}
    dump(path, value)
    print(json.dumps(value, ensure_ascii=False, indent=2))
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=("analyze", "progress", "self-test", "design", "freeze-design", "register-unknown-sensitivity", "register-output-diagnostics"), default="analyze")
    parser.add_argument("--base", type=Path, default=BASE)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--skip-controllers", action="store_true")
    args = parser.parse_args()
    if args.action == "design":
        print(json.dumps(DESIGN, ensure_ascii=False, indent=2))
    elif args.action == "freeze-design":
        freeze_design(args.base)
    elif args.action == "register-unknown-sensitivity":
        register_unknown_sensitivity(args.base)
    elif args.action == "register-output-diagnostics":
        register_output_diagnostics(args.base)
    elif args.action == "self-test":
        self_test(args.base)
    elif args.action == "progress":
        _, state = read_study(args.base)
        print(json.dumps(state, ensure_ascii=False, indent=2))
    else:
        analyze(args.base, args.output, args.allow_partial, args.skip_controllers)


if __name__ == "__main__":
    main()
