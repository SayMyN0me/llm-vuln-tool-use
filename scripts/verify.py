"""Checks that need neither the model nor the benchmark data.

Run from the repository root:
    python scripts/verify.py

It uses the Python standard library only and checks four things.

Code
  1. Every Python file under experiments/ compiles.

Provenance: the hashes the experiment recorded about itself
  2. The copies of the collectors saved with the pilot and with the main static
     experiment (runner_frozen.py) equal the scripts in this repository.
  3. The design of the dynamic study's predictors was registered before the
     first model answer, together with the SHA-256 of the analyzer. That hash
     equals analyze_dynamic_vulnerability.py here, and the analysis summary
     records the hashes of the registration and of the sample manifest.
  4. Each exported predictor records the hash of the script that exported it,
     of the analyzer, and of the analysis summary. All three match.

Numbers: every table in the README, recomputed from per-sample records
  5. Static study, from analysis/per_case.csv (1,100 samples).
  6. Predictors of the static study, from controllers/per_view.csv.
  7. Dynamic study, from analysis/summary.json: the fixed branches, the
     predictors (from their 500 per-sample decisions), and the 50% call budget.

The exported predictors still work
  8. The route command gives a decision for docs/example_features.json with
     each of the ten exported predictors.

Exits with status 1 if a check fails.
"""
import collections
import csv
import glob
import hashlib
import io
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPERIMENTS = os.path.join(ROOT, "experiments")
RESULTS = os.path.join(EXPERIMENTS, "results")
STATIC = os.path.join(RESULTS, "static_utility_main_2026_11_07")
DYNAMIC = os.path.join(RESULTS, "dynamic_vulnerability_2026_11_09")
MODELS = os.path.join(DYNAMIC, "analysis", "router_models")

# The numbers the README states: correct answers out of the samples of each set.
STATIC_EXPECTED = {
    "juliet": {"n": 500, "A": 257, "B": 254, "C": 257, "D": 269, "tool": 257, "help": 204, "harm": 207},
    "primevul": {"n": 600, "A": 296, "B": 302, "C": 291, "D": 297, "tool": 272, "help": 100, "harm": 94},
}
STATIC_PREDICTORS_EXPECTED = {
    "juliet": {"Never_A": 257, "Binary_LUE": 244, "Three_class": 261},
    "primevul": {"Never_A": 296, "Binary_LUE": 299, "Three_class": 298},
}
DYNAMIC_EXPECTED = {
    "branches": {"A": 228, "B": 332, "C": 228, "D": 242, "S_plain": 252, "request_dynamic": 307},
    "utility": {"help": 135, "harm": 31, "neutral": 334},
    "predictors": {"binary": (233, 22), "three": (305, 439)},   # (correct, calls)
    "half_budget_correct": 284,
    "half_budget_random": "56.0%",
    "hindsight": 0.726,
}
FROZEN = {
    "static_utility_main_2026_11_07/runner_frozen.py": "static_security_utility_main.py",
    "qwen_cppcheck_pilot_2026_10_20/runner_frozen.py": "run_local_model_pilot.py",
}
failures = []


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def load_json(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8-sig"))


def load_table(path):
    with open(path, "rb") as f:
        return list(csv.DictReader(io.StringIO(f.read().decode("utf-8-sig"))))


def check(ok, text, detail=""):
    print(("ok    " if ok else "FAIL  ") + text + (f"\n      {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(text)


# ---------------------------------------------------------------- code
sources = sorted(glob.glob(os.path.join(EXPERIMENTS, "**", "*.py"), recursive=True))
broken = []
for path in sources:
    try:
        with open(path, encoding="utf-8") as f:
            compile(f.read(), path, "exec")    # in memory: no __pycache__ is written into experiments/
    except SyntaxError as e:
        broken.append(f"{os.path.relpath(path, ROOT)}: {e}")
check(not broken, f"{len(sources)} Python files compile", "; ".join(broken))

# ---------------------------------------------------------------- provenance
for copy, script in FROZEN.items():
    same = sha256(os.path.join(RESULTS, *copy.split("/"))) == sha256(os.path.join(EXPERIMENTS, script))
    check(same, f"the collector saved as results/{copy} is identical to {script}")

analyzer = sha256(os.path.join(EXPERIMENTS, "analyze_dynamic_vulnerability.py"))
exporter = sha256(os.path.join(EXPERIMENTS, "dynamic_vulnerability_router.py"))
summary_path = os.path.join(DYNAMIC, "analysis", "summary.json")
summary = load_json(summary_path)
registration = load_json(os.path.join(DYNAMIC, "controller_preregistration.json"))
check(registration.get("before_first_model_output") is True and registration.get("analyzer_sha256") == analyzer,
      f"the analyzer registered before the first model answer ({registration.get('registered_utc', '?')[:19]}Z) "
      "is the analyzer in this repository")
check(summary.get("analyzer_sha256") == analyzer
      and summary.get("controller_preregistration_sha256") == sha256(os.path.join(DYNAMIC, "controller_preregistration.json"))
      and summary["readiness"].get("manifest_sha256") == sha256(os.path.join(DYNAMIC, "manifest.json")),
      "the analysis summary records the hashes of this analyzer, of the registration and of the sample manifest")

models = sorted(glob.glob(os.path.join(MODELS, "*_fold_*.json")))
recorded = {"exporter_sha256": exporter, "source_analyzer_sha256": analyzer, "source_summary_sha256": sha256(summary_path)}
mismatched = []
for path in models:
    model = load_json(path)
    mismatched += [f"{os.path.basename(path)}: {key}" for key, value in recorded.items() if model.get(key) != value]
check(len(models) == 10 and not mismatched,
      f"{len(models)} exported predictors record the hashes of the exporter, the analyzer and the analysis summary",
      "; ".join(mismatched))

# ---------------------------------------------------------------- numbers: static study
got = {}
for row in load_table(os.path.join(STATIC, "analysis", "per_case.csv")):
    suite = got.setdefault(row["suite"], collections.Counter())
    suite["n"] += 1
    for branch in ("A", "B", "C", "D", "tool"):
        suite[branch] += row[f"{branch}_correct"] == "True"
    suite[row["B_effect"]] += 1          # help: B right where A was wrong; harm: the reverse
got = {suite: {key: counts[key] for key in STATIC_EXPECTED[suite]} for suite, counts in got.items()}
check(got == STATIC_EXPECTED, "static study: branch accuracies and corrected / broken answers, from 1,100 per-sample rows",
      f"got {got}")

got = {}
for row in load_table(os.path.join(STATIC, "controllers", "per_view.csv")):
    suite = got.setdefault(row["suite"], collections.Counter())
    for policy in ("Never_A", "Binary_LUE", "Three_class"):
        suite[policy] += row[f"{policy}_prediction"] == row["truth"]
got = {suite: dict(counts) for suite, counts in got.items()}
check(got == STATIC_PREDICTORS_EXPECTED, "static study: predictor accuracies, from the per-sample decisions", f"got {got}")

# ---------------------------------------------------------------- numbers: dynamic study
branches = {name: summary["baselines"][name]["correct"] for name in DYNAMIC_EXPECTED["branches"]}
check(branches == DYNAMIC_EXPECTED["branches"] and summary["hindsight_upper_bound"]["accuracy"] == DYNAMIC_EXPECTED["hindsight"],
      "dynamic study: branch accuracies and the hindsight bound", f"got {branches}")

a_correct = summary["baselines"]["A"]["correct"]
utility_ok, predictors = True, {}
for head in ("binary", "three"):
    decisions = summary["controllers"][head]["predictions"]
    utility_ok = utility_ok and dict(collections.Counter(d["actual_utility"] for d in decisions)) == DYNAMIC_EXPECTED["utility"]
    called = collections.Counter(d["actual_utility"] for d in decisions if d["call"])
    # A call replaces A's answer by B's: it gains a sample where B helps and loses one where B harms.
    predictors[head] = (a_correct + called["help"] - called["harm"], sum(called.values()))
utility = DYNAMIC_EXPECTED["utility"]
check(utility_ok and a_correct + utility["help"] - utility["harm"] == branches["B"],
      "dynamic study: B equals A plus the answers the report corrected minus the ones it broke (228 + 135 - 31 = 332)")
check(predictors == DYNAMIC_EXPECTED["predictors"],
      "dynamic study: predictor accuracies and call counts, from their 500 per-sample decisions", f"got {predictors}")

half = {head: summary["budgets"][head]["0.5"] for head in ("binary", "three")}
random_mean = half["binary"]["matched_random"]["accuracy"]["mean"]
check(all(h["correct"] == DYNAMIC_EXPECTED["half_budget_correct"] and h["calls"] == 250 for h in half.values())
      and f"{100 * random_mean:.1f}%" == DYNAMIC_EXPECTED["half_budget_random"]
      and half["binary"]["matched_random"]["n_seeds"] == 100,
      "dynamic study: at a 50% call budget both predictors get 284/500 (56.8%); random choice averages 56.0% over 100 seeds",
      f"got {[(h['correct'], h['calls']) for h in half.values()]}, random {random_mean}")

as_good = []
for rate in ("0.25", "0.5", "0.75"):
    budget = summary["budgets"]["binary"][rate]
    draws = budget["matched_random"]["seeds"]
    draws = draws.values() if isinstance(draws, dict) else draws
    as_good.append(sum((d["accuracy"] if isinstance(d, dict) else d) >= budget["accuracy"] for d in draws))
check(as_good == [6, 29, 74],
      "dynamic study: random draws at least as good as the binary predictor at 30%, 50% and 80% calls: 6, 29 and 74 of 100",
      f"got {as_good}")

# ---------------------------------------------------------------- the route command
features = os.path.join(ROOT, "docs", "example_features.json")
decisions = []
for path in models:
    run = subprocess.run([sys.executable, os.path.join(EXPERIMENTS, "dynamic_vulnerability_router.py"),
                          "route", "--model", path, "--features", features],
                         capture_output=True, encoding="utf-8")
    try:
        decisions.append(json.loads(run.stdout)["decision"])
    except (ValueError, KeyError):
        decisions.append(None)
check(len(decisions) == 10 and all(d in ("keep_A", "acquire_dynamic_evidence") for d in decisions),
      "route gives a decision with each exported predictor", f"got {decisions}")

print(f"\n{'all checks passed' if not failures else str(len(failures)) + ' check(s) failed'}")
sys.exit(1 if failures else 0)
