"""Checks that need neither the model nor the benchmark data.

Run from the repository root:
    python scripts/verify.py

1. Every Python file under experiments/ compiles.
2. Each exported predictor records the SHA-256 of the script that exported it
   and of the analyzer its predictions were checked against. Both must equal
   the files in this repository.
3. The copies of the collectors that were saved with the pilot and with the
   main static experiment (runner_frozen.py) must equal the current scripts.
4. The route command must give a decision for the example input with each of
   the ten exported predictors. It uses the standard library only.

Exits with status 1 if a check fails.
"""
import glob
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPERIMENTS = os.path.join(ROOT, "experiments")
RESULTS = os.path.join(EXPERIMENTS, "results")
MODELS = os.path.join(RESULTS, "dynamic_vulnerability_2026_11_09", "analysis", "router_models")
FROZEN = {
    "static_utility_main_2026_11_07/runner_frozen.py": "static_security_utility_main.py",
    "qwen_cppcheck_pilot_2026_10_20/runner_frozen.py": "run_local_model_pilot.py",
}
failures = []


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def check(ok, text):
    print(("ok    " if ok else "FAIL  ") + text)
    if not ok:
        failures.append(text)


# 1. Syntax. Compiled in memory, so no __pycache__ is written into experiments/.
sources = sorted(glob.glob(os.path.join(EXPERIMENTS, "**", "*.py"), recursive=True))
broken = []
for path in sources:
    try:
        with open(path, encoding="utf-8") as f:
            compile(f.read(), path, "exec")
    except SyntaxError as e:
        broken.append(f"{os.path.relpath(path, ROOT)}: {e}")
check(not broken, f"{len(sources)} Python files compile" + "".join("\n      " + b for b in broken))

# 2. Hashes recorded in the exported predictors.
models = sorted(glob.glob(os.path.join(MODELS, "*_fold_*.json")))
recorded = {"exporter_sha256": sha256(os.path.join(EXPERIMENTS, "dynamic_vulnerability_router.py")),
            "source_analyzer_sha256": sha256(os.path.join(EXPERIMENTS, "analyze_dynamic_vulnerability.py"))}
mismatched = []
for path in models:
    with open(path, encoding="utf-8-sig") as f:
        model = json.load(f)
    mismatched += [f"{os.path.basename(path)}: {key}" for key, value in recorded.items() if model.get(key) != value]
check(len(models) == 10 and not mismatched,
      f"{len(models)} exported predictors record the hashes of the scripts in this repository"
      + "".join("\n      " + m for m in mismatched))

# 3. Collectors saved with their results.
for copy, script in FROZEN.items():
    same = sha256(os.path.join(RESULTS, *copy.split("/"))) == sha256(os.path.join(EXPERIMENTS, script))
    check(same, f"results/{copy} is identical to {script}")

# 4. The route command.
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
valid = all(d in ("keep_A", "acquire_dynamic_evidence") for d in decisions)
check(valid and len(decisions) == 10, f"route gives a decision with each exported predictor: {decisions}")

sys.exit(1 if failures else 0)
