# llm-vuln-tool-use

[中文说明](README.zh-CN.md)

A study of one question: **when a code model judges whether a C/C++ program is vulnerable, does reading a security tool's report make its answer better, and can we tell in advance when it will?**

The model is Qwen2.5-Coder-7B-Instruct (Q4_K_M), served locally with llama.cpp. The tools are Cppcheck (static analysis) and AddressSanitizer / UndefinedBehaviorSanitizer (reports from real runs). Every sample is answered several ways from the same starting point, so the effect of the report can be read off sample by sample:

| branch | what the model does |
|---|---|
| **A** | judges the code directly |
| **B** | judges, then reads the tool report and judges again |
| **C** | judges, then is simply asked to review its answer (no report) |
| **D** | reads the tool report first, then judges once |
| **S** | judges, then is asked to simulate the program in text instead of running a tool |

C is the control that matters: without it, any change from A to B could be credited to the report when it is only the effect of asking twice.

## Results

All numbers are strict accuracy against the benchmark's labels: an answer of "unknown" or a badly formatted answer counts as wrong. Labels are balanced, so always answering "safe" or always answering "vulnerable" scores 50%. The numbers come from the records under [`experiments/results/`](experiments/results); the file is named with each table, and `python scripts/verify.py` recomputes every table from the per-sample records.

### Sanitizer reports from real runs help; asking again does not

500 Juliet entry points in 50 groups. Source: [`analysis/summary.json`](experiments/results/dynamic_vulnerability_2026_11_09/analysis/summary.json) and [`analysis/statistics_summary.json`](experiments/results/dynamic_vulnerability_2026_11_09/analysis/statistics_summary.json) of `dynamic_vulnerability_2026_11_09`.

![Accuracy of each branch with bootstrap intervals](experiments/results/dynamic_vulnerability_2026_11_09/analysis/figures/fixed_flow_accuracy.png)

| branch | accuracy | tool calls |
|---|---|---|
| A, direct | 45.6% | 0% |
| **B, after the ASan/UBSan report** | **66.4%** | 100% |
| C, plain review | 45.6% | 0% |
| D, report first | 48.4% | 100% |
| S, direct simulation in text | 50.4% | 0% |
| S, simulation function by function (after MGDebugger) | 45.6% | 0% |
| the model decides whether to ask for the report | 61.4% | 89.6% |

Compared with A on the same sample, the report turned 135 wrong answers into right ones and 31 right answers into wrong ones; 334 did not change in correctness. That is a gain of 20.8 points, with a 95% interval of 16.2 to 25.2 (bootstrap over the 50 groups, 1,000 resamples). Picking the better of A and B per sample with hindsight would reach 72.6%.

An earlier study on 72 fixed inputs to five small C libraries asked a different question (what happens when this input is run) and showed the same direction: 44.4% without the run report, 77.8% with it ([`budget_curves.csv`](experiments/results/dynamic_budget_2026_11_09/analysis/budget_curves.csv)).

### Cppcheck reports change which mistakes are made, not how many

500 Juliet views and 600 PrimeVul function views, reported separately. Source: [`static_utility_main_2026_11_07/analysis/report_zh.txt`](experiments/results/static_utility_main_2026_11_07/analysis/report_zh.txt).

| | Juliet (500) | PrimeVul (600) |
|---|---|---|
| A, direct | 51.4% | 49.3% |
| B, after the Cppcheck report | 50.8% | 50.3% |
| C, plain review | 51.4% | 48.5% |
| D, report first | 53.8% | 49.5% |
| Cppcheck alone | 51.4% | 45.3% |
| answers the report corrected / broke (B against A) | 204 / 207 | 100 / 94 |

On Juliet the report corrected 204 answers and broke 207. The model moved from calling most programs vulnerable (false-positive rate 79.6%, false-negative rate 17.6%) to calling most of them safe (36.0% and 62.4%), and accuracy stayed where guessing would put it. On these two benchmarks the model, the tool, and the two together all stay close to 50%.

### Predicting when a call will help is the open problem

If the helpful calls could be picked out beforehand, the gap between A and the hindsight bound (72.6% in the sanitizer study) would be available. Two kinds of predictors were trained to decide before the call, with every scaler, classifier and threshold fitted on training folds only and related samples kept in the same fold.

In the sanitizer study the predictors see seven numbers known before the call (the model's stated confidence, whether it answered "unknown", whether it asked for the tool, and four sizes):

| predictor | final accuracy | calls it makes |
|---|---|---|
| binary (help / no help) | 46.6% | 4.4% |
| three-class (help / neutral / harm) | 61.0% | 87.8% |

Neither beats a fixed rule: the binary one almost never calls and lands near A, the three-class one almost always calls and lands below B.

The two cannot be compared at such different call rates, so both were also made to call the same number of times: in every held-out group, the samples each predictor ranks highest. The comparison is random choice with the same number of calls per group, averaged over 100 draws.

| calls | binary | three-class | random |
|---|---|---|---|
| 30% | 53.4% | 53.2% | 51.8% |
| **50%** | **56.8%** | **56.8%** | **56.0%** |
| 80% | 61.6% | 61.4% | 62.2% |

![Accuracy at matched call budgets](experiments/results/dynamic_vulnerability_2026_11_09/analysis/figures/matched_call_budget_accuracy.png)

Random choice does as well as the binary predictor, or better, in 6 of the 100 draws at 30% calls, in 29 at 50%, and in 74 at 80%.

In the static study the predictors read the model's own hidden state (the 3,584-dimensional vector at the last token of the prompt for A). Source: [`static_utility_main_2026_11_07/controllers/report_zh.txt`](experiments/results/static_utility_main_2026_11_07/controllers/report_zh.txt).

| | Juliet | PrimeVul |
|---|---|---|
| A, never call | 51.4% | 49.3% |
| binary predictor | 48.8% | 49.8% |
| three-class predictor | 52.2% | 49.7% |

On both datasets the confidence interval of each predictor's difference from "never call" includes zero.

## Try it without the model or the data

The exported predictors of the sanitizer study are small JSON files, and the command that applies one needs only the Python standard library:

```
python experiments/dynamic_vulnerability_router.py route \
    --model experiments/results/dynamic_vulnerability_2026_11_09/analysis/router_models/three_fold_0.json \
    --features docs/example_features.json
```

It prints the predicted probabilities of help, neutral and harm, and the decision: `keep_A` or `acquire_dynamic_evidence`.

Each exported model records the SHA-256 of the script that exported it and of the analyzer whose results it was checked against. Both match the files in this repository (`exporter_sha256` and `source_analyzer_sha256` against `dynamic_vulnerability_router.py` and `analyze_dynamic_vulnerability.py`).

`python scripts/verify.py` runs every check that needs neither the model nor the data, with the standard library only:

- every script compiles
- the hashes the experiment recorded about itself match the files here (see the next section)
- every table above comes out the same when recomputed from the per-sample records: the 1,100 rows of the static study, the per-sample decisions of its predictors, and the 500 per-sample decisions of each predictor of the sanitizer study
- `route` returns a decision with each of the ten exported predictors

CI runs it on every push.

## How the experiments are kept honest

The scripts are written so that a result cannot quietly depend on something it should not:

- **Inputs and prompts are frozen before any model call.** The main studies have a `prepare` step that writes the sample list and the exact prompts, and a `run` step that only reads them.
- **Every collector records its own hash.** Result files carry the SHA-256 of the script that wrote them, and a copy of that script is saved next to the results (`runner_frozen.py`). For the pilot and for the main static experiment that copy is byte for byte the script in this repository.
- **Analysis never calls the model.** The `analyze_*` scripts read saved answers only. The predictor design was written down before the main answers existed (`freeze_static_controller_design.py`). For the sanitizer study the registration is in the repository: [`controller_preregistration.json`](experiments/results/dynamic_vulnerability_2026_11_09/controller_preregistration.json) is dated before the first model answer and names the SHA-256 of the analyzer, and that is the hash of `analyze_dynamic_vulnerability.py` here.
- **Audits are separate programs.** The `audit_*` scripts go back to the saved files and re-check them; they generate nothing and execute nothing.
- **Nothing the model writes is executed,** and the static study never runs a benchmark program. Sanitizer evidence is collected by a script that does not see the labels.

## Where to start reading

| question | read first | then |
|---|---|---|
| How does a Cppcheck report change the answer? | `static_security_utility_main.py` (the four branches) | `analyze_static_security_utility_main.py` (corrected and broken answers) |
| Are sanitizer reports from real runs useful? | `dynamic_vulnerability_study.py` (review with and without the report, from one first answer) | `analyze_dynamic_vulnerability.py` (scoring against independent labels) |
| How is the decision to call a tool made? | `train_static_utility_controllers.py` (predictors on hidden states) | `dynamic_vulnerability_router.py` (the seven-number predictor) |

All scripts are in [`experiments/`](experiments). They are kept in one folder because each one finds its data relative to its own location.

### Static study (Cppcheck)

| scripts | what they do |
|---|---|
| `run_baseline.py`, `run_castle_cppcheck.py` | tool-only baselines: Bandit on SecurityEval (Python), Cppcheck on CASTLE (C) |
| `prepare_local_pilot.py`, `run_local_model_pilot.py`, `build_local_pilot_report.py` | a 20-sample pilot that checks the pipeline end to end |
| `prepare_juliet_extension.py`, `prepare_juliet_complex_experiment.py`, `prepare_realworld_utility.py`, `run_primevul_utility_cppcheck.py` | freeze the Juliet entry points and the PrimeVul function pairs, hide anything that gives the label away, run Cppcheck |
| `static_security_utility_main.py`, `analyze_static_security_utility_main.py` | the main experiment: branches A, B, C and D on 1,100 samples, and its analysis |
| `freeze_static_controller_design.py`, `extract_static_utility_hidden_states.py`, `train_static_utility_controllers.py` | the predictors on hidden states, with grouped cross-validation |
| `static_simulation_budgeted.py`, `analyze_static_simulation_budgeted.py`, `static_utility_cost_control.py` | branch S under the same output budget, and a separate cost calibration |
| `audit_primevul_pairs.py`, `prepare_primevul_declaration_control.py`, `run_static_declaration_control.py`, `analyze_static_guard_rules.py` | checks on PrimeVul: missing context, and whether adding declarations changes the answers |

### Dynamic studies (ASan / UBSan)

| scripts | what they do |
|---|---|
| `prepare_dynamic_component_pilot.py`, `dynamic_component_pilot.py`, `analyze_dynamic_component_pilot.py` | pilot on 36 fixed inputs to cJSON, Parson, TinyExpr, picohttpparser and inih |
| `dynamic_budget_corpus.py`, `dynamic_budget_study.py`, `analyze_dynamic_budget.py`, `audit_dynamic_budget.py` | the same line extended to 72 inputs and eight workflows |
| `dynamic_vulnerability_native.py`, `dynamic_vulnerability_study.py` | the 500-entry study: collect sanitizer evidence, then branch every first answer |
| `analyze_dynamic_vulnerability.py`, `audit_dynamic_vulnerability.py`, `dynamic_vulnerability_router.py` | scoring, an evidence audit, and the exported predictors |
| `dynamic_vulnerability_decomposed.py`, `analyze_dynamic_decomposed.py`, `audit_dynamic_decomposed.py` | an extension on 100 paired entries: two-stage structured simulation against plain review |
| `measure_dynamic_vulnerability_sequential.py` | a serial timing control; no timing samples were collected |
| `prepare_arvo_dynamic.py`, `arvo_dynamic_model.py` | a protocol for real programs from ARVO; drafted and checked, not evaluated |

Other files: `plot_*.py` draw the figures, `package_*.py` archive a finished study, `build_*.py` write the reports, and `*.ps1` start and stop the local model server on Windows. `prompts.txt` is the first draft of the prompts, and `static_utility_protocol_review.txt` is an independent review of the static experiment's method (in Chinese).

## Running the experiments

This repository holds the code, the protocols and registrations, the reports, and the per-sample records the tables are computed from: each sample's label and each branch's verdict for the static study, and each predictor's decision and its effect for the sanitizer study. It does not hold what the experiments need to run again:

- the model weights (Qwen2.5-Coder-7B-Instruct, Q4_K_M GGUF) and llama.cpp (build b11756), expected under `experiments/models/` and `experiments/tools/`
- the benchmarks (Juliet, PrimeVul, CASTLE, SecurityEval) and the five C libraries, expected under `experiments/data/` and `experiments/vendor/`
- Cppcheck 2.14.0, and a Linux or WSL toolchain with ASan and UBSan for the dynamic studies
- the prompts, the model's raw answers and the sanitizer logs of the original runs

Python dependencies are in `experiments/requirements.txt` (Bandit, for the SecurityEval baseline) and `experiments/requirements-dynamic-budget.txt` (NumPy, SciPy, scikit-learn and Matplotlib, for analysis, predictors and plots).

Files are as the experiments left them, with one kind of change: absolute paths of the original machine were made relative in four PowerShell scripts and in four result files (`statistics_summary.json`, `analyzer_freeze_receipt.json`, `DELIVERY_zh.txt` and `REPRODUCE_zh.txt` of the sanitizer study). Hashes recorded elsewhere for those four result files refer to the versions before that change.

## Limitations

- **One model.** A 7-billion-parameter model in 4-bit quantization. Nothing here says how a larger model behaves.
- **Benchmark labels are not ground truth about real code.** Juliet is synthetic. PrimeVul functions are cut out of their projects and often lack the declarations, macros and callers needed to judge them.
- **The 50 Juliet groups are not 50 independent projects.** The results describe this model on this benchmark and do not show generalization to new code.
- **Sanitizer reports only cover what the chosen input reaches.** A clean run is not evidence that the program is safe, and the reports were not manually matched to the labelled weakness.
- **Costs are composed offline** from the recorded time of each step. They are not end-to-end measurements of a deployed system.

## License

MIT for the code in this repository; see [LICENSE](LICENSE). The model, the benchmarks and the tools have their own licenses and are not included.
