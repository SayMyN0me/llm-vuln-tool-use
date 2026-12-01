"""Register controller analysis before any main model responses exist."""
from pathlib import Path
from datetime import datetime, timezone
import json

BASE = Path(__file__).resolve().parent/'results/static_utility_main_2026_11_07'
path = BASE/'controller_preregistration.json'
if path.exists():
    raise RuntimeError('Controller analysis design is already frozen')
if list((BASE/'model_raw').glob('*/*/*/response_*.json')):
    raise RuntimeError('Register before observing any formal model responses')
design = {
    'frozen_utc': datetime.now(timezone.utc).isoformat(),
    'before_first_formal_model_response': True,
    'features': 'Verified same Qwen Q4_K_M final output_norm layer vector at last token of exact A_formatted.txt. No analyzer feedback, benchmark label, CWE, project, pair ID or post-tool text enters features.',
    'feature_cost': 'Separate extraction is an additional forward pass. Measure and include extraction and routing time in implemented policy cost; never claim free reuse of generation internals.',
    'outer_splits': {'juliet': 'Leave one whole CWE out, five folds; all related family/flow/pair views remain together. Report each held-out CWE.',
                     'primevul': 'GroupKFold(5, shuffle=True, random_state=1701), grouping evaluation_group connected by repository/CVE/commit/pair/code hashes. Official validation/test are untouched.'},
    'inner_splits': {'juliet': 'Leave one of four training CWEs out.',
                     'primevul': 'GroupKFold(4, shuffle=True, random_state=1701) on outer training groups only.'},
    'preprocessing': {'scaler': 'StandardScaler fit on training features only',
                      'pca': 'PCA(min(16,n_train-1,n_features), svd_solver=randomized, random_state=1701), train only'},
    'classifier': {'name': 'LogisticRegression', 'C': 1, 'penalty': 'l2', 'solver': 'lbfgs',
                   'max_iter': 2000, 'random_state': 1701, 'class_weight': None},
    'labels': {'utility': 'On valid A/B pairs: help=wrong->right, harm=right->wrong, neutral otherwise.',
               'need': 'A verdict disagrees with dataset label.', 'direct_label_probe': 'Dataset vulnerable label, diagnostic control only.'},
    'training_gates': {'three_class': 'Each outer training set: >=20 help and >=20 harm, each spanning >=5 outer grouping units; all three classes must be present.',
                       'binary_utility': 'Each outer training set: >=20 help and >=20 non-help, each across >=5 groups.',
                       'note': 'Operational gates, not proof of statistical power. If a gate fails, record it and use Never fallback for that fold; do not drop its test views or claim a trained comparison there.'},
    'policies': {'three_class': 'call B iff P(help)-P(harm)>0; no call quota',
                 'binary_utility': 'call B iff P(help)>t; t chosen within inner grouped training folds',
                 'need': 'Supplementary matched LNE head, calls when P(A incorrect)>t; inner training-fold threshold selection only',
                 'direct_label_probe': 'Supplementary no-tool linear probe; hard vulnerable iff P(vulnerable)>0.5, not a utility controller'},
    'threshold_grid': [-1]+[i/20 for i in range(21)],
    'threshold_objective': 'Highest inner out-of-fold policy accuracy, then lower FNR, fewer calls, larger t.',
    'invalid_outputs': 'Exclude invalid A/B pairs from utility-head training. Keep every test instance; unavailable selected branch scores incorrect. Show valid-only and strict totals, gates and fallback coverage.',
    'baselines': ['Never A', 'Always two-stage B', 'Always scan-first D', 'Tool-only', 'Native A.request_tool', 'Binary utility', 'Three-class utility', 'Matched LNE', 'Direct-label linear probe (diagnostic)'],
    'primary_metrics': ['held-out dataset-label accuracy', 'FNR', 'FPR', 'natural call rate', 'helpful and harmful calls', 'implemented total cost including feature pass'],
    'uncertainty': '2000 paired group bootstrap resamples (seed1701), separate suites; for Juliet also report all five CWE folds and warn that five mechanisms do not establish new-CWE generalization.',
    'scope': 'Exploratory grouped CV on this frozen long-function training subset and synthetic cases; no official PrimeVul test result or production claim.',
}
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(design, ensure_ascii=False, indent=2)+'\n', encoding='utf-8', newline='\n')
print(path)
