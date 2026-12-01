"""Make standalone figures from frozen inventory and completed measured results."""
from pathlib import Path
import argparse
import json
import os
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'vendor/static_utility_plots'))
os.environ.setdefault('MPLCONFIGDIR', str(ROOT/'tmp/mplconfig_static_utility'))
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

BASE = ROOT/'results/static_utility_main_2026_11_07'
FIG = ROOT/'output/figures/static_utility_main_2026_11_07'
COLORS = ['#314a6e', '#367e9a', '#8396aa', '#cc7b3b', '#6a557e']
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10,
                     'axes.spines.top': False, 'axes.spines.right': False,
                     'axes.titleweight': 'bold', 'svg.fonttype': 'none'})


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def save(fig, name):
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG/(name+'.png'), dpi=200, facecolor='white')
    fig.savefig(FIG/(name+'.svg'), facecolor='white')
    plt.close(fig)
    print(FIG/(name+'.png'))


def annotate(ax, bars, suffix=''):
    for bar in bars:
        ax.annotate(f'{bar.get_height():g}{suffix}',
                    (bar.get_x()+bar.get_width()/2, bar.get_height()),
                    xytext=(0, 4), textcoords='offset points', ha='center', fontsize=10)


def inventory():
    p = read(BASE/'manifest_primevul.json')['units']
    j = read(BASE/'manifest_juliet.json')['units']
    lines = np.array([u['metadata']['original_lines'] for u in p])
    bins = [80, 150, 300, 600, 1200, int(lines.max())+1]
    counts = np.histogram(lines, bins=bins)[0]
    fig, axes = plt.subplots(1, 3, figsize=(15.5, 5))
    fig.subplots_adjust(left=.065, right=.985, top=.79, bottom=.23, wspace=.34)
    fig.suptitle('Frozen experiment: 600 real-code extracts + 500 controlled analysis views',
                 fontsize=17, fontweight='bold', x=.065, ha='left', y=.98)
    fig.text(.065, .88, 'PrimeVul paired TRAIN extracts; Juliet reachable entry paths. Official snippets are preserved; project context is not complete.',
             fontsize=10, color='#43546a')
    ax = axes[0]
    bars = ax.bar(['80-149', '150-299', '300-599', '600-1199', '1200+'], counts,
                  color=COLORS[0], width=.7)
    annotate(ax, bars)
    ax.set_title('PrimeVul: natural extracted-code size', loc='left', fontsize=12)
    ax.set_ylabel('Official function extracts')
    ax.set_xlabel('Extracted lines, including comments / blanks')
    ax.set_ylim(0, max(counts)*1.19)
    ax.tick_params(axis='x', labelsize=9)
    files = [u['metadata']['n_case_files'] for u in j]
    values = [sum(n == k for n in files) for k in (1, 2, 3, 5)]
    ax = axes[1]
    bars = ax.bar(['1', '2', '3', '5'], values, color=COLORS[1], width=.65)
    annotate(ax, bars)
    ax.set_title('Juliet: complete case-file structure', loc='left', fontsize=12)
    ax.set_ylabel('Analysis views')
    ax.set_xlabel('Case files (shared support excluded)')
    ax.set_ylim(0, max(values)*1.22)
    ax = axes[2]
    tok = [np.array([u['A_prompt_tokens'] for u in units]) for units in (p, j)]
    bp = ax.boxplot(tok, orientation='horizontal', tick_labels=['PrimeVul', 'Juliet'],
                    patch_artist=True, showfliers=True,
                    flierprops={'markersize': 2, 'alpha': .3})
    for box, color in zip(bp['boxes'], COLORS):
        box.set_facecolor(color)
        box.set_alpha(.7)
    ax.set_xscale('log')
    ax.set_xlim(500, 32768)
    ax.axvline(32768, color='#a84646', linestyle='--', linewidth=1)
    ax.set_title('Actual complete initial prompt size', loc='left', fontsize=12)
    ax.set_xlabel('Qwen tokens (log scale); capacity = 32,768')
    fig.text(.065, .09,
             f'PrimeVul: 300 vulnerability/fix pairs; snippet median {np.median(lines):.0f} lines, max {lines.max():,}. '
             'Juliet: 250 good/bad pairs, 50 correlated families; 300 multi-file views.', fontsize=10)
    fig.text(.065, .045,
             'Not complete applications or an official test score. Some official extracts omit standalone declaration prefixes. '
             'Juliet case lines: median 45; support is excluded.',
             fontsize=9, color='#526174')
    save(fig, 'dataset_characteristics')
    readme = {'figure': 'dataset_characteristics', 'primevul_n': len(p), 'juliet_n': len(j),
              'primevul_original_line_bins': list(zip(['80-149', '150-299', '300-599', '600-1199', '1200+'], map(int, counts))),
              'juliet_case_file_counts': dict(zip(map(str, (1, 2, 3, 5)), values)),
              'prompt_token_stats': {s: {'median': float(np.median(v)), 'p95': float(np.quantile(v, .95)), 'max': int(v.max())}
                                     for s, v in zip(('primevul', 'juliet'), tok)}}
    (FIG/'dataset_characteristics_data.json').write_text(json.dumps(readme, indent=2), encoding='utf-8')


def measured():
    summary = read(BASE/'analysis/summary.json')
    if not summary.get('complete'):
        raise RuntimeError('Only complete measured results can be plotted here')
    suites = summary['suites']
    if isinstance(suites, list):
        suites = {s['suite']: s for s in suites}
    fig, axes = plt.subplots(2, 3, figsize=(15.5, 8.8))
    fig.subplots_adjust(left=.065, right=.985, top=.88, bottom=.13, wspace=.28, hspace=.42)
    fig.suptitle('Measured static-security assessment: full frozen cohorts', fontsize=18, fontweight='bold', x=.065, ha='left')
    labels = ['A: code', 'C: review', 'B: tool review', 'D: scan first', 'Tool only']
    for row, suite in enumerate(('primevul', 'juliet')):
        data = suites[suite]
        methods = ['A', 'C', 'B', 'D', 'tool']
        policies = data['policies']
        for col, key in enumerate(('accuracy_strict', 'FNR_invalid_as_error', 'FPR_invalid_as_error')):
            ax = axes[row, col]
            values = [100*policies[m][key] if policies[m][key] is not None else np.nan for m in methods]
            bars = ax.bar(range(5), values, color=COLORS, width=.7)
            for bar, val in zip(bars, values):
                if np.isfinite(val):
                    ax.text(bar.get_x()+bar.get_width()/2, val+1.5, f'{val:.1f}', ha='center', fontsize=10)
            ax.set_xticks(range(5), labels, rotation=24, ha='right', fontsize=9)
            ax.set_ylim(0, 110)
            if key == 'accuracy_strict':
                ax.axhline(50, color='#737b86', linestyle=':', linewidth=1,
                           label='Constant label: 50%')
                ax.legend(loc='upper left', fontsize=8, frameon=False)
            metric = {'accuracy_strict': 'Label accuracy (%)', 'FNR_invalid_as_error': 'False-negative rate (%)',
                      'FPR_invalid_as_error': 'False-positive rate (%)'}[key]
            ax.set_title(('PrimeVul' if suite == 'primevul' else 'Juliet')+' - '+metric, loc='left', fontsize=12)
            ax.grid(axis='y', alpha=.15)
            ax.set_axisbelow(True)
    fig.text(.065, .055,
             'Agreement with benchmark labels, not verified production vulnerability coverage. Invalid outputs/analyses count as errors; '
             'FNR/FPR use the conservative invalid-as-error convention.', fontsize=9, color='#526174')
    fig.text(.065, .025, 'A/B/C/D are measured model workflows. No learned router is implied by this figure; suites are reported separately.',
             fontsize=9, color='#526174')
    save(fig, 'measured_baselines')


def controllers():
    summary = read(BASE/'controllers/summary.json')
    if not summary.get('complete'):
        raise RuntimeError('Controller grouped evaluation is incomplete')
    methods = ['Never_A', 'Always_B', 'ScanFirst_D', 'Binary_LUE', 'Three_class']
    labels = ['A: no tool', 'B: always', 'D: scan first', 'Binary', 'Three-class']
    colors = [COLORS[0], COLORS[3], COLORS[4], COLORS[1], '#25866d']
    fig, axes = plt.subplots(2, 3, figsize=(15.5, 9))
    fig.subplots_adjust(left=.065, right=.985, top=.87, bottom=.22, wspace=.28, hspace=.45)
    fig.suptitle('Held-out utility policies: grouped offline replay', fontsize=18,
                 fontweight='bold', x=.065, ha='left')
    fig.text(.065, .915, 'Juliet: leave-one-CWE-out. PrimeVul: five repository/CVE-connected group folds. No call-rate quota.',
             fontsize=10, color='#43546a')
    for row, suite in enumerate(('primevul', 'juliet')):
        data = summary['suites'][suite]
        for col, key in enumerate(('accuracy', 'FNR_strict_invalid_as_error', 'call_rate')):
            ax = axes[row, col]
            values = [100*data['policies'][m][key] for m in methods]
            bars = ax.bar(range(5), values, color=colors, width=.7)
            for bar, method, val in zip(bars, methods, values):
                if method in ('Binary_LUE', 'Three_class') and data['trained_outer_test_coverage'][method] < data['n']:
                    bar.set_hatch('///')
                    bar.set_edgecolor('#333333')
                ax.text(bar.get_x()+bar.get_width()/2, val+1.5, f'{val:.1f}', ha='center', fontsize=10)
            ax.set_xticks(range(5), labels, rotation=24, ha='right', fontsize=9)
            ax.set_ylim(0, 110)
            ax.grid(axis='y', alpha=.15)
            ax.set_axisbelow(True)
            if key == 'accuracy':
                ax.axhline(50, color='#737b86', linestyle=':', linewidth=1)
            metric = {'accuracy': 'Label accuracy (%)', 'FNR_strict_invalid_as_error': 'False-negative rate (%)',
                      'call_rate': 'Selected call rate (%)'}[key]
            ax.set_title(('PrimeVul' if suite == 'primevul' else 'Juliet')+' - '+metric, loc='left', fontsize=12)
        coverage = data['trained_outer_test_coverage']
        fig.text(.065, .105-row*.033,
                 f'{suite}: Binary trained coverage {coverage["Binary_LUE"]}/{data["n"]}; '
                 f'three-class {coverage["Three_class"]}/{data["n"]}. Hatched bars include registered Never fallbacks.', fontsize=9)
    fig.text(.065, .025,
             'Calls are held-out decisions replayed over real collected outcomes, not savings already achieved during acquisition. '
             'Accuracy uses benchmark labels; conservative invalid-as-error FNR is shown.', fontsize=9, color='#526174')
    save(fig, 'heldout_utility_policies')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results', action='store_true')
    parser.add_argument('--controllers', action='store_true')
    args = parser.parse_args()
    inventory()
    if args.results:
        measured()
    if args.controllers:
        controllers()
