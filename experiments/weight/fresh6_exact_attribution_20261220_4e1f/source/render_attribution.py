"""Render already-completed exact results. No model or value computation."""
from pathlib import Path
import json
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
data = json.loads((ROOT / 'run/RESULT.json').read_bytes())
groups = data['attribution']['groups']
order = ['iid/learned', 'iid/independent', 'ood/learned', 'ood/independent']
labels = ['IID\nLearned law', 'IID\nIndependent law', 'OOD\nLearned law', 'OOD\nIndependent law']
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10, 'axes.spines.top': False,
                     'axes.spines.right': False, 'svg.fonttype': 'none'})
fig, axes = plt.subplots(1, 2, figsize=(12.4, 4.5), constrained_layout=True)
colors = ['#4265a8', '#d28a35', '#339a86']
positive, negative = [0.0] * 4, [0.0] * 4
for field, label, color in zip(['terminal_component', 'fee_component', 'continuation_component'],
                             ['Terminal payoff', 'Fee effect', 'Continuation value'], colors):
    values = [groups[k][field]['display'] / 64 for k in order]
    bottoms = [positive[i] if v >= 0 else negative[i] for i, v in enumerate(values)]
    axes[0].bar(range(4), values, bottom=bottoms, color=color, label=label, width=.62)
    for i, v in enumerate(values):
        if v >= 0:
            positive[i] += v
        else:
            negative[i] += v
net = [groups[k]['delta_mean']['display'] for k in order]
axes[0].plot(range(4), net, 'D', color='#151e2e', label='Net value change', markersize=6)
axes[0].set_title('A  Exact three-part decomposition', loc='left', fontweight='bold')
axes[1].bar(range(4), [groups[k]['positive_contribution']['display']/64 for k in order],
            color='#339a86', width=.62, label='Positive weighted advantages')
axes[1].bar(range(4), [groups[k]['negative_contribution']['display']/64 for k in order],
            color='#c45d67', width=.62, label='Negative weighted advantages')
axes[1].plot(range(4), net, 'D', color='#151e2e', label='Net value change', markersize=6)
axes[1].set_title('B  Gains conceal local regressions', loc='left', fontweight='bold')
for ax in axes:
    ax.axhline(0, color='#64748b', linewidth=.8)
    ax.set_xticks(range(4), labels)
    ax.set_ylabel('Expected utility change per world')
    ax.set_axisbelow(True)
    ax.grid(axis='y', alpha=.16)
    ax.legend(frameon=False, fontsize=8, loc='upper right')
    ax.set_ylim(-.027, .071)
fig.suptitle('Fixed 939b versus 576: posthoc attribution of 128 exposed worlds',
             fontsize=14, fontweight='bold')
dest = ROOT / 'figures'
dest.mkdir(exist_ok=True)
fig.savefig(dest / 'Fresh6_Exact_Posthoc_Attribution_20261220.png', dpi=220)
fig.savefig(dest / 'Fresh6_Exact_Posthoc_Attribution_20261220.svg')
plt.close(fig)
