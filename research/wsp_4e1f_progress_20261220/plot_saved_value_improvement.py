"""Plot saved exact-value summaries; no model, optimization or value recurrence."""
from pathlib import Path
from fractions import Fraction
import csv
import hashlib
import json
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
rows = json.loads((ROOT / 'ROOT_VALUE_ROWS_PUBLIC.json').read_text())
assert len(rows) == 49
laws = ('independent', 'learned')
total = {k: sum(r[l][k] for r in rows for l in laws)
         for k in ('positive_states', 'zero_states', 'negative_states')}
assert total == {'positive_states': 560, 'zero_states': 40624, 'negative_states': 0}
positive = [r for r in rows if any(Fraction(r[l]['root_delta_exact']) > 0 for l in laws)]
assert [(r['domain'], r['world']) for r in positive] == [
    ('old33', 17), ('fresh5_exposed16', 1), ('fresh5_exposed16', 6)]
assert all(Fraction(r[l]['root_delta_exact']) >= 0 for r in rows for l in laws)
assert sum(Fraction(r[l]['root_delta_exact']) > 0 for r in rows for l in laws) == 6

plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 11,
                     'axes.spines.top': False, 'axes.spines.right': False,
                     'svg.fonttype': 'none', 'pdf.fonttype': 42})
fig = plt.figure(figsize=(12, 6.5), facecolor='white')
grid = fig.add_gridspec(1, 2, width_ratios=[2.1, 1], left=.07, right=.97,
                       top=.76, bottom=.24, wspace=.26)
ax = fig.add_subplot(grid[0, 0])
colors = ('#0072B2', '#D55E00')
for j, law in enumerate(laws):
    x = [i + (j-.5)*.32 for i in range(3)]
    y = [float(Fraction(r[law]['root_delta_exact'])) for r in positive]
    bars = ax.bar(x, y, width=.29, color=colors[j], label=law.capitalize()+' law')
    for bar, value in zip(bars, y):
        ax.annotate(f'{value:.5f}', (bar.get_x()+bar.get_width()/2, value),
                    xytext=(0, 5), textcoords='offset points', ha='center', fontsize=10)
ax.set_xticks(range(3), ['Old33\nvalidation 00', 'Exposed Fresh5\nIID 01 (fixed target)',
                       'Exposed Fresh5\nIID 06'])
ax.set_ylabel('Exact root-value gain versus the 576 baseline')
ax.set_ylim(0, .325)
ax.grid(axis='y', alpha=.18)
ax.set_axisbelow(True)
ax.legend(loc='upper right', frameon=False, fontsize=10)
ax.set_title('A  All environments with positive root gains', loc='left', fontweight='bold', pad=13)

right = fig.add_subplot(grid[0, 1]); right.axis('off')
right.set_title('B  Complete all-state check', loc='left', fontweight='bold', pad=13)
for y, number, label, color in [(.78, '560', 'improved state–law values', '#0072B2'),
                              (.48, '40,624', 'unchanged state–law values', '#46525A'),
                              (.18, '0', 'decreased state–law values', '#137A52')]:
    right.text(.02, y, number, fontsize=30, fontweight='bold', color=color,
               transform=right.transAxes)
    right.text(.02, y-.11, label, fontsize=11, transform=right.transAxes)

fig.text(.07, .94, 'A local Q147 edit now improves reachable root value', fontsize=20,
         fontweight='bold', color='#182B3A')
fig.text(.07, .88, 'Fixed candidate 939b31f3 · original F64 Actor · 49 exposed environments · two endpoint laws',
         fontsize=11.5, color='#46525A')
fig.text(.07, .12, 'The other 46 environments have exactly zero root change under both laws. '
         'All 41,184 state–law values were checked.', fontsize=10.5)
fig.text(.07, .07, 'Saved exact rational values, rounded only for display. '
         'The two laws are paired conditions, not independent samples. '
         'Generalization remains untested.', fontsize=9.5, color='#46525A')
for extension in ('png', 'svg', 'pdf'):
    fig.savefig(ROOT / ('Hepta_Q147_939b_Value_Improvement_20261220.'+extension),
                dpi=200, metadata={'Creator': 'Hepta saved-value visualization'})
plt.close(fig)
print(json.dumps({'source_rows': 49, 'root_positive': 6, 'root_zero': 92,
                  'state_counts': total, 'new_model_calls': 0, 'new_DP_calls': 0,
                  'outputs': [p.name for p in sorted(ROOT.glob('Hepta_Q147_939b_Value_Improvement_20261220.*'))]}))
