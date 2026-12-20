"""Plot public aggregate results; no private checkpoint rows are required."""
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

root = Path(__file__).resolve().parent
d = json.loads((root/'PUBLIC_ACT_SUMMARY.json').read_text())
a = {r['name']:r for r in d['arms']}
names = ['Parent head', 'Latest candidate', 'Direct edit', 'PGD, 10 steps', 'Shuffled labels', 'Protected edit', 'Temperature only*']
v = [d['baselines']['parent_head_current_features']['temperature_CE'], d['baselines']['captured_current']['temperature_CE']]
v += [a[n]['metrics']['temperature_CE'] for n in ['direct_unprotected','pgd_mse_10_unprotected','permuted_labels_unprotected','direct_protected']]
v += [d['calibration_posthoc']['parent_refitted_calibration']['temperature_CE']]
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'svg.fonttype':'none'})
fig,(ax,bx) = plt.subplots(1,2,figsize=(14,6),gridspec_kw={'wspace':.35},facecolor='#f7f9fc')
bars=ax.barh(range(7),v,color=['#718096','#365b83','#187d8d','#187d8d','#b07827','#548f73','#8668a7'],height=.64)
ax.set_yticks(range(7),names);ax.invert_yaxis();ax.set_xlim(0,.95)
for bar,x in zip(bars,v): ax.text(x+.01,bar.get_y()+.32,f'{x:.6f}',va='center',fontsize=9)
ax.set_xlabel('Calibrated cross-entropy (lower is better)')
ax.set_title('Loss improvement did not change decisions',loc='left',weight='bold',pad=14)
ax.grid(axis='x',alpha=.15);ax.set_axisbelow(True)
g=d['geometry'];lo,hi=g['parent_margin_range'];up=hi+g['max_margin_move_in_norm_ball'];gate=g['ACT_margin_threshold']
bx.barh([.35],[hi-lo],left=[lo],height=.25,color='#365b83',label='Parent range, 72 rows')
bx.barh([0],[up-lo],left=[lo],height=.25,color='#187d8d',label='Uniform loose upper bound after edit')
bx.axvline(gate,color='#b84b48',linestyle='--',linewidth=2,label='Original ACT gate')
bx.annotate('',xy=(gate,0),xytext=(up,0),arrowprops={'arrowstyle':'<->','color':'#b84b48'})
bx.text((up+gate)/2,-.24,'More than 1,600 margin units remain',ha='center',fontsize=9)
bx.set_xlim(2350,4600);bx.set_ylim(-1,.95);bx.set_yticks([])
bx.set_xlabel('Raw margin: logit(ACT) minus logit(ESCALATE)')
bx.set_title('Effective weight budget cannot reach the gate',loc='left',weight='bold',pad=14)
bx.legend(loc='upper left',frameon=False,fontsize=8)
bx.text(2420,-.56,'30 stored candidates: ACT = 0 / 40, cost = 0.5',weight='bold',fontsize=11)
bx.text(2420,-.82,'216 / 217 wrong pairs cannot flip; optimistic AUC <= 0.46',fontsize=10)
fig.suptitle('Actual Pocket4 ACT head: edit reachability and observed outcomes',x=.04,ha='left',y=.985,fontsize=16,weight='bold')
fig.text(.04,.025,'All 40 labels were previously exposed. * Temperature fit and pairwise analysis are posthoc.\nThe bound concerns an effective real 2x64 weight ball; actual F32 candidates were replayed separately.\nParent head uses current frozen features. No fresh generalization, trading benefit, or model adoption is claimed.',fontsize=9,color='#475569',linespacing=1.5)
fig.subplots_adjust(left=.15,right=.98,top=.85,bottom=.23)
fig.savefig(root/'ACT_Diagnosis_20261220.svg',facecolor=fig.get_facecolor())
fig.savefig(root/'ACT_Diagnosis_20261220.png',dpi=180,facecolor=fig.get_facecolor())
plt.close(fig)
