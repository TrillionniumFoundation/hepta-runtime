from pathlib import Path
import json
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

root=Path('/tmp/bbec3217471b-root/tiny7_residual_wsp')
data=json.loads((root/'replay_output/evaluation/SUMMARY.json').read_text())
arms=[('ce_ridge','CE closed form'),('ce_same_j_adam1000','CE same-J Adam'),
      ('brier_ridge','Brier closed form'),('brier_same_j_adam1000','Brier same-J Adam'),
      ('ce_norm_matched_random','CE-norm random'),('brier_norm_matched_random','Brier-norm random'),
      ('head_ce','Head CE training'),('head_brier','Head Brier training'),
      ('full_ce','Full CE training'),('full_brier','Full Brier training'),
      ('aspire_naive_neuron_drop','Naive neuron removal'),('aspire_schur_absorption','Schur absorption')]
metrics=[('brier','Brier improvement (x 10,000)',-10000),('accuracy','Accuracy change\n(percentage points)',100),('macro_recall_present_classes','Macro recall change\n(percentage points)',100)]
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'axes.spines.left':False})
fig,axs=plt.subplots(1,3,figsize=(14,7.7),sharey=True)
colors=['#176b87','#42a6a1','#f2a541'];records=[]
for ax,(key,label,scale) in zip(axs,metrics):
    values=[]
    for arm,_ in arms:
        rr=[]
        for s in data['seeds']:
            d={a['arm']:a['metrics'] for a in s['arms']}
            rr.append((d[arm][key]-d['noop'][key])*scale)
        values.append(rr)
    values=np.asarray(values);means=values.mean(1)
    ax.barh(np.arange(len(arms)),means,height=.55,color='#d9e4e8',edgecolor='none',zorder=1)
    ax.axvline(0,color='#45545c',lw=.8,zorder=2)
    for k in range(3):ax.scatter(values[:,k],np.arange(len(arms))+(k-1)*.13,color=colors[k],s=24,zorder=3,label=str(data['seeds'][k]['seed']))
    ax.set_xlabel(label,labelpad=12);ax.grid(axis='x',color='#e6ebef',lw=.7,zorder=0)
    ax.tick_params(axis='y',length=0)
    for y in (3.5,5.5,9.5):ax.axhline(y,color='#d7dfe3',lw=.7,ls='--')
    records.append({'metric':key,'scale':scale,'arms':[{'arm':a,'values':v.tolist(),'mean':float(m)} for (a,_),v,m in zip(arms,values,means)]})
axs[0].set_yticks(np.arange(len(arms)),[name for _,name in arms]);axs[0].invert_yaxis()
axs[0].legend(loc='upper left',bbox_to_anchor=(-.02,-.13),ncol=3,frameon=False,title='Training seed (same evaluation rows)')
fig.suptitle('Direct edits lower loss modestly; quality depends on the metric',x=.02,y=.985,ha='left',fontsize=17,fontweight='bold',color='#153244')
fig.text(.02,.94,'Tiny7 independent replay | 9,216 historical rows | 3 fixed seeds | historical evaluation already exposed',fontsize=11,color='#4e626e')
fig.text(.02,.02,'Bars: seed means. Dots: individual seeds, not confidence intervals. Positive values indicate improvement.\nAll 15 arms, including the class prior and permuted-label control, are reported in the result table. No trading-return estimate.',fontsize=9,color='#4e626e')
fig.subplots_adjust(left=.17,right=.975,top=.89,bottom=.21,wspace=.24)
out=Path('/workspace/library-files/Hepta_Tiny7_Replay_Quality_20261221_bbec.png')
fig.savefig(out,dpi=180,facecolor='white')
(root/'PLOT_DATA.json').write_text(json.dumps(records,indent=2)+'\n')
print(out)
