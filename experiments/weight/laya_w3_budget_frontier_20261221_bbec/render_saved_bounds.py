from pathlib import Path
from fractions import Fraction as F
import hashlib,json,csv,time
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

root=Path(__file__).resolve().parent
raw=(root/'run_v1/RESULT.json').read_bytes()
assert hashlib.sha256(raw).hexdigest()=='b8e08366000f694a950d6da639e49eeaf896e695d04ef3c1cb35792adc3648e9'
r=json.loads(raw)
def exact(x):return F(int(x['numerator_hex'],16),int(x['denominator_hex'],16))
rows=sorted([x for x in r['rows'] if not x['parent_ideal_correct']],key=lambda x:exact(x['necessary_multiplier_lower_bound']))
assert len(rows)==31 and all(x['global_budget_alone_excluded'] for x in rows)
out=root/'display_v2';out.mkdir(exist_ok=False)
with (out/'ALL_32_ROW_BOUNDS.csv').open('x',newline='') as f:
    w=csv.writer(f);w.writerow(['row','target','parent_ideal_correct','necessary_radius_multiplier_display_only','global_budget_excludes_correction','limiting_competitor'])
    for x in r['rows']:
        b=x['necessary_multiplier_lower_bound'];w.writerow([x['row'],x['target'],x['parent_ideal_correct'],None if b is None else b['display_float'],x['global_budget_alone_excluded'],x['limiting_competitor_for_lower_bound']])
start,cpu=time.monotonic(),time.process_time()
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'svg.hashsalt':'hepta-w3-budget-20261221','axes.spines.top':False,'axes.spines.right':False})
fig,ax=plt.subplots(figsize=(11.2,6.4),layout='constrained')
vals=[float(exact(x['necessary_multiplier_lower_bound'])) for x in rows]
g=r['global_radius_multiplier_display_only']
ax.axhspan(0,g,color='#e9f3f1',zorder=0)
ax.hlines(g,.4,31.6,color='#147d72',linestyle='--',lw=2,label='Original global budget, W3 layer cap removed')
ax.hlines(1,.4,31.6,color='#7f8a99',linestyle=':',lw=1.5,label='Original W3 layer budget')
ax.scatter(range(1,32),vals,s=47,color='#1b3053',edgecolors='white',linewidths=.7,zorder=3,label='Necessary radius lower bound for each incorrect row')
ax.set(xlim=(.4,31.6),ylim=(0,54),xticks=[1,5,10,15,20,25,31],xlabel='31 originally incorrect PRICE training rows, sorted by bound',ylabel='Radius / original W3 radius')
ax.grid(axis='y',alpha=.18)
ax.text(16,g+1.3,f'Global budget permits only {g:.2f}×',color='#11655e',ha='center',fontweight='bold')
ax.text(16,49.8,f'All correction bounds are at least {min(vals):.2f}× to {max(vals):.2f}×',ha='center',color='#1b3053',fontweight='bold')
ax.legend(loc='lower center',frameon=True,facecolor='white',framealpha=.95,fontsize=9)
fig.suptitle('W3-only editing cannot correct another training row within the global budget',fontsize=15,fontweight='bold')
ax.set_title('Fixed original hidden states · ideal merged W3 · identical parent-centred norm',fontsize=11,pad=13)
fig.text(.02,-.025,'Necessary bounds only: meeting a bound does not establish a realizable shared model. No new forward or fit.',fontsize=9,color='#555f6c')
name='Hepta_Laya_W3_Global_Budget_Bound_20261221_bbec'
fig.savefig(out/(name+'.png'),dpi=190,bbox_inches='tight')
fig.savefig(out/(name+'.svg'),bbox_inches='tight',metadata={'Date':'2026-12-21'})
plt.close(fig)
receipt={'schema':'hepta.saved-w3-bound-render.v1','actual_projection_rerun':False,'model_or_H_reads':0,'forward_fit_DP':0,'source_RESULT_sha256':hashlib.sha256(raw).hexdigest(),'plotting_CPU_seconds':time.process_time()-cpu,'plotting_wall_seconds':time.monotonic()-start,'files':[{'name':p.name,'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(out.iterdir())]}
(out/'RENDER_RECEIPT.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))
