"""Plot saved exact results only; no new model, argmax or DP."""
from pathlib import Path
from fractions import Fraction
import gzip,hashlib,json,csv,os
os.environ['MPLCONFIGDIR']='/home/agent/fresh6_root_value_reproduction_20261220_r2/plot_cache'
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
R=Path('/home/agent/fresh6_root_value_reproduction_20261220_r2')
O=R/'public';f=R/'run/RESULT.json'
assert hashlib.sha256(f.read_bytes()).hexdigest()=='6dcec756778a1e36ca07f9ba210e97bb56de2f7453ef253c3b9787c8c966ad10'
r=json.loads(f.read_bytes());q=lambda d:Fraction(int(d['n'],16),int(d['d'],16))
cells=[]
for f in sorted((R/'run/global_cells').glob('*.gz')):cells.extend(json.loads(gzip.decompress(f.read_bytes())))
assert len(cells)==1349 and [x['global_cell'] for x in cells]==list(range(1349))
beta=q(r['root_value_path']['global_root_safe_intervals_both_laws'][0][1])
safe=[c for c in cells if c['all_256_roots_nondecreasing']]
assert all(q(c['mean_all_256_root_deltas'])==0 and not c['at_least_one_strict_root_gain'] for c in safe)
world=json.loads(gzip.decompress((R/'run/world_052/ROOT_VALUE_CELLS.json.gz').read_bytes()))
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False})
fig,(a,b)=plt.subplots(2,1,figsize=(11,7),layout='constrained')
keys=['iid_learned','iid_independent','ood_learned','ood_independent']
for k,c,label in zip(keys,['#096b8a','#39a0b5','#cf6e13','#e6aa3e'],['IID / learned law','IID / independent law','OOD / learned law','OOD / independent law']):
 xx=[];yy=[]
 for cell in cells:
  lo,hi=map(q,cell['region'][:2])
  if lo<hi:xx.extend([float(lo),float(hi),float('nan')]);yy.extend([float(q(cell['mean_by_split_and_law'][k]))]*2+[float('nan')])
 a.plot(xx,yy,color=c,lw=1.6,label=label)
a.set_xscale('symlog',linthresh=.001,linscale=.8);a.set_xlim(0,1.01)
a.axhline(0,color='#667788',lw=.7);a.set_ylabel('Mean root-value change within group')
a.set_xlabel('Saved-score interpolation α (expanded near zero)')
a.set_title('A. Group averages can rise while individual roots lose value',loc='left',fontweight='bold')
a.legend(ncol=2,loc='upper left',frameon=False,fontsize=9)
for cell in world['cells']:
 lo,hi=map(q,cell['region'][:2]);val=float(q(cell['root_deltas']['learned']))
 if lo==hi and float(lo)<=.02:b.plot(float(lo),val,'o',ms=3,color='#1b6684')
 elif lo<hi and float(lo)<.02:b.plot([float(lo),min(float(hi),.02)],[val,val],color='#1b6684',lw=2.4)
b.scatter([float(beta)],[0],s=45,color='#1b6684',zorder=5)
b.scatter([float(beta)],[-.09],s=48,facecolor='white',edgecolor='#1b6684',lw=1.6,zorder=5)
b.text(float(beta)/2,.008,'All 256 roots unchanged',ha='center',fontsize=9)
b.text(.013,-.075,'World 52: −0.09 under both laws\nfirst reachable loss after β',ha='center',fontsize=9,color='#8d3040')
b.set_ylim(-.111,.025);b.set_xlim(0,.02);b.set_ylabel('IID world 52 root-value change');b.set_xlabel('Saved-score interpolation α')
b.set_title('B. Exact feasible interval [0, β], β = 0.006343824673227086',loc='left',fontweight='bold')
for ax in (a,b):
 ax.axvspan(0,float(beta),color='#d4eade',alpha=.8,zorder=0);ax.axvline(float(beta),color='#b33b46',ls='--',lw=1.1)
 ax.grid(axis='y',color='#e5eaf0',lw=.7)
fig.suptitle('No strict gain on the fixed direction under all-root protection',fontsize=15,fontweight='bold')
for suffix in ['png','svg']:fig.savefig(O/('root_value_path.'+suffix),dpi=180)
plt.close(fig)
fields=['cell','left','right','left_closed','right_closed','all_roots_nondecreasing','strict_gain','mean_all_roots']+keys
with (O/'root_value_path_cells.csv').open('x',newline='') as f:
 w=csv.writer(f);w.writerow(fields)
 for c in cells:
  lo,hi,lc,rc=c['region']
  w.writerow([c['global_cell'],str(q(lo)),str(q(hi)),lc,rc,c['all_256_roots_nondecreasing'],c['at_least_one_strict_root_gain'],str(q(c['mean_all_256_root_deltas']))]+[str(q(c['mean_by_split_and_law'][k])) for k in keys])
v={'status':'PRESENTATION_FROM_SAVED_RESULTS_ONLY','model_calls':0,'new_argmax':0,'new_DP':0,'plotting_rng_calls':0,
 'result_sha256':hashlib.sha256((R/'run/RESULT.json').read_bytes()).hexdigest(),'global_cells':len(cells),'safe_cells':len(safe),
 'root_safe_region':r['root_value_path']['global_root_safe_intervals_both_laws'],'first_negative_world52_cell':world['cells'][3]}
(O/'PLOT_PROVENANCE.json').write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
print(json.dumps({p.name:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in O.iterdir() if p.is_file()},indent=2))
