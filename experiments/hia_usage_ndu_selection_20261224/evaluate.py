"""Advisory NDU selection of measured HIA source strategies, not code adoption."""
from pathlib import Path
from hashlib import sha256
from fractions import Fraction
import json,sys,statistics,subprocess
D=Path(__file__).resolve().parent;R=D.parent
sys.path.insert(0,str(R/'hia-train3-1410-review'))
from hepta.hia_ndu_optimizer import _native_rank
Q32=1<<32
def digest(b):return sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def q(x):return int(round(x*Q32))
bench=R/'runtime-usage-div10-opt-591-lab/benchmark-summary.json'
baseline=R/'runtime-usage-native-591-lab/summary.json'
candidate=R/'runtime-usage-div10-opt-591-lab/summary.json'
proof=R/'runtime-usage-div10-opt-591-lab/proof-summary.json'
b,c,p=(json.loads(x.read_text()) for x in (baseline,candidate,proof))
assert b['oracle_rows']==c['oracle_rows']==218 and b['counts']==c['counts']
assert p['source_sha256']==c['source_sha256'] and p['baseline_source_sha256']==b['source_sha256']
assert p['obligations']['final_exact_division']['status']=='unsat'
observations=json.loads(bench.read_text())
assert observations['baseline_source_sha256']==b['source_sha256'] and observations['optimized_source_sha256']==c['source_sha256']
inputs={'baseline_receipt':digest(baseline.read_bytes()),'optimized_receipt':digest(candidate.read_bytes()),'source_proof':digest(proof.read_bytes()),'paired_benchmark':digest(bench.read_bytes())}
objective={'scope':'finite measured native usage projection on same host/source facts','cost':'median process CPU per call divided by baseline median in each paired workload, equal weighting over selected workloads','uncertainty':'max absolute observed CPU deviation from own median divided by baseline median; bounded empirical dispersion, not a probability','resource':'incremental native image size over the current same-backend baseline, normalized to current size','hard_gate':'same source-bound original outputs/atomic refusals and source arithmetic lemmas; not a whole-program safety proof','abstain':'retain current baseline image; no new action, same measured performance and variability','negative_control':'unverified semantic shortcut given optimistic zero cost solely to prove hard-refusal precedence','weights':'equal workloads within each backend; no claim optimal over unmeasured tasks'}
paths={'binary':str(R/'hia-ndu-bridge-release-target/release/hia-ndu-bridge'),'build_receipt':str(R/'hia-ndu-bridge-release-build/build-receipt.json')}
requests=[]
def metrics(cases,backend):
 vals={'baseline':[],'optimized':[]};uncs={'baseline':[],'optimized':[]}
 for item in cases:
  v0=[Fraction(x['baseline_cpu_ns'],item['iterations_per_arm_per_pair']) for x in item['pairs']]
  v1=[Fraction(x['optimized_cpu_ns'],item['iterations_per_arm_per_pair']) for x in item['pairs']]
  norm=statistics.median(v0)
  for name,vs in (('baseline',v0),('optimized',v1)):
   center=statistics.median(vs);vals[name].append(center/norm)
   uncs[name].append(max(abs(x-center) for x in vs)/norm)
 if backend=='direct': size0=(R/'runtime-usage-native-591-lab/direct.so').stat().st_size;size1=(R/'runtime-usage-div10-opt-591-lab/direct.so').stat().st_size
 else:size0=(R/'runtime-usage-native-591-lab/b2-usage.image.bin').stat().st_size;size1=(R/'runtime-usage-div10-opt-591-lab/b2-usage.image.bin').stat().st_size
 return {k:{'cost':q(sum(vals[k],Fraction(0))/len(cases)),'uncertainty':q(sum(uncs[k],Fraction(0))/len(cases)),'resource':q(Fraction(max(0,(size1 if k=='optimized' else size0)-size0),size0))} for k in vals}
def row(name,m,hard,support):
 return {'id':name,'cost_q32':m['cost'],'uncertainty_q32':m['uncertainty'],'resource_q32':m['resource'],'hard_violation':hard,'support_sha256':support}
for backend in ('direct','historical_b2'):
 cases=[x for x in observations['cases'] if x['backend']==backend]
 for case in [*[[x] for x in cases],cases]:
  label=backend+':'+(case[0]['case'] if len(case)==1 else 'equal_weight_portfolio')
  m=metrics(case,backend)
  identity0=digest(canon({'source':b['source_sha256'],'inputs':inputs,'label':label,'metrics':m['baseline']}));identity1=digest(canon({'source':c['source_sha256'],'inputs':inputs,'label':label,'metrics':m['optimized']}))
  control=digest(canon({'type':'deliberate unverified candidate','proof_mutants':p['obligations'],'label':label}))
  req={'schema':'hepta.hia.ndu-request.v1','objective_sha256':digest(canon({**objective,'profile':label})),'generation':1,'resource_cap_q32':Q32,'candidates':[row('abstain',m['baseline'],False,identity0),row('retain_baseline',m['baseline'],False,identity0),row('optimized_shift_add',m['optimized'],False,identity1),row('unverified_shortcut',{'cost':0,'uncertainty':0,'resource':0},True,control)]}
  result,native_identity=_native_rank(paths,req,timeout_s=10)
  assert result['authority']=='ADVISORY_ONLY' and not result['proves_program_safety'] and not result['global_optimality_established']
  assert any(x['id']=='unverified_shortcut' for x in result['rejected'])
  requests.append({'scenario':label,'metrics_q32':m,'request':req,'actual_native_result':result,'native_identity':native_identity})
  print(label,result['disposition'],result['advisory_recommendation'],flush=True)
# no automatic adoption: save evidence of all dispositions, including any
# nondominated ties/uncertainty cases, not only favorable recommendations.
out={'schema':'hepta.hia.private.measured-strategy-selection.v1','source_candidate':'44616ebf86be3ab385eccc141873dfc33aebdd71','inputs':inputs,'objective':objective,'native_rank_identity':requests[0]['native_identity'],'scenarios':requests,'authority':'ADVISORY_ONLY','production':False}
(D/'selection.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
