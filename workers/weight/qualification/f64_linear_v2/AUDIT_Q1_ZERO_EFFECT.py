import hashlib,json,os,stat
from pathlib import Path
root=Path('/home/qian-qi/hepta-wsp-3b67/native_route_v1/e044_f64_linear_v1')
run=root/'run_q1'
assert root.resolve(strict=True)==root and run.resolve(strict=True)==run
entries=[]
for p in sorted(run.iterdir()):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink()
 b=p.read_bytes();entries.append({'name':p.name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()})
assert sorted(x['name'] for x in entries)==['NATIVE_PROTOCOL.json','RESULT.json']
r=json.loads((run/'RESULT.json').read_bytes())
assert r['phase']=='preflight' and r['evaluation_started'] is False
assert all(r[k]==0 for k in ('Core_observed','native_observed','owned_calls','Actor_calls','fit_calls'))
assert r['failures'][0]['message']=='no ambient Hepta execution override'
for rel in ['service','EVALUATION_INTENT.json','TOOL_CALLS.jsonl','NATIVE_IMAGE.json']:
 assert not (run/rel).exists() and not (run/rel).is_symlink()
print(json.dumps({'schema':'hepta.f64-linear-q1-zero-effect-audit.v1','passed':True,'root':str(root),'entries':entries,'service_exists':False,'evaluation_intent_exists':False,'tool_calls_exists':False,'Core_observed':0,'native_observed':0,'owned_calls':0,'Hepta_environment_key_names':sorted(k for k in os.environ if k.startswith('HEPTA_'))},sort_keys=True))
