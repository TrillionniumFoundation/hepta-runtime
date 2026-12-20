"""Post-completion identity and exposure accounting; no new Actor/DP/RNG/statistical endpoint."""
from pathlib import Path
import gzip,hashlib,json,os,time
R=Path('/home/agent/joint196_fresh16_fivearm_20261220_r1')
D=Path(__file__).resolve().parents[1]
ARMS=['parent','reference','r3','accepted_lp','f32_q147']
EXPECTED='fede19afb14595f067193e2fb445affdf15f9d513b6a0633260cc6b9560b8538'
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def read_json(p):return json.loads(p.read_bytes())
def pin(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':sha(b)}
def save(p,b):
 p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def jsave(p,v):save(p,canonical(v)+b'\n')
def main():
 started=time.monotonic();cpu=time.process_time()
 out=D/'completed_integrity';out.mkdir(exist_ok=False)
 assert sha((R/'preparation/PROTOCOL_FROZEN.json').read_bytes())==EXPECTED
 p=read_json(R/'preparation/PROTOCOL_FROZEN.json')
 owner=read_json(R/'OUTER_RESULT.json');sup=read_json(R/'SUPERVISOR_RESULT.json');res=read_json(R/'run/RESULT.json')
 assert owner['status']==sup['status']=='COMPLETE' and owner['exit_code']==sup['exit_code']==0
 assert owner['protocol_sha256']==sup['protocol_sha256']==res['protocol_sha256']==EXPECTED
 assert res['arms']==ARMS and sup['worker_result_sha256']==sha((R/'run/RESULT.json').read_bytes())
 assert res['status']=='COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING'
 checked=[]
 for role in ['source_manifest_pin','input_manifest_pin']:
  mp=p[role];mb=Path(mp['path']).read_bytes();assert len(mb)==mp['bytes'] and sha(mb)==mp['sha256']
  for it in json.loads(mb)['files']:
   b=Path(it['path']).read_bytes();assert len(b)==it['bytes'] and sha(b)==it['sha256'];checked.append(it)
 manifest=read_json(R/'run/MANIFEST.json')
 for name,it in manifest['files'].items():
  b=(R/'run'/name).read_bytes();assert len(b)==it['bytes'] and sha(b)==it['sha256']
 c=res['counts'];n=c['states_total'];assert 0<n<=87376
 expected={'scientific_entropy_calls_started':1,'scientific_entropy_calls_completed':1,'worlds_enumerated':16,'worlds_completed':16,
 'actor_instances':5,'context_policy_instances':1,'oracle_instances':32,'law_graph_calls':32,
 'actor_predict_calls_started':n*5,'actor_predict_calls_completed':n*5,'fresh_value_passes':160,
 'fresh_value_updates':n*10,'state_value_comparisons':n*24,'optimizer_calls':0,'autograd_backward_calls':0}
 for k,v in expected.items():assert c[k]==v,(k,c[k],v)
 assert c['default_rng_calls']==c['proposal_calls_started']==c['proposal_calls_completed']<=8192
 assert c['rng_choice_calls']==6*c['default_rng_calls']<=49152
 tape=(R/'run/private/ENTROPY_TAPE.bin').read_bytes();ent=read_json(R/'run/ENTROPY_COMPLETE.json')
 assert len(tape)==ent['bytes']==131072 and sha(tape)==ent['sha256']
 raw=Path(p['known_ledger_pin']['path']).read_bytes();old=[json.loads(x) for x in raw.splitlines()]
 assert len(old)==len(set(old))==4096 and sha(raw)==p['known_ledger_pin']['sha256'] and raw.endswith(b'\n')
 mirror=Path(p['known_mirror_pin']['path']).read_bytes()
 assert sha(mirror)==p['known_mirror_pin']['sha256'] and mirror==b''.join(hashlib.sha256(s.encode()).digest() for s in old)
 rows=json.loads(gzip.decompress((R/'run/private/ALL_WORLDS_BEFORE_ANY_ACTOR_FORWARD.json.gz').read_bytes()));assert len(rows)==16
 known=set(old);new=[];meta=[];states=edges=0
 for wi,row in enumerate(rows):
  split='iid' if wi<8 else 'ood';local=wi%8
  assert row['split']==split and row['index']==local and row['global_index']==wi and 0<=row['slot']<4096
  assert row['public']['id']==p['namespace']+'/'+split+'/'+str(row['slot'])
  sig=json.dumps({k:v for k,v in row['public'].items() if k not in ('id','packets','packet_sha256')},sort_keys=True,separators=(',',':'))
  assert sig==row['signature'] and sig not in known
  if sig not in new:new.append(sig)
  wr=R/'run/private'/f'world_{wi:02d}';receipt=read_json(wr/'WORLD_COMPLETE.json')
  inp=json.loads(gzip.decompress((wr/'INPUTS.json.gz').read_bytes()));count=len(inp['states']);states+=count
  assert receipt['global_index']==wi and receipt['split']==split and receipt['index']==local and receipt['states']==count
  assert receipt['root']==inp['root'] and 0<=inp['root']<count and inp['public']==row['public']
  assert receipt['public_sha256']==sha(canonical(inp['public']))
  assert receipt['state_order_sha256']==sha(canonical([canonical(s).decode() for s in inp['states']]))
  for arm in ARMS:assert (wr/(arm+'_ORIGINAL_FORWARD.npz')).is_file()
  assert (wr/'ALL_EXACT_VALUES.json.gz').is_file()
  edges+=sum(len(es) for law in inp['raw_laws'].values() for state in law['edges'] for es in state)
  meta.append({'global_index':wi,'split':split,'index':local,'states':count,'signature_sha256':sha(sig.encode())})
 assert states==n and edges==c['all_action_edges_validated']
 proposals=sorted((R/'run/private/proposals').glob('*.json'));assert len(proposals)==c['proposal_calls_completed']
 accepted=[]
 for pp in proposals:
  row=read_json(pp);assert row['accepted']==(row['signature'] not in known) and row['historical_match']==(row['signature'] in known)
  if row['accepted']:accepted.append((row['split'],row['slot'],row['signature']))
 assert accepted==[(r['split'],r['slot'],r['signature']) for r in rows]
 assert res['sampling']['retained_peer_duplicates']==16-len(new)
 updated=raw+b''.join(canonical(s)+b'\n' for s in new)
 updated_mirror=mirror+b''.join(hashlib.sha256(s.encode()).digest() for s in new);count=4096+len(new)
 assert len(updated.splitlines())==count
 ledger=out/f'NEXT_KNOWN{count}.private.jsonl';binary=out/f'NEXT_KNOWN{count}.sha256.bin'
 save(ledger,updated);save(binary,updated_mirror)
 save(out/'EXPOSURE_APPENDIX16.private.json.gz',gzip.compress(canonical(rows),mtime=0))
 v={'status':'COMPLETED_OUTPUT_IDENTITY_AND_EXPOSURE_AUDIT','protocol_sha256':EXPECTED,
 'source_input_pins_verified':len(checked),'output_files_verified':len(manifest['files']),'states':n,'worlds':16,'raw_edge_records':edges,
 'saved_forward_containers_present':80,'old_exposure_count':4096,'new_world_draws':16,'new_unique_signatures':len(new),
 'peer_duplicate_draws':16-len(new),'final_exposure_count':count,'prior_ledger_exact_prefix_preserved':updated[:len(raw)]==raw,
 'next_ledger':pin(ledger),'next_mirror':pin(binary),'new_entropy_Actor_DP_or_statistical_endpoints':0,
 'audit_CPU_seconds':time.process_time()-cpu,'audit_wall_seconds':time.monotonic()-started,
 'scope':'Posthoc integrity/metadata accounting only. All effect estimates remain original predeclared evaluator outputs.'}
 jsave(out/'AUDIT_AND_EXPOSURE_RECEIPT.json',v);jsave(out/'WORLD_METADATA.private.json',meta)
 print(json.dumps(v,sort_keys=True))
if __name__=='__main__':main()

