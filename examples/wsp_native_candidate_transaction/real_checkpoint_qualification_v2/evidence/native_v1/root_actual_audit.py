"""Independent retained-byte audit; no implementation/native/model imports."""
from pathlib import Path
from collections import Counter, defaultdict
import gzip, hashlib, json, struct, zipfile
R=Path('/tmp/hepta_txn_qualified_wiring_5177_v2/actual_retained_v1')
def sha(b):return hashlib.sha256(b).hexdigest()
raw=(R/'complete_native_qualification_private.zip').read_bytes()
assert len(raw)==1438921 and sha(raw)=='fcf8d147028aac55feab7ae5946c79e9845d83dc221453bcdc4acdc2956c77a9'
mb=(R/'ARCHIVE_MANIFEST.json').read_bytes()
assert len(mb)==18739 and sha(mb)=='2541c40846bd0731881451a969ce75450924df22d976dbbc517b766c143bf2f3'
m=json.loads(mb)
with zipfile.ZipFile(R/'complete_native_qualification_private.zip') as z:
 assert z.testzip() is None and len(z.namelist())==104==len(set(z.namelist()))
 assert set(z.namelist())==set(m['members'])
 d={n:z.read(n) for n in z.namelist()}
for n,b in d.items():assert len(b)==m['members'][n]['bytes'] and sha(b)==m['members'][n]['sha256']
result=json.loads(d['run/RESULTS.json']);led=[json.loads(x) for x in d['run/private_native/NATIVE_LEDGER.jsonl'].splitlines()]
assert len(led)==96
by=defaultdict(lambda:defaultdict(list));counts=Counter();seen=set()
for i in range(0,96,2):
 a,b=led[i:i+2];assert a['event']=='before_native' and b['event']=='native_returned'
 assert (a['id'],a['case'],a['kind'])==(b['id'],b['case'],b['kind']) and a['id'] not in seen
 seen.add(a['id']);counts[a['kind']]+=1
 for k in ('controller','patch'):assert a['counts_upper_bound'][k]==counts[k]==b['returned'][k]
 tb=d['run/private_native/'+a['id']+'.json'];assert sha(tb)==b['transcript_sha256']
 by[a['case']][a['kind']].append(json.loads(tb))
assert dict(counts)=={'controller':43,'patch':5}==result['native_counts']==result['native_returned']
summaries=[]
for rr in result['cases']:
 case=rr['case'];p='run/'+case+'/';hist=json.loads(d[p+'CONTROL_HISTORY.json']);ts=by[case]['controller']
 assert len(hist)==len(ts)==rr['native_calls']['controller']
 prior=bytes(800)
 for i,(h,t) in enumerate(zip(hist,ts)):
  s=bytes.fromhex(t['state_before_hex']);e=bytes.fromhex(t['event_before_hex']);o=bytes.fromhex(t['output_after_hex'])
  assert t['status']==800 and t['extents']==[800,768,800] and [len(s),len(e),len(o)]==[800,768,800]
  assert s==prior and t['state_input_after_hex']==t['state_before_hex'] and t['event_input_after_hex']==t['event_before_hex']
  it=h['intent'];sh=struct.unpack_from('<8Q',s);eh=struct.unpack_from('<8Q',e);oh=struct.unpack_from('<8Q',o)
  assert sh[3]==i==it['expected_sequence'] and eh[4]==i and oh[3]==i+1
  assert sha(s)==it['prior_state_sha256'] and sha(o)==h['returned_state_sha256']
  rh=h['receipt_sha256'];rb=d[p+'receipts/'+rh+'.json'];assert sha(rb)==rh and json.loads(rb)['request']==it
  assert e[608:640]==s[608:640]==bytes.fromhex(it['previous_receipt']) and e[640:672]==o[608:640]==bytes.fromhex(rh)
  assert e[64:608]==o[64:608] and e[672:768]==b''.join(bytes.fromhex(x) for x in it['observed_artifact_canonical_payload'])
  assert oh[0]==int.from_bytes(b'WSPTXV1\0','little') and oh[1]==1 and oh[6]==1
  if it['op']=='ACCEPT_LOCAL':assert sh[2]==6 and sh[4]==7 and sh[7]==0 and oh[2]==7
  if it['op']=='VERIFY_GATE' and it['outcome']=='FAIL':assert oh[2]==8 and oh[4]==3 and oh[7]==4
  if it['op']=='ABORT':assert it['outcome']=='ERROR' and oh[2]==8 and oh[4]==3 and oh[7]==20
  prior=o
 assert prior==d[p+'FINAL_STATE.bin']
 par=d[p+'parent_original.bin'];can=d[p+'candidate_staged.bin']
 pm=json.loads(gzip.decompress(par));cm=json.loads(gzip.decompress(can))
 def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
 def head(x):
  n=x['network'];v=[v for w,b in zip(n['w2'],n['b2']) for v in [*w,b]]
  assert len(v)==196
  return struct.pack('<196d',*v)
 pb,cb=head(pm),head(cm);bi=hist[-1]['intent']['bindings']
 assert [sha(par),sha(canon(pm)),sha(pb)]==[bi['parent_'+s] for s in ('artifact','canonical','payload')]
 assert [sha(can),sha(canon(cm)),sha(cb)]==[bi['candidate_'+s] for s in ('artifact','canonical','payload')]
 pm['network']['w2']=cm['network']['w2'];pm['network']['b2']=cm['network']['b2'];assert canon(pm)==canon(cm)
 changed=[i for i in range(196) if pb[i*8:i*8+8]!=cb[i*8:i*8+8]]
 assert changed==(list(range(147)) if rr['kind']=='Q26' else list(range(147,196)))
 for ix,t in enumerate(by[case]['patch']):
  a=bytes.fromhex(t['base_before_hex']);patch=bytes.fromhex(t['patch_before_hex']);out=bytes.fromhex(t['output_after_hex'])
  assert t['base_after_hex']==t['base_before_hex'] and t['patch_after_hex']==t['patch_before_hex'] and t['status']==1568
  assert a==(pb if ix==0 else cb) and out==(cb if ix==0 else pb)
  assert sha(patch)==bi['forward_patch' if ix==0 else 'inverse_patch']
  rows=list(struct.iter_unpack('<QQQ',patch));assert [i for i,_,_ in rows]==changed
  target=bytearray(a)
  for i,old,new in rows:
   assert struct.unpack_from('<Q',a,8*i)[0]==old
   struct.pack_into('<Q',target,8*i,new)
  assert bytes(target)==out
 if rr['phase']=='ROLLED_BACK':assert d[p+'returned_parent.bin']==par
 for st in json.loads(d[p+'STORE_HISTORY.json']):
  b=d[p+st['name']];assert len(b)==st['bytes'] and sha(b)==st['sha256'] and st['readback_completed']
 summaries.append({k:rr[k] for k in ('case','phase','gate_status','native_calls','whole_original_gzip_restored')})
refs=by['abi_refusals']['controller'];assert len(refs)==14
for t,r in zip(refs,result['refusals']):
 assert t['status']==t['expected']==r['expected'] and t['name']==r['name']
 for a,b in [('state_before_hex','state_after_hex'),('event_allocation_before_hex','event_allocation_after_hex'),('output_before_hex','output_after_hex')]:assert t[a]==t[b]
review={'schema':'wsp-real-native-independent-root-byte-audit-v1','status':'PASS','archive_sha256':sha(raw),'authenticated_members':104,'ledger_entries':96,'original_native_calls':dict(counts),'successful_controller_transcripts':29,'refusal_transcripts':14,'exact_head_patch_transcripts':5,'whole_gzip_restore_cases':2,'cases':summaries,'new_native_model_solver_DP_calls':0,'scope':'Independent stdlib hashes, byte/state/receipt chains and exact sparse head-word application; no implementation imports. Original scientific executors remain trusted. No new per-state or full-forward evaluation. No production, crash-atomicity or general optimality claim.'}
o=Path('/tmp/hepta_txn_root_actual_review_5177_v1');o.mkdir(exist_ok=False);(o/'ROOT_ACTUAL_AUDIT.json').write_text(json.dumps(review,indent=2)+'\n')
print(json.dumps(review,indent=2))
