"""Synthetic byte-layout and provenance rejection checks; no numerical scoring."""
from pathlib import Path
import json,os,struct,sys,time
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,sha,write_new
from actual_wire import make_actual_batch,admit_actual_batch,GROUPS,SAVED_SCORE_BYTES
from head_layout import *
def main():
 cpu,wall=time.process_time(),time.monotonic();out=ROOT/'wire_qualification_v1';out.mkdir(exist_ok=False)
 p_raw=(ROOT/'WIRE_QUALIFICATION_PROTOCOL.json').read_bytes();p=json.loads(p_raw)
 write_new(out/'CLAIM.json',canonical(dict(key=p['key'],protocol_sha256=sha(p_raw)))+b'\n')
 for pin in p['source_pins'].values():
  b=Path(pin['path']).read_bytes();need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'qualified source')
 q=b''.join(struct.pack('<I',j) for j in range(147))
 key=bytes(384)+bytes([1,0,1,0,1,0])+bytes(8)+bytes([0])*7+bytes([128])
 keys=key*GROUPS;allowed=bytes([1])*GROUPS;scores=b'\x33'*(GROUPS*SAVED_SCORE_BYTES)
 scores=b'\x11'*176+b'\x22'*176+b'\xf9'+b'\xff'*175+scores[528:-528]+b'\xa1'*528
 actions=bytes(GROUPS);sem='a1'*32;prep='b2'*32;provenance={'synthetic_test_only':'fixed raw byte markers'}
 original=dict(Q147=q,GROUP_KEYS=keys,GROUP_ALLOWED=allowed,SAVED_SCORES=scores,
  SAVED_ACTIONS=actions,semantic_sha256=sem,provenance=provenance)
 checks=[]
 for start,n in [(0,256),(188*256,11)]:
  f=make_actual_batch(q,keys,allowed,scores,actions,start,n,provenance,sem,prep)
  need(len(f['wire'])==1432+448*n and len(f['expected_output'])==1408+592*n,'exact sizes')
  need(f['wire'][256:1432]==b''.join(q[j:j+4]+bytes(4) for j in range(0,588,4)),'raw Q widening slots')
  for j in [0,n-1]:
   at=1432+j*448;gid=start+j;meta=struct.unpack_from('<4Q',f['wire'],at)
   need(meta==(j,gid,21,1),'local/global ordinal and masks')
   need(f['wire'][at+32:at+416]==keys[gid*406:gid*406+384],'all H48 raw bytes')
   need(f['wire'][at+416:at+424]==struct.pack('<Q',F64_ONE),'positive-one bias')
   need(f['wire'][at+424:at+440]==keys[gid*406+390:gid*406+406],'terminal including negative zero')
   oat=512+j*592;need(f['expected_output'][oat+64:oat+592]==scores[gid*528:(gid+1)*528],'full saved score triple copy')
  need(f['expected_output'][-896:]==bytes(896) and f['expected_output'][256:512]==f['expected_header'],'scratch and echoed binding')
  batch={'group_start':start,'rows':n};admit_actual_batch(f['wire'],f['expected_header'],original,batch,prep)
  checks.append({'case':'complete_first_or_last_batch','start':start,'rows':n,'pass':True})
 first=make_actual_batch(q,keys,allowed,scores,actions,0,256,provenance,sem,prep)
 for label,offset in [('Q_word',256),('H_word',1432+32),('group_id',1432+8),('binding',96)]:
  mutated=bytearray(first['wire']);mutated[offset]^=1
  try:admit_actual_batch(bytes(mutated),first['expected_header'],original,{'group_start':0,'rows':256},prep)
  except ValueError:checks.append({'case':'reject_changed_'+label,'pass':True})
  else:raise ValueError('binding accepted mutation '+label)
 bad=[('Q_length',q[:-1],keys,allowed,scores,actions),('scores_length',q,keys,allowed,scores[:-1],actions),
  ('illegal_winner',q,keys,allowed,scores,bytes([5])+actions[1:]),
  ('safe_mask_high_bit',q,keys,bytes([128])+allowed[1:],scores,actions),
  ('nonboolean_legal',q,keys[:384]+bytes([2])+keys[385:],allowed,scores,actions)]
 for label,a,b,c,d,e in bad:
  try:make_actual_batch(a,b,c,d,e,0,256,provenance,sem,prep)
  except ValueError:checks.append({'case':'reject_'+label,'pass':True})
  else:raise ValueError('accepted '+label)
 need(len(checks)==11,'fixed synthetic check count')
 result=dict(status='PASS_SYNTHETIC_BYTE_BINDING',protocol_sha256=sha(p_raw),checks=checks,
  synthetic_valid_fixture_batches=2,synthetic_rejection_checks=9,
  source_defined_constructor_calls=14,source_defined_constructor_returns=9,
  source_defined_binding_calls=6,actual_input_reads=0,score_products=0,argmax_computations=0,
  native=0,model=0,Actor=0,DP=0,new_candidates=0,process_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall)
 raw=canonical(result)+b'\n';write_new(out/'RESULT.json',raw)
 print(json.dumps(dict(status=result['status'],bytes=len(raw),sha256=sha(raw),CPU=result['process_cpu_seconds'])))
if __name__=='__main__':main()
