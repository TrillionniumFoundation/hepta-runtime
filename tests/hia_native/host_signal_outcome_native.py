#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole original signal acknowledgement/validation/audit-retention comparison."""
from pathlib import Path
from hashlib import sha256
import argparse,copy,ctypes,importlib.util,itertools,json,random,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
spec=importlib.util.spec_from_file_location('host_outcome_buffers',ROOT/'tests/hia_native/host_public_gateway_native.py')
support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);Buffer=support.Buffer
def sha(raw):return sha256(raw).hexdigest()
def encode(value):return json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()
def words(raw):return struct.unpack('<'+'Q'*(len(raw)//8),raw)
def wire(row,canonical):
 raw=canonical.encode()
 return b'HSORQ001'+struct.pack('<7Q',1,len(raw),int(row.get('transport_ok',True)),int(row.get('exit_success',True)),int(row.get('audit_ok',True)),row.get('operation',0),0)+raw
def call(module,raw,output_capacity=64,workspace_capacity=4096,workspace_fill=0):
 s=Buffer(len(raw),0xd6);s.put(0,raw);o=Buffer(output_capacity,0xa5);w=Buffer(workspace_capacity,0x5a)
 ctypes.memset(o.ptr,0xa7,o.n)
 if workspace_fill:ctypes.memset(w.ptr,workspace_fill,w.n)
 growth=[]
 for turn in range(12):
  before_o=o.bytes()
  code=int(module._entry(s.ptr,s.n,o.ptr,o.n,w.ptr,w.n))
  s.check();o.check();w.check();assert s.bytes()==raw
  assert code<0xffff0000,('native refusal',hex(code),o.bytes(min(64,o.n)))
  header=words(o.bytes(64));assert header[0]==int.from_bytes(b'HSORR001','little') and header[4:]==(0,0,0,0),header
  status=header[1];size=header[2];required=header[3]
  if status in (2,3):
   assert code==64 and size==0 and o.bytes(at=64)==before_o[64:]
   if status==2:
    assert w.n<required<=module.metadata['workspace_capacity'],(required,module.metadata['workspace_capacity'])
    old=w.bytes();new=w.grow(required);assert new.bytes(w.n)==old and new.bytes(at=w.n)==bytes(new.n-w.n)
    growth.append({'kind':'workspace','old':w.n,'required':required});w=new
   else:
    assert o.n<required<=module.metadata['output_capacity']
    old=o.bytes();new=o.grow(required);assert new.bytes(o.n)==old and new.bytes(at=o.n)==bytes(new.n-o.n)
    growth.append({'kind':'output','old':o.n,'required':required});o=new
   continue
  assert status in (0,1) and required==0 and code==64+size
  assert o.bytes(at=code)==before_o[code:]
  return status,o.bytes(size,64),o.bytes(code),growth,w.n
 raise AssertionError('unbounded growth')
def cases():
 out=[]
 def add(name,params=None,remote=None,**flags):
  p={'host':'configured','pid':123,'signal':15,'expected_identity':None} if params is None else copy.deepcopy(params)
  v={'pid':p.get('pid',123),'signal':15 if p.get('signal') is None else p['signal'],'result':'probe_succeeded' if p.get('signal')==0 else 'signal_sent','identity':'boot:123:456','atomic_identity':True,'effective_uid':0,'termination_confirmed':False}
  if remote is not None:v=copy.deepcopy(remote)
  row={'name':name,'params':p,'remote_text':json.dumps(v,ensure_ascii=False,separators=(',',':'))};row.update(flags);out.append(row)
 good={'pid':123,'signal':15,'result':'signal_sent','identity':'boot:123:456','atomic_identity':True,'effective_uid':0,'termination_confirmed':False}
 refusal={'pid':123,'signal':15,'result':'signal_refused','signal_syscall_attempted':False,'termination_confirmed':False}
 denied={**refusal,'signal_syscall_attempted':True,'signal_delivery_confirmed':False,'refusal_reason':'kernel_permission_denied','identity':'boot:123:456'}
 for signal,atomic,uid,identity,expected in itertools.product([0,15,64],[False,True],[0,2**31-1,2**63,2**64-1],['boot:123:456','中文🙂"\\\n\x00'],[False,True]):
  params={'host':'configured','pid':123,'signal':signal}
  if expected:params['expected_identity']=identity
  remote={**good,'signal':signal,'result':'probe_succeeded' if signal==0 else 'signal_sent','atomic_identity':atomic,'effective_uid':uid,'identity':identity}
  add('success-full-cross',params,remote)
 for signal in ['missing',None]:
  p={'host':'configured','pid':123}
  if signal!='missing':p['signal']=signal
  add('signal-default',p,good)
 for pid,signal,identity in itertools.product([0,1,2**31-1,2**31,2**32-1],[-2**31,-1,0,15,64,65,2**31-1],[None,'','a'*256,'a'*257,'界'*85,'界'*86]):
  p={'host':'h','pid':pid,'signal':signal,'expected_identity':identity,'sudo':False}
  add('validation-complete-boundaries',p,good,operation=1)
 values=[None,False,True,-1,0,1,15,123,0.0,15.0,123.0,2**63,2**64-1,'','signal_sent','signal_refused','kernel_permission_denied','x'*257,[],{},['identity']]
 for field in ['pid','signal','result','identity','atomic_identity','effective_uid','termination_confirmed']:
  value=copy.deepcopy(good);del value[field];add('success-missing-'+field,remote=value)
  for replacement in values:
   value={**good,field:replacement};add('success-field-'+field,remote=value)
 for base,label in [(refusal,'pre-refusal'),(denied,'permission-refusal')]:
  add(label,remote=base)
  for field in list(base):
   value=copy.deepcopy(base);del value[field];add(label+'-missing-'+field,remote=value)
   for replacement in values:
    add(label+'-field-'+field,remote={**base,field:replacement})
 for identity in ['', 'x', 'x'*256, 'x'*257, '界'*85, '界'*86, '🙂'*64, '🙂'*65,'a\n\t\x00"\\']:
  for expected in [None,identity,'mismatch']:
   add('identity-byte-boundary',{'host':'h','pid':123,'signal':15,'expected_identity':expected},{**good,'identity':identity})
 for remote in [None,False,True,0,-1,1.25,'text',[],[good],{}]:
  add('remote-top-level',remote=good,remote_text=json.dumps(remote,separators=(',',':')))
 for transport,success,audit,remote in itertools.product([False,True],[False,True],[False,True],[good,refusal,denied,None]):
  add('transport-exit-completion-audit',remote=good if remote is None else remote,remote_text=json.dumps(remote,separators=(',',':')),transport_ok=transport,exit_success=success,audit_ok=audit)
 for raw in [b'',b'{',b'null trailing',b'\xff',b'{"pid":123,"signal":15,"result":"signal_sent","identity":"\xff"}',b'NaN',b'{"x":1e999}',b'['*129+b']'*129]:
  add('raw-invalid-ack-normalized-null',remote_bytes=list(raw))
 rng=random.Random(0x48534f52)
 fields=list(good)+['signal_syscall_attempted','signal_delivery_confirmed','refusal_reason']
 for _ in range(256):
  remote=copy.deepcopy(rng.choice([good,refusal,denied]))
  for _ in range(rng.randrange(1,5)):
   field=rng.choice(fields)
   if rng.randrange(4)==0:remote.pop(field,None)
   else:remote[field]=copy.deepcopy(rng.choice(values))
  add('pinned-mixed-whole-ack',remote=remote,audit_ok=bool(rng.randrange(2)))
 add('unknown-long-host',{'host':'界'*400000,'pid':123,'signal':15},remote_text='null',audit_ok=False)
 add('complete-capture-unknown-field',remote={**good,'unrecognized':'x'*(8*1024*1024-512)})
 return out
def abi_controls(module,good_wire,want,out):
 records=[]
 def raw_call(label,raw,oc=256,wc=4096,expected=None):
  s=Buffer(len(raw));s.put(0,raw);o=Buffer(oc);w=Buffer(wc);ctypes.memset(o.ptr,0xa7,o.n);ctypes.memset(w.ptr,0x3c,w.n)
  before_s=s.bytes();before_o=o.bytes();before_w=w.bytes()
  code=int(module._entry(s.ptr,s.n,o.ptr,o.n,w.ptr,w.n));s.check();o.check();w.check()
  assert s.bytes()==before_s,label
  if expected is not None:assert code==expected,(label,hex(code),hex(expected))
  if code>=0xffff0000:assert o.bytes()==before_o and w.bytes()==before_w,label
  elif words(o.bytes(64))[1]==2:
   assert code==64 and w.bytes()==before_w and o.bytes(at=64)==before_o[64:],label
  records.append({'name':label,'code':code,'input_sha256':sha(before_s),'output_before_sha256':sha(before_o),'output_after_sha256':sha(o.bytes()),'workspace_before_sha256':sha(before_w),'workspace_after_sha256':sha(w.bytes())})
  return o.bytes()
 for n in range(64):raw_call('header-short-'+str(n),good_wire[:n],expected=0xffffffff)
 for offset,value in [(0,0),(8,0),(8,2),(16,0),(24,2),(32,2),(40,2),(48,2),(56,1)]:
  raw=bytearray(good_wire);struct.pack_into('<Q',raw,offset,value);raw_call('header-refusal-'+str(offset)+'-'+str(value),bytes(raw),expected=0xffffffff)
 for n in [0,1,31,63]:raw_call('output-prefix-refusal-'+str(n),good_wire,oc=n,expected=0xfffffffe)
 h=raw_call('whole-workspace-refusal',good_wire);need=words(h[:64])[3]
 raw_call('workspace-minus-one',good_wire,wc=need-1)
 for oc in [64,64+len(want['text'].encode())-1,64+len(want['text'].encode()),64+len(want['text'].encode())+37]:
  if oc<64:continue
  status,text,result,grows,wcap=call(module,good_wire,output_capacity=oc,workspace_capacity=need,workspace_fill=0x3c)
  assert (status,text)==(want['status'],want['text'].encode())
  records.append({'name':'exact-workspace-output-capacity-'+str(oc),'whole_result_sha256':sha(result),'growth':grows})
 (out/'abi-controls.json').write_bytes(encode(records)+b'\n');return records
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['manifest','oracle','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();rows=cases()
 original_input=b''.join(encode(row)+b'\n' for row in rows);(a.output/'original-inputs.jsonl').write_bytes(original_input)
 proc=subprocess.run([str(a.oracle)],input=original_input,capture_output=True,timeout=120)
 (a.output/'original-results.jsonl').write_bytes(proc.stdout);(a.output/'original.stderr').write_bytes(proc.stderr)
 assert proc.returncode==0,(proc.returncode,proc.stderr[-4000:]);assert not proc.stderr
 wants=[json.loads(line) for line in proc.stdout.splitlines()];assert len(wants)==len(rows)
 checks=[];failures=[];controls=[]
 with NativeModule(a.manifest,manifest_sha256=sha(a.manifest.read_bytes())) as module, (a.output/'native-results.jsonl').open('wb') as native:
  for index,(row,want) in enumerate(zip(rows,wants,strict=True)):
   raw=wire(row,want['canonical'])
   try:
    status,text,result,growth,wcap=call(module,raw)
    native.write(encode({'status':status,'text':text.decode()})+b'\n')
    assert (status,text)==(want['status'],want['text'].encode()),{'native_status':status,'original_status':want['status'],'native_text':text[:1000].decode(errors='replace'),'original_text':want['text'][:1000]}
    checks.append({'index':index,'name':row['name'],'status':'PASS','whole_request_bytes':len(raw),'whole_request_sha256':sha(raw),'whole_result_bytes':len(result),'whole_result_sha256':sha(result),'growth':growth})
   except Exception as error:
    record={'index':index,'name':row['name'],'status':'FAIL','error':repr(error)};failures.append(record);checks.append(record)
    (a.output/'failed-request.bin').write_bytes(raw);print(json.dumps(record),flush=True);break
  if not failures:controls=abi_controls(module,wire(rows[0],wants[0]['canonical']),wants[0],a.output)
 report={'schema':'hepta.runtime.host-signal-outcome.whole-original.v1','passed':not failures and len(checks)==len(rows),'case_count':len(checks),'expected_case_count':len(rows),'controls':len(controls),'cases':checks,'failures':failures,'manifest_sha256':sha(a.manifest.read_bytes()),'oracle_binary_sha256':sha(a.oracle.read_bytes()),'original_operator_functions_unchanged':True,'whole_string_comparison':True,'raw_ack_parse_normalization_required':True,'actual_audit_dispatch_qualified':False,'public_handler_qualified':False,'elapsed_seconds':time.monotonic()-start}
 (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ['cases','failures']}),flush=True)
 if failures:raise SystemExit(1)
if __name__=='__main__':main()
