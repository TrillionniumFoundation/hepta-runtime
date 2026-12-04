#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent effect-receipt controls for the actual HIA observation policy."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,struct,sys
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"))
 from hia_native_loader import NativeModule
 m=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);session=m.session(output_capacity=8192,workspace_capacity=131072);calls=0;cases=0;controls=0
 stream=gzip.open(a.output/"complete-native-calls.bin.gz","xb",compresslevel=1);digest=hashlib.sha256()
 def invoke(wire,work):
  nonlocal calls
  ctypes.memmove(session._workspace,work,len(work));ctypes.memset(session._output,165,session.output_capacity)
  code,out,nextwork=session.invoke_raw(wire);body=PACK([len(wire),len(work),code,len(out),len(nextwork)])+wire+work+out+nextwork;stream.write(body);digest.update(body);calls+=1
  return code,out,nextwork
 snapshots=[]
 def run(kind,errors=(),parts=(b"abc",b"de"),uid=1000,save=False):
  nonlocal cases
  path=b"fixture" if kind in (1,2,3,6) else b""
  wire=PACK([WORD("HOBIRQ01"),1,kind,len(path),0,0,0,0])+path;work=bytes(session.workspace_capacity);active=set();read_at=0;counts={};injected=set();closed=0
  expected_error=0;expected=b"".join(parts) if kind in (1,3) else bytes((i*17)%256 for i in range(144 if kind in (2,6) else 16 if kind==4 else 390 if kind==5 else 8))
  if kind==7:expected=PACK([uid])
  while True:
   code,out,work=invoke(wire,work)
   if code!=0xfffffff0:
    assert code<0xffff0000,(kind,errors,code)
    wanted=PACK([WORD("HOBIRS01"),kind,int(expected_error!=0),expected_error,0 if expected_error else len(expected),0,0,0])+(b"" if expected_error else expected)
    assert code==len(wanted) and out==wanted+b"\xa5"*(session.output_capacity-len(wanted)),(kind,errors,code,out[:80],wanted[:80])
    assert not active
    if kind in (1,3) and not any(op==4 and err!=4 for op,ordinal,err in errors):assert closed==1,(kind,errors,closed)
    cases+=1;return
   action=struct.unpack_from("<16Q",work,256);assert action[0]==WORD("HJAUA001") and action[1]==struct.unpack_from("<Q",work,16)[0] and action[8:]==(0,)*8
   op=action[2];counts[op]=counts.get(op,0)+1
   error=0
   for index,(wanted_op,ordinal,value) in enumerate(errors):
    if op==wanted_op and counts[op]==ordinal and index not in injected:error=value;injected.add(index)
   result=0;changed=bytearray(work)
   if op==4:
    assert kind in (1,3)
    if not error:result=11;active.add(11)
    elif error!=4:expected_error=error
   elif op in (14,17):
    assert action[3] in active and op==(14 if kind==1 else 17)
    if not error:
     data=parts[read_at] if read_at<len(parts) else b"";read_at+=1;result=len(data);changed[action[4]:action[4]+result]=data
    elif error!=4:expected_error=error
   elif op==11:
    assert action[3] in active;active.remove(action[3]);closed+=1
    if error and not expected_error and kind==1:expected_error=error
   elif op in (1,3,23):
    assert op=={2:3,4:1,5:23,6:3}[kind]
    assert op!=3 or action[6]==(256 if kind==6 else 0)
    if not error:at=action[5] if op==3 else action[3];changed[at:at+len(expected)]=expected
    elif error!=4:expected_error=error
   elif op==36:
    assert kind==7
    if not error:result=uid
    elif error!=4:expected_error=error
   else:raise AssertionError(op)
   struct.pack_into("<3Q",changed,320,action[1],result,error)
   work=bytes(changed)
   if save:snapshots.append((wire,work,op))
   assert calls<10000
 try:
  for kind in range(1,8):run(kind,save=True)
  for kind in (1,3):
   readop=14 if kind==1 else 17
   plans=[((4,1,4),),((4,1,4),(4,2,4)),((4,1,2),),((4,1,13),),((readop,1,4),),((readop,2,4),),((readop,1,5),),((readop,2,5),),((11,1,4),),((11,1,5),),((readop,2,5),(11,1,13))]
   for plan in plans:run(kind,plan)
  for kind,op in ((2,3),(4,1),(5,23),(6,3),(7,36)):
   for plan in (((op,1,4),),((op,1,4),(op,2,4)),((op,1,5),),((op,1,13),)):run(kind,plan)
  for uid in (0,1,65534,2147483647,4294967295):run(7,uid=uid)
  for wire,valid,op in snapshots:
   changes=[(256,0),(264,0),(272,99),(320,0),(336,4096),*((off,1) for off in range(344,384,8))]
   if op in (1,3,11,23):changes.append((328,1))
   if op in (14,17):changes.append((328,65537))
   if op==4:changes.append((328,0))
   if op==36:changes.append((328,4294967296))
   for off,value in changes:
    before=bytearray(valid);struct.pack_into("<Q",before,off,value);before=bytes(before)
    code,out,after=invoke(wire,before);assert code==0xffffffff and out==b"\xa5"*session.output_capacity and after==before,(op,off,value,code)
    controls+=1
  stream.close()
  report={"status":"PASS","complete_effect_scenarios":cases,"malformed_receipt_controls":controls,"actual_native_calls":calls,
   "full_inputs_outputs_workspaces_recorded":True,"complete_calls_sha256":digest.hexdigest(),"native_manifest_sha256":a.manifest_sha256,
   "faults_are_explicit_receipt_fixtures":True,"real_kernel_domain_report":"host_observation_system_io_native.py",
   "directory_read_error_profile":"complete-read IO operation discards partial data; glob streaming semantics are separate","hardware_network_public_qualified":False}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
 finally:
  if not stream.closed:stream.close()
  session.close();m.close()
if __name__=="__main__":main()
