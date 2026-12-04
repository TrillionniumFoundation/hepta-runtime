#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Independently reread and replay every full HIA call from actual SSH capture."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,json,struct,sys,time
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def u(b,at):return struct.unpack_from('<Q',b,at)[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','owner-build','journal','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
 build_raw=(a.owner_build/'BUILD.json').read_bytes();build=json.loads(build_raw)
 modules={};sessions={};source_pins={}
 labels={1:'admission',2:'child',3:'core',4:'io',5:'future'}
 raw=a.journal.read_bytes();at=0;calls=[];counts={};total=0;identities=set()
 try:
  for identity,label in labels.items():
   row=build['members'][label];manifest=Path(row['manifest']);mraw=manifest.read_bytes();assert pin(mraw)==row['manifest_pin']
   n=NativeModule(manifest,manifest_sha256=sha256(mraw).hexdigest());modules[identity]=n
   source_pins[identity]={'manifest':pin(mraw),'source':row['original_source'],'image':row['image']}
  while at<len(raw):
   assert raw[at:at+8]==b'HSSJRN01'
   size=u(raw,at+8);pid=u(raw,at+24);context=u(raw,at+16);call=u(raw,at+40);module=u(raw,at+48)
   returned=u(raw,at+72);ins=u(raw,at+80);work=u(raw,at+88);outs=u(raw,at+96)
   assert size==128+2*(ins+work+outs)and at+size<=len(raw)and module in modules
   x=at+128;wire=raw[x:x+ins];wb=raw[x+ins:x+ins+work];ob=raw[x+ins+work:x+ins+work+outs]
   x+=ins+work+outs;wa=raw[x:x+ins];wafter=raw[x+ins:x+ins+work];oafter=raw[x+ins+work:x+ins+work+outs]
   assert wire==wa
   key=(module,work,outs)
   if key not in sessions:sessions[key]=modules[module].session(output_capacity=outs,workspace_capacity=work)
   session=sessions[key]
   if outs:ctypes.memmove(session._output,ob,outs)
   if work:ctypes.memmove(session._workspace,wb,work)
   code,observed_output,observed_work=session.invoke_raw(wire)
   if not(code==returned and observed_output==oafter and observed_work==wafter):
    failure={'record_offset':at,'call':call,'module':module,'actual_return':code,'recorded_return':returned,'output_equal':observed_output==oafter,'workspace_equal':observed_work==wafter}
    (a.output/'failure.json').write_text(json.dumps(failure,indent=2)+'\n')
    for name,value in [('input',wire),('output-before',ob),('work-before',wb),('output-recorded',oafter),('work-recorded',wafter),('output-observed',observed_output),('work-observed',observed_work)]: (a.output/(name+'.bin')).write_bytes(value)
    raise AssertionError(failure)
   calls.append(call);counts[module]=counts.get(module,0)+1;total+=2*(ins+work+outs);identities.add((context,pid));at+=size
  assert at==len(raw)and sorted(calls)==list(range(1,len(calls)+1))and len(identities)==1
  assert a.journal.read_bytes()==raw and(a.owner_build/'BUILD.json').read_bytes()==build_raw
  report={'schema':'hepta.runtime.host-general-ssh.whole-journal-readback.v1','passed':True,'journal':pin(raw),'calls':len(calls),'module_counts':counts,'full_input_work_output_bytes':total,'whole_buffers_and_returns_equal':True,'all_original_input_immutable':True,'source_pins':source_pins,'application_processes_executed':0,'observer_before_after_unchanged':True,'elapsed_seconds':time.monotonic()-began}
  (a.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k]for k in ['passed','calls','module_counts','full_input_work_output_bytes','elapsed_seconds']}),flush=True)
 finally:
  for session in sessions.values():session.close()
  for module in modules.values():module.close()
if __name__=='__main__':main()
