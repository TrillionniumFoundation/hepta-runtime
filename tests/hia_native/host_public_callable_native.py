#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare complete Host callable frames and retained original HIA grow behavior."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['build','qualified','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 prior=json.loads((a.qualified/'report.json').read_bytes());assert prior['passed'] and not prior['failures']
 started=time.monotonic();cases=[];controls=[]
 with contextlib.ExitStack() as stack:
  paths=[a.build/'modules'/n/'manifest.json' for n in ['host-public-params-v1','host-public-diagnostic-v2','host-public-params-callable-v1','host-public-diagnostic-callable-v1']]
  modules=[stack.enter_context(NativeModule(x,manifest_sha256=sha256(x.read_bytes()).hexdigest())) for x in paths]
  sessions=[stack.enter_context(modules[2].session(output_capacity=128,workspace_capacity=67108864)),stack.enter_context(modules[3].session(output_capacity=2097152,workspace_capacity=4194304))]
  for row in prior['cases']:
   if row['status']=='UPSTREAM_VALUE_DOMAIN':continue
   assert row['status']=='PASS'
   case=a.qualified/str(row['index']).zfill(4);request=(case/'request.bin').read_bytes();expected=(case/'typed.bin').read_bytes()
   actual=sessions[0](request);assert actual==expected,(row['index'],'typed')
   result={'index':row['index'],'typed_sha256':sha256(actual).hexdigest()}
   if (case/'diagnostic.bin').exists():
    actual=sessions[1](expected+request);want=(case/'diagnostic.bin').read_bytes();assert actual==want,(row['index'],'diagnostic')
    result['diagnostic_sha256']=sha256(actual).hexdigest()
   cases.append(result)
  typed=(a.qualified/'0000/request.bin').read_bytes()
  diag=(a.qualified/'0001/typed.bin').read_bytes()+(a.qualified/'0001/request.bin').read_bytes()
  for role,request,minimum,magic in [(0,typed,128,b'HPTPRS01'),(1,diag,64,b'HPTPDR01')]:
   invalid=[request[:0],request[:31],request[:63],request+b'\x00']
   x=bytearray(request);x[0]^=1;invalid.append(bytes(x))
   for req_index,req in enumerate([request]+invalid):
    dimensions=[(oc,wc) for oc in [0,1,31,32,63,64,127,128,256] for wc in [0,1,65535,65536,1048576]] if req_index==0 else [(32,1048576),(256,1048576)]
    for oc,wc in dimensions:
     raw,out,work=modules[role].invoke_raw(req,output_capacity=oc,workspace_capacity=wc,output_fill=0xC7,workspace_fill=0xD1)
     got,gout,gwork=modules[2+role].invoke_raw(req,output_capacity=oc,workspace_capacity=wc,output_fill=0xC7,workspace_fill=0xD1)
     expect=raw;expected=bytearray(out);kind=0;required=0
     if raw==0xFFFFFFFE and 32<=oc<minimum:
      kind=2;required=minimum
     elif raw==minimum:
      assert out[:8]==magic
      status=struct.unpack_from('<Q',out,8)[0]
      if status in [2,3]:
       required=struct.unpack_from('<Q',out,24)[0];assert required>(wc if status==2 else oc)
       kind=status-1
     if kind:
      expected[:32]=struct.pack('<8sQQQ',b'HGRWS002',kind,required,0);expect=0xFFFFFFD0
     assert got==expect and gout==expected and gwork==work,(role,req_index,oc,wc,raw,got,kind,required)
     controls.append({'role':role,'request_index':req_index,'output_capacity':oc,'workspace_capacity':wc,'raw_return':raw,'callable_return':got,'grow_kind':kind,'required':required,'whole_output_sha256':sha256(gout).hexdigest(),'whole_workspace_sha256':sha256(gwork).hexdigest()})
 report={'schema':'hepta.runtime.host-public-callable.native.v1','passed':True,'original_report_sha256':sha256((a.qualified/'report.json').read_bytes()).hexdigest(),'cases':cases,'controls':controls,'manifests':[{'path':str(x),'sha256':sha256(x.read_bytes()).hexdigest()} for x in paths],'elapsed_seconds':time.monotonic()-started,'public_handler_qualified':False}
 (a.output/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({'passed':True,'whole_case_comparisons':len(cases),'whole_buffer_controls':len(controls),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
