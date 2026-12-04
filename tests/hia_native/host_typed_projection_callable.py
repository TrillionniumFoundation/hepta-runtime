#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain every qualified projected value and verify entire callable buffers."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule,NativeRejected
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['raw-manifest','callable-manifest','qualified','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 original=(a.qualified/'report.json').read_bytes();prior=json.loads(original)
 assert prior['passed']and not prior['failures']and prior['original_case_count']==704 and len(prior['cases'])==741
 results=[];controls=[]
 with contextlib.ExitStack()as stack:
  paths=[a.raw_manifest,a.callable_manifest];modules=[stack.enter_context(NativeModule(path,manifest_sha256=sha256(path.read_bytes()).hexdigest()))for path in paths]
  sessions={}
  def invoke(request):
   oc,wc=65536,4194304;growth=[]
   for _ in range(5):
    key=(oc,wc)
    if key not in sessions:sessions[key]=stack.enter_context(modules[1].session(output_capacity=oc,workspace_capacity=wc))
    session=sessions[key]
    try:return session(request),growth
    except NativeRejected as error:
     assert error.code==0xFFFFFFD0
     header=session._output.raw[:32];magic,kind,needed,zero=struct.unpack('<8sQQQ',header)
     assert magic==b'HGRWS002'and zero==0 and kind in [1,2]
     growth.append({'kind':kind,'required':needed,'output_capacity':oc,'workspace_capacity':wc,'complete_growth_header':header.hex()})
     if kind==1:assert needed>wc;wc=needed
     else:assert needed>oc;oc=needed
   raise AssertionError('nonconvergent growth')
  selected=[(str(row['index']).zfill(4),row)for row in prior['cases']if row['status']!='UPSTREAM_VALUE_DOMAIN']
  assert len(selected)==732 and all(row['status']=='PASS'for _,row in selected)
  selected.append(('wide-original-Value',next(row for row in prior['controls']if row['case']=='whole-original-134217696-byte-Value')))
  for directory,row in selected:
   source=a.qualified/directory;request=(source/'request.bin').read_bytes();expected=(source/'projection.bin').read_bytes()
   response,growth=invoke(request);assert response==expected,(directory,pin(response),pin(expected))
   (a.output/(directory+'.bin')).write_bytes(response)
   results.append({'case':directory,'request':pin(request),'whole_response':pin(response),'growth':growth})
  request=(a.qualified/'0000/request.bin').read_bytes()
  invalid=[request[:0],request[:31],request[:63],request+b'\0'];changed=bytearray(request);changed[0]^=1;invalid.append(bytes(changed))
  for index,wire in enumerate([request]+invalid):
   dimensions=[(oc,wc)for oc in [0,1,31,32,63,64,127,128,191,192,193,256]for wc in [0,1,65535,65536,1048576]]if index==0 else [(32,1048576),(256,1048576)]
   for oc,wc in dimensions:
    arguments=dict(output_capacity=oc,workspace_capacity=wc,output_fill=0xC7,workspace_fill=0xD1)
    raw,out,work=modules[0].invoke_raw(wire,**arguments);actual,aout,awork=modules[1].invoke_raw(wire,**arguments)
    expected=bytearray(out);expected_return=raw;kind=0;needed=0
    if raw==0xFFFFFFFE and 32<=oc<128:kind=2;needed=128
    elif raw==128:
     assert out[:8]==b'HPTPRS01';status=struct.unpack_from('<Q',out,8)[0]
     if status in [2,3]:
      kind=status-1;needed=struct.unpack_from('<Q',out,24)[0];assert needed>(wc if kind==1 else oc)
    if kind:expected[:32]=struct.pack('<8sQQQ',b'HGRWS002',kind,needed,0);expected_return=0xFFFFFFD0
    assert actual==expected_return and aout==expected and awork==work,(index,oc,wc,raw,actual,kind,needed)
    controls.append({'request_index':index,'output_capacity':oc,'workspace_capacity':wc,'raw_return':raw,'callable_return':actual,'grow_kind':kind,'required':needed,'whole_output':pin(aout),'whole_workspace':pin(awork)})
 assert (a.qualified/'report.json').read_bytes()==original
 report={'schema':'hepta.runtime.host-typed-projection-callable.native.v1','passed':True,'prior_report':pin(original),'whole_value_comparisons':len(results),'cases':results,'controls':controls,'manifests':[{'path':str(path),**pin(path.read_bytes())}for path in paths],'elapsed_seconds':time.monotonic()-start,'public_handler_qualified':False,'business_policy_qualified':False}
 (a.output/'report.json').write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'passed':True,'whole_value_comparisons':len(results),'whole_buffer_controls':len(controls),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
