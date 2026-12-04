#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the unchanged original public Value domain with the existing wide profile."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,gc,importlib.util,json,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['build','oracle','output']:p.add_argument('--'+name,type=Path,required=True)
 p.add_argument('--gateway-module',default='host-public-gateway-wide-v1')
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 spec=importlib.util.spec_from_file_location('retained_host_gateway_observer',ROOT/'tests/hia_native/host_public_gateway_native.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 maximum=(128<<20)-32
 cases=[('old-input-minus-one',(16<<20)-65,'host'),('old-input-exact',(16<<20)-64,'host'),('old-input-plus-one',(16<<20)-63,'host'),('whole-original-Value-maximum',maximum,'host'),('whole-original-diagnostic-maximum',maximum,'unknown')]
 reports=[]
 with contextlib.ExitStack() as stack:
  modules=[];pins=[]
  for role in ['gateway','params-callable','diagnostic-callable']:
   path=a.build/'modules'/(a.gateway_module if role=='gateway' else 'host-public-'+role+'-wide-v1')/'manifest.json';meta=json.loads(path.read_bytes());assert meta['buffer_profile']=='batch-plan.v1'
   modules.append(stack.enter_context(NativeModule(path,manifest_sha256=sha256(path.read_bytes()).hexdigest())));pins.append({'path':str(path),'sha256':sha256(path.read_bytes()).hexdigest(),'source_sha256':meta['source_sha256'],'image_sha256':meta['image_sha256']})
  fds=[stack.enter_context((a.output/n).open('w+b')).fileno() for n in ['owner.lock','legacy.lock']]
  for index,(name,size,kind) in enumerate(cases):
   if kind=='host':raw=b'{"host":"'+b'x'*(size-11)+b'"}'
   else:raw=b'{"'+b'z'*(size-6)+b'":0}'
   assert len(raw)==size
   folder=a.output/str(index).zfill(2);folder.mkdir();(folder/'canonical-arguments.json').write_bytes(raw)
   request={'method':1,'text':raw.decode(),'modern':bool(index%2),'fixture_text':'whole captured actor fixture','fixture_error':False}
   wire=json.dumps(request,separators=(',',':')).encode()+b'\n';(folder/'original-input.jsonl').write_bytes(wire);del request
   t=time.monotonic()
   with (folder/'original-input.jsonl').open('rb') as stdin,(folder/'original-result.jsonl').open('wb') as stdout,(folder/'original.stderr').open('wb') as stderr:
    result=subprocess.run([str(a.oracle)],stdin=stdin,stdout=stdout,stderr=stderr,timeout=300)
   assert result.returncode==0 and (folder/'original.stderr').stat().st_size==0
   want=json.loads((folder/'original-result.jsonl').read_bytes());assert want['canonical_value'].encode()==raw
   pure=[support.Pure(m) for m in modules[1:]]
   native=support.Request(modules[0],pure,raw,1,3 if index%2 else 2,None,b'{"hosts":{}}',b'/state/native-host',tuple(fds),b'whole captured actor fixture',False)
   got=native.run();assert got==(want['kind'],want['payload'])
   targets=[x['target'] for x in native.calls];assert targets==([0,1] if kind=='unknown' else [0,3,3,2])
   (folder/'native-result.bin').write_bytes(native.raw_result)
   reports.append({'name':name,'canonical_argument_bytes':len(raw),'whole_arguments_sha256':sha256(raw).hexdigest(),'result_kind':got[0],'whole_result_bytes':len(native.raw_result),'whole_result_sha256':sha256(native.raw_result).hexdigest(),'calls':native.calls,'elapsed_seconds':time.monotonic()-t,'passed':True})
   print(json.dumps(reports[-1]),flush=True)
   del pure,native,want,got,wire,raw;gc.collect()
 report={'schema':'hepta.runtime.host-public-gateway.whole-value-domain.v1','passed':True,'cases':reports,'manifests':pins,'original_value_maximum_bytes':maximum,'existing_wide_profile_selected':True,'compiler_limits_changed':False,'actor_business_fixture':True,'public_stdio_qualified':False,'elapsed_seconds':time.monotonic()-started}
 (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':True,'cases':len(reports),'elapsed_seconds':report['elapsed_seconds']}))
if __name__=='__main__':main()
