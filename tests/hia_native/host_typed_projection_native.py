#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole original typed values and complete native transport for Host projection."""
from pathlib import Path
from hashlib import sha256
import argparse,contextlib,copy,importlib.util,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
MASK=(1<<64)-1
ORIGINAL_TEST_SHA='c63ec483b4ec881c1cdb60b0af7724f882c4aa6e943638f00d4ef05ef41f1c8a'
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def compact(value):return json.dumps(value,ensure_ascii=False,separators=(',',':'),allow_nan=False)
def expected(method,value):
 host=value['host'].encode();services=[v.encode()for v in value.get('services',[])]
 action=value.get('action','').encode();key=value.get('idempotency_key','').encode()
 args=[v.encode()for v in value.get('args',[])];identity=value.get('expected_identity')
 identity_bytes=b'' if identity is None else identity.encode()
 vector=lambda values:b''.join(struct.pack('<Q',len(v))+v for v in values)
 payload=host+vector(services)+action+key+vector(args)+identity_bytes
 after=value.get('after_pid');limit=value.get('limit');signal=value.get('signal')
 words=[int.from_bytes(b'HHPXR001','little'),0,0,method,len(host),len(services),len(action),len(key),len(args),
        int(after is not None),0 if after is None else after,int(limit is not None),0 if limit is None else limit,
        value.get('pid',0),int(signal is not None),0 if signal is None else signal&MASK,
        int(identity is not None),len(identity_bytes),int(value.get('sudo',False)),len(payload),0,0,0,0]
 assert len(words)==24
 return struct.pack('<24Q',*words)+payload
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['projection-manifest','original-manifest','diagnostic-manifest','oracle','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 oldpath=ROOT/'tests/hia_native/host_public_params_native.py';oldraw=oldpath.read_bytes();assert sha256(oldraw).hexdigest()==ORIGINAL_TEST_SHA
 spec=importlib.util.spec_from_file_location('retained_whole_host_parameter_cases',oldpath);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
 rows=old.cases();assert len(rows)==704
 original_count=len(rows)
 strings=['','\0','a"\\b\n\r\t','中文\u0085\u200b\u2028\ufeff🙂','é/e\u0301/𐀀/\U0010ffff']
 for method in range(1,6):
  for index,text in enumerate(strings):
   value=copy.deepcopy(old.BASE[method]);value['host']=text
   if method==2:value['services']=[text,'',text[::-1]]
   if method==3:value.update(action=text,idempotency_key=text,args=[text,'',text[::-1]])
   if method==5:value.update(signal=-2147483648,expected_identity=text,sudo=True,pid=4294967295)
   rows.append((method,'projection-all-UTF8-fields-'+str(index),compact(value)))
  value=copy.deepcopy(old.BASE[method]);value['host']='é🙂\0'
  rows.append((method,'escaped-string-and-key',json.dumps(value,ensure_ascii=True,separators=(',',':')).replace('"host"',r'"\u0068ost"')))
  rows.append((method,'all-fields-sequence',compact([value[k]for k in old.FIELDS[method]])))
 for method,field in [(2,'services'),(3,'args')]:
  value=copy.deepcopy(old.BASE[method]);value[field]=['']*262145
  rows.append((method,'real-workspace-and-output-growth-'+field,compact(value)))
 wire=b'\n'.join(compact({'method':m,'text':raw}).encode()for m,_,raw in rows)+b'\n'
 (a.output/'original-inputs.jsonl').write_bytes(wire)
 process=subprocess.run([str(a.oracle)],input=wire,capture_output=True,timeout=120)
 (a.output/'original-results.jsonl').write_bytes(process.stdout);(a.output/'original.stderr').write_bytes(process.stderr)
 assert process.returncode==0 and not process.stderr
 wants=[json.loads(line)for line in process.stdout.splitlines()];assert len(wants)==len(rows)
 source_paths=[oldpath,Path(__file__),ROOT/'authoring/host_inspection/author_typed_projection.py',ROOT/'authoring/host_inspection/typed_projection.pseudo',ROOT/'native/host_public_params.hepta',ROOT/'native/host_public_params_composition.json']
 before={str(path):pin(path.read_bytes())for path in source_paths}
 results=[];failures=[];controls=[]
 with contextlib.ExitStack()as stack:
  manifests=[a.projection_manifest,a.original_manifest,a.diagnostic_manifest]
  modules=[stack.enter_context(NativeModule(path,manifest_sha256=sha256(path.read_bytes()).hexdigest()))for path in manifests]
  sessions={}
  def invoke(module,request,out=65536,work=4194304):
   growth=[]
   for _ in range(4):
    key=(module,out,work)
    if key not in sessions:sessions[key]=stack.enter_context(modules[module].session(output_capacity=out,workspace_capacity=work))
    response=sessions[key](request)
    if response[:8]!=b'HPTPRS01' or len(response)!=128 or struct.unpack_from('<Q',response,8)[0] not in [2,3]:return response,growth
    status=struct.unpack_from('<Q',response,8)[0];required=struct.unpack_from('<Q',response,24)[0]
    growth.append({'status':status,'required':required,'output_capacity':out,'workspace_capacity':work,'whole_reply_hex':response.hex()})
    if status==2:assert required>work;work=required
    else:assert module==0 and required>out;out=required
   raise AssertionError('growth did not converge')
  for i,((method,name,_),want)in enumerate(zip(rows,wants,strict=True)):
   if 'value_error'in want:
    results.append({'index':i,'method':method,'name':name,'status':'UPSTREAM_VALUE_DOMAIN','original_error':want['value_error']});continue
   saved=a.output/str(i).zfill(4);saved.mkdir()
   request=old.frame(method,want['canonical_value'].encode());(saved/'request.bin').write_bytes(request)
   try:
    response,growth=invoke(0,request);(saved/'projection.bin').write_bytes(response)
    original,old_growth=invoke(1,request,out=128,work=67108864);(saved/'retained-typed.bin').write_bytes(original)
    if 'typed_error'in want:
     assert response==original,('whole original typed metadata changed',pin(response),pin(original))
     diagnostic,_=invoke(2,response+request,out=2097152,work=4194304);(saved/'diagnostic.bin').write_bytes(diagnostic)
     assert diagnostic[:8]==b'HPTPDR01' and struct.unpack('<7Q',diagnostic[8:64])==(0,len(diagnostic)-64,0,0,0,0,0)
     assert diagnostic[64:].decode()==want['typed_error'],(diagnostic[64:].decode(),want['typed_error'])
     semantic='original_typed_error'
    else:
     assert original==b'HPTPRS01'+b'\0'*120
     expected_bytes=expected(method,want['normalized_params']);(saved/'expected.bin').write_bytes(expected_bytes)
     assert response==expected_bytes,('whole projected value differs',pin(response),pin(expected_bytes),response[:192].hex(),expected_bytes[:192].hex())
     semantic='whole_original_normalized_value'
    results.append({'index':i,'method':method,'name':name,'status':'PASS','semantic':semantic,'request':pin(request),'response':pin(response),'growth':growth,'old_growth':old_growth})
   except Exception as error:
    row={'index':i,'method':method,'name':name,'status':'FAIL','error':repr(error)}
    results.append(row);failures.append(row);print(json.dumps(row,ensure_ascii=False)[:1400],flush=True)
  valid=old.frame(1,b'{"host":"x"}');want=expected(1,{'host':'x'})
  for capacity in [0,1,64,127,128,191,192,193,256]:
   result,out,work=modules[0].invoke_raw(valid,output_capacity=capacity,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   if capacity<128:assert result==0xFFFFFFFE and out==b'\xC7'*capacity and work==b'\xD1'*(1<<20)
   elif capacity<len(want):
    needed=b'HPTPRS01'+struct.pack('<3Q',3,0,len(want))+b'\0'*96
    assert result==128 and out==needed+b'\xC7'*(capacity-128)
   else:assert result==len(want) and out==want+b'\xC7'*(capacity-len(want))
   controls.append({'case':'output-capacity','capacity':capacity,'result':result,'whole_output':pin(out),'whole_workspace':pin(work)})
  for capacity in [0,1,65535,65536]:
   arguments=dict(output_capacity=128,workspace_capacity=capacity,output_fill=0xC7,workspace_fill=0xD1)
   now=modules[0].invoke_raw(valid,**arguments);prior=modules[1].invoke_raw(valid,**arguments)
   assert now==prior and now[0]==128 and struct.unpack_from('<Q',now[1],8)[0]==2 and now[2]==b'\xD1'*capacity
   controls.append({'case':'original-workspace-growth','capacity':capacity,'result':now[0],'whole_output':pin(now[1]),'whole_workspace':pin(now[2])})
  invalid=[valid[:i]for i in range(64)]
  for offset,value in [(0,0),(8,0),(8,2),(16,0),(16,MASK),(24,0),(24,6),(24,MASK),(32,1),(40,1),(48,1),(56,1)]:
   raw=bytearray(valid);struct.pack_into('<Q',raw,offset,value);invalid.append(bytes(raw))
  invalid.extend([valid+b'\0',valid[:-1]]);assert len(invalid)==78
  for i,raw in enumerate(invalid):
   arguments=dict(output_capacity=256,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   now=modules[0].invoke_raw(raw,**arguments);prior=modules[1].invoke_raw(raw,**arguments)
   assert now==prior and now==(0xFFFFFFFF,b'\xC7'*256,b'\xD1'*(1<<20))
   controls.append({'case':'whole-original-ABI-refusal','index':i,'request':pin(raw),'whole_output':pin(now[1]),'whole_workspace':pin(now[2])})
  # The existing public canonical Value domain is larger than the old test loader profile.
  # This separate original observer call retains the entire value and native output.
  wide_dir=a.output/'wide-original-Value';wide_dir.mkdir()
  text=compact({'host':'w'*(134217696-11)});assert len(text.encode())==134217696
  wire=compact({'method':1,'text':text}).encode()+b'\n';(wide_dir/'original-input.jsonl').write_bytes(wire)
  del text
  process=subprocess.run([str(a.oracle)],input=wire,capture_output=True,timeout=120)
  (wide_dir/'original-result.jsonl').write_bytes(process.stdout);(wide_dir/'original.stderr').write_bytes(process.stderr)
  assert process.returncode==0 and not process.stderr
  want=json.loads(process.stdout);assert 'normalized_params'in want
  request=old.frame(1,want['canonical_value'].encode());assert len(request)==134217760
  (wide_dir/'request.bin').write_bytes(request)
  response,growth=invoke(0,request,out=65536,work=4194304);(wide_dir/'projection.bin').write_bytes(response)
  expected_bytes=expected(1,want['normalized_params']);(wide_dir/'expected.bin').write_bytes(expected_bytes)
  assert response==expected_bytes
  wide={'case':'whole-original-134217696-byte-Value','status':'PASS','request':pin(request),'response':pin(response),'growth':growth,'normalized_host_bytes':len(want['normalized_params']['host'].encode()),'old_loader_profile_not_claimed':True}
  controls.append(wide)
 assert before=={str(path):pin(path.read_bytes())for path in source_paths}
 report={'schema':'hepta.runtime.host-typed-projection.native.v1','passed':not failures,'original_case_count':original_count,'cases':results,'controls':controls,'failures':failures,'sources_before_after_identical':before,'oracle':pin(a.oracle.read_bytes()),'manifests':[{'path':str(path),**pin(path.read_bytes())}for path in manifests],'elapsed_seconds':time.monotonic()-start,'business_policy_qualified':False,'public_handler_qualified':False}
 (a.output/'report.json').write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'passed':not failures,'original_cases':original_count,'cases':len(rows),'native_cases':sum(x['status']!='UPSTREAM_VALUE_DOMAIN'for x in results),'failures':len(failures),'controls':len(controls),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
 assert not failures
if __name__=='__main__':main()
