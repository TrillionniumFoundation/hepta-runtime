# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run every captured parser call through the actual isolated public HIA child.

Private decoder calls retain their separate complete original-method gate.
The public frame always identifies the actual captured snapshot byte count;
each such metadata adjustment is explicit and its full original Rust reference
is regenerated from the unchanged oracle. No parser behavior is supplied here.
"""
from pathlib import Path
import argparse,collections,ctypes,gzip,hashlib,json,os,re,signal,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'scripts'));sys.path.insert(0,str(Path(__file__).resolve().parent))
from hia_native_loader import NativeModule
import qualify_rea_elf_parser as baseline
import qualify_rea_elf_captured as captured
SHA=lambda b:hashlib.sha256(b).hexdigest()
PRODUCT='c03e270f5fc6f51731e8142cf22f534cb22f3363ac768380cd17e68733a59909'
FORBIDDEN=re.compile(r'\b(execve|execveat|open|openat|openat2|clone|clone3|fork|vfork|socket|socketpair|connect)\(')
def unique(pairs):
 result={}
 for key,value in pairs:
  assert key not in result,('duplicate JSON key',key)
  result[key]=value
 return result
def save(path,raw):
 packed=gzip.compress(raw,compresslevel=1,mtime=0);path.write_bytes(packed)
 return {'logical_bytes':len(raw),'logical_sha256':SHA(raw),'compressed_bytes':len(packed),'compressed_sha256':SHA(packed)}
def child(product,frame,folder):
 argv=['/usr/bin/strace','-f','-qq','-s','128','-e','trace=execve,execveat,open,openat,openat2,clone,clone3,fork,vfork,socket,socketpair,connect,setrlimit,getrlimit,prlimit64,prctl,seccomp','-o',str(folder/'native.strace'),str(product)]
 begin=time.monotonic();observer=os.getpid()
 def bind_observer():
  if ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=observer:os._exit(119)
 process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,preexec_fn=bind_observer)
 (folder/'pid.json').write_text(json.dumps({'pid':process.pid,'argv':argv,'wall_seconds':30,'child_cpu_seconds':20})+'\n');timed=False
 try:stdout,stderr=process.communicate(frame,timeout=30)
 except subprocess.TimeoutExpired:
  timed=True;os.killpg(process.pid,signal.SIGKILL);stdout,stderr=process.communicate()
 elapsed=time.monotonic()-begin;adopted=[]
 while True:
  try:pid,status=os.waitpid(-1,os.WNOHANG)
  except ChildProcessError:break
  if not pid:raise AssertionError('live adopted native child')
  adopted.append({'pid':pid,'status':status})
 raw=(folder/'native.strace').read_bytes();calls=[line for line in raw.decode().splitlines()if FORBIDDEN.search(line)]
 row={'returncode':process.returncode,'seconds':elapsed,'timed_out':timed,'stdout':save(folder/'native.stdout.gz',stdout),'stderr':save(folder/'native.stderr.gz',stderr),'trace_sha256':SHA(raw),'adopted':adopted,'boundary_calls':calls}
 assert len(calls)==1 and 'execve('in calls[0]and str(product)in calls[0]and '= 0'in calls[0],row
 assert not timed and not adopted,row
 return row,stdout,stderr,raw.decode()
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for name in ['product','packer','reference','corpus','oracle','output']:ap.add_argument('--'+name,type=Path,required=True)
 args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes());start=time.monotonic();report={};rows=[];controls=[]
 assert ctypes.CDLL(None).prctl(36,1,0,0,0)==0
 product=args.product.read_bytes();assert SHA(product)==PRODUCT and len(product)==1038061
 oracle=args.oracle.read_bytes();assert SHA(oracle)=='eb21895135140b6b5d3765da4874e269635a4b26dec27b69c2883c506888fe78'
 identity=captured.module_identity(args.packer);assert identity['source_sha256']=='583848d4ce9311047c4e21850547ad77fad8d33fa769a23ef8f28ca7c1bbaa17'and identity['image_sha256']=='7700dcb707959533904f8edb45dee2a6c9667e1dab4f36586ed15e24966be70d'
 meta_raw=(args.reference/'rea_elf_public_worker_zlib_blocks_code.json').read_bytes();meta=json.loads(meta_raw);packet=(args.reference/'producer-input.bin').read_bytes();assert SHA(packet)==meta['input_sha256']and meta['product_sha256']==PRODUCT
 catalog_raw=(args.corpus/'index.jsonl').read_bytes();catalog=[json.loads(line)for line in catalog_raw.splitlines()];assert len(catalog)==2165 and [r['index']for r in catalog]==list(range(2165))
 (out/'original-catalog.jsonl').write_bytes(catalog_raw);sources=[];private_decoders=[];identities={'product_sha256':PRODUCT,'packer':identity,'oracle_sha256':SHA(oracle),'corpus_sha256':SHA(catalog_raw),'code_record_sha256':SHA(meta_raw)}
 (out/'identities.json').write_text(json.dumps(identities,sort_keys=True,indent=2)+'\n')
 try:
  for record in catalog:
   wire=(args.corpus/record['request']).read_bytes();gold=(args.corpus/record['response']).read_bytes();assert len(wire)==record['request_bytes']and SHA(wire)==record['request_sha256']and len(gold)==record['response_bytes']and SHA(gold)==record['response_sha256']
   op=struct.unpack_from('<Q',wire,8)[0]
   if op==2:private_decoders.append(record);continue
   assert op==1;sources.append(('captured-'+str(record['index']).zfill(6),record['method'],wire,gold))
  fixtures=baseline.fixtures();assert len(fixtures)==20
  for index,(label,wire)in enumerate(fixtures):assert struct.unpack_from('<Q',wire,8)[0]==1;sources.append(('existing-'+str(index).zfill(2)+'-'+label,'existing-20-controls',wire,None))
  assert len(sources)==2109 and len(private_decoders)==76
  (out/'private-decode-scope.json').write_text(json.dumps({'calls':private_decoders,'scope':'All 76 decoder calls are outside the public parser framing; retained in original 34-method and 2273 private-process qualifications.'},sort_keys=True,indent=2)+'\n')
  cases=[];reference_batch=bytearray();adjustments=0
  for label,method,wire,gold in sources:
   fields=struct.unpack_from('<8Q',wire,8);op,options,maximum,entries,artifact,pn,sn,dn=fields;assert len(wire)==72+pn+sn+dn
   path=wire[72:72+pn].decode();digest=wire[72+pn:72+pn+sn].decode();data=wire[72+pn+sn:];assert len(data)==dn
   canonical=bytearray(wire);struct.pack_into('<Q',canonical,40,dn);canonical=bytes(canonical)
   header=json.dumps({'input':{'path':path,'max_file_bytes':maximum,'max_entries':entries},'sha256':digest,'bytes':dn},ensure_ascii=False,separators=(',',':')).encode();assert 1<=len(header)<=65536
   frame=struct.pack('<I',len(header))+header+data;admitted=64<=maximum<=536870912 and 1<=entries<=256 and dn<=maximum and dn<=536870912
   folder=out/label;folder.mkdir(mode=0o700);(folder/'private-original-request.bin').write_bytes(wire)
   if gold is not None:(folder/'private-original-response.json').write_bytes(gold)
   (folder/'public-header.json').write_bytes(header);save(folder/'public-input.bin.gz',frame);(folder/'public-reference-request.bin').write_bytes(canonical)
   adjustment=None if artifact==dn else{'original_artifact_bytes':artifact,'public_snapshot_bytes':dn};adjustments+=adjustment is not None
   case={'label':label,'method':method,'frame':frame,'wire':canonical,'folder':folder,'admitted':admitted,'artifact_adjustment':adjustment}
   cases.append(case)
   if admitted:reference_batch.extend(struct.pack('<Q',len(canonical))+canonical)
  (out/'public-original-reference-input.bin').write_bytes(reference_batch)
  original=subprocess.run([str(args.oracle)],input=bytes(reference_batch),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
  (out/'public-original-reference.stdout').write_bytes(original.stdout);(out/'public-original-reference.stderr').write_bytes(original.stderr);assert original.returncode==0 and not original.stderr
  reference_values=baseline.read_frames(original.stdout);assert len(reference_values)==sum(c['admitted']for c in cases);reference_index=0
  with(out/'results.jsonl').open('x')as ledger:
   for index,case in enumerate(cases):
    row={'label':case['label'],'method':case['method'],'header_admitted':case['admitted'],'artifact_adjustment':case['artifact_adjustment'],'public_input_sha256':SHA(case['frame'])};folder=case['folder']
    try:
     expected=None
     if case['admitted']:
      raw=reference_values[reference_index];reference_index+=1;(folder/'public-original-reference.json').write_bytes(raw);value=json.loads(raw,object_pairs_hook=unique)
      if set(value)=={'ok'}:expected={'report':value['ok']}
      else:
       assert set(value)=={'error','display'};failure=dict(value['error'])
       if 'message'in failure:assert failure['message']==value['display']
       failure['message']=value['display'];expected={'failure':failure}
     observed,stdout,stderr,trace=child(args.product,case['frame'],folder);row.update(observed)
     if case['admitted']:
      assert observed['returncode']==0 and not stderr and stdout.endswith(b'\n'),row
      assert 'SECCOMP_SET_MODE_FILTER'in trace and 'SECCOMP_FILTER_FLAG_TSYNC'in trace and 'PR_SET_NO_NEW_PRIVS'in trace
      actual=json.loads(stdout,object_pairs_hook=unique);assert actual==expected,{'expected':expected,'actual':actual}
      row['status']='EXACT_PUBLIC_REPLY'
     else:
      assert observed['returncode']==1 and stdout==b''and stderr==b'Error: ELF worker frame exceeds admitted bounds\n',row
      assert 'seccomp('not in trace;row['status']='EXACT_HEADER_BOUND_REJECTION'
    except BaseException as e:row.update(status='FAILED',error=repr(e),traceback=traceback.format_exc())
    rows.append(row);ledger.write(json.dumps(row,sort_keys=True)+'\n');ledger.flush();(folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
    if index%256==0:print(json.dumps({'completed':len(rows),'counts':dict(collections.Counter(r['status']for r in rows)),'seconds':time.monotonic()-start}),flush=True)
  assert reference_index==len(reference_values)
  variants=[('empty',b'',len(product),1184,0xffffffff),('short',packet[:-1],len(product),1184,0xffffffff),('extra',packet+b'\0',len(product),1184,0xffffffff),('short-output',packet,len(product)-1,1184,0xfffffffe),('short-workspace',packet,len(product),1183,0xfffffffe)]
  for label,at in [('wrong-opcode',8),('reserved',16),('wrong-body-header',24)]:
   raw=bytearray(packet);raw[at]^=1;variants.append((label,bytes(raw),len(product),1184,0xffffffff))
  for component in meta['modules']:
   for label,at in [('first',component['input_offset']),('last',component['input_offset']+component['image_bytes']-1)]:
    raw=bytearray(packet);raw[at]^=1;variants.append((component['role']+'-'+label,bytes(raw),len(product),1184,0xffffffff))
  assert len(variants)==20
  with NativeModule(args.packer,manifest_sha256=identity['manifest_sha256'])as module:
   for label,wire,oc,wc,wanted in variants:
    folder=out/('constructor-'+label);folder.mkdir(mode=0o700);(folder/'input.bin').write_bytes(wire);tick=time.monotonic();code,output,workspace=module.invoke_raw(wire,output_capacity=oc,workspace_capacity=wc,output_fill=0xa5,workspace_fill=0x5a)
    row={'label':label,'return':code,'wanted':wanted,'status':'EXACT'if code==wanted else'FAILED','output':save(folder/'output.full.gz',output),'workspace':save(folder/'workspace.full.gz',workspace),'seconds':time.monotonic()-tick};controls.append(row);(folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
  assert args.product.read_bytes()==product and args.oracle.read_bytes()==oracle and captured.module_identity(args.packer)==identity
  assert(args.corpus/'index.jsonl').read_bytes()==catalog_raw and(args.reference/'producer-input.bin').read_bytes()==packet and(args.reference/'rea_elf_public_worker_zlib_blocks_code.json').read_bytes()==meta_raw
  counts=dict(collections.Counter(r['status']for r in rows));control_counts=dict(collections.Counter(r['status']for r in controls))
  report={'status':'PASS'if not counts.get('FAILED')and control_counts=={'EXACT':20}else'FAILED','calls':len(rows),'original_captured_parser_calls':2089,'existing_controls':20,'private_decoder_calls_qualified_separately':76,'public_artifact_metadata_adjustments':adjustments,'counts':counts,'constructor_controls':20,'constructor_counts':control_counts,'all_real_children_reaped':all(not r.get('adopted')for r in rows),'seconds':time.monotonic()-start,'product_sha256':PRODUCT,'public_parent_qualified':False,'complete_public_worker_qualification':False,'whole_runtime_qualified':False}
  assert report['status']=='PASS',report
 except BaseException as e:
  if not report:report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'completed_calls':len(rows),'completed_constructors':len(controls),'seconds':time.monotonic()-start}
  raise
 finally:
  (out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
