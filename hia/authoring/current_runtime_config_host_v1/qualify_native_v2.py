#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare fixed pure-data native images to complete observed VM buffer records.

The existing guarded, bounded single-call observer is an immutable dependency.
No executor is authored here. Each call restores the observed initial bytes
into a fresh allocation. VM records, source images and receipts are pinned.
"""
if not __debug__:raise SystemExit('run without -O/-OO')
import argparse,collections,gzip,hashlib,io,json,struct,subprocess,sys,tarfile,time,traceback
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
ENCODE=lambda x:(json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
COMPILER=dict(bytes=646696,sha256='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3')
OBSERVER=dict(bytes=6809,sha256='e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78')
REPORTS={'main':dict(bytes=3143,sha256='89e6a2963c416108332326595302a91ee07baa91f14edf6fd226a500114a113e'),'boundaries':dict(bytes=10040,sha256='b191665de62c270f6430e13c174cf45a9b2afb12afd810787bd2667847396964')}
SOURCES={'json':dict(bytes=251971,sha256='a78964aa97e7e8daf655014dc271d22c1fa9a4d863587ccb95fb001bc0bc5cc1'),'host':dict(bytes=417499,sha256='cdd6bd52eeb635c84041aa494e3e48a8f944a5182c9ec45fe48a942c662aa742'),'projection':dict(bytes=190600,sha256='e4d1150f273eff7a5f485b041e5d84584070e8559b0e7bda7fcf30bbf273b56d'),'legacy':dict(bytes=237850,sha256='ace597420cd04be87ae0a7a933c020bc1bca06938cfd560662057c1e0794a530')}
def require(ok,message):
 if not ok:raise ValueError(message)
def filepin(path):
 h=hashlib.sha256();n=0
 with path.open('rb') as f:
  while True:
   b=f.read(1024*1024)
   if not b:break
   n+=len(b);h.update(b)
 return dict(bytes=n,sha256=h.hexdigest())
def take(stream,n):
 b=stream.read(n);require(len(b)==n,'truncated VM record');return b
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('main','boundaries','build','probe','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();require(sys.flags.isolated and sys.dont_write_bytecode,'use -I -B');a.output.mkdir(parents=True,exist_ok=False)
 start=time.monotonic();captured={};build_raw=a.build.read_bytes();build=json.loads(build_raw);captured[str(a.build)]=PIN(build_raw)
 require(build['status']=='PASS' and build['compiler']==COMPILER and build['captured_inputs_unchanged'] and build['compiler_development_only'] and not build['component_executed'],'development build not closed')
 require(build['compiler_workspace_bytes']==build['compiler_output_bytes']==1048576 and build['pure_data_components_only'],'compiler limit/scope differs')
 require(set(build['members'])==set(SOURCES),'component set differs')
 for name,member in build['members'].items():
  require(member['status']=='BUILT' and member['source']==SOURCES[name],'built source differs '+name)
  image=Path(member['image_path']);source=Path(member['source_path']);captured[str(image)]=filepin(image);captured[str(source)]=filepin(source)
  require(captured[str(source)]==member['source'] and captured[str(image)]==member['image'],'current source/image bytes differ '+name)
  r=member['receipt'];require(r['status']=='returned' and r['abi_status']==0 and r['source_unchanged'] and r['forbidden_compiler_modules_loaded']==[] and r['artifact_sha256']==COMPILER['sha256'] and r['input_sha256']==member['source']['sha256'] and r['produced_sha256']==member['image']['sha256'] and r['produced_bytes']==member['image']['bytes'],'compile receipt differs '+name)
 require(filepin(a.probe)==OBSERVER,'existing observer differs');captured[str(a.probe)]=OBSERVER
 inputs={};plans={}
 for name in ('main','boundaries'):
  folder=getattr(a,name);raw=(folder/'RESULT.json').read_bytes();require(PIN(raw)==REPORTS[name],'observed VM report differs '+name);report=json.loads(raw)
  require(report['status']=='PASS' and report['source_inputs_unchanged'] and not report['HIA_native_executed'],'VM pass incomplete '+name)
  for kind,pin in report['source'].items():require(pin==SOURCES[kind],'VM source differs '+kind)
  for filename,pin in report['artifacts'].items():
   path=folder/filename;require(filepin(path)==pin,'VM artifact differs '+filename);captured[str(path)]=pin
  captured[str(folder/'RESULT.json')]=PIN(raw)
  rows=[json.loads(line) for line in (folder/'observations.jsonl').read_bytes().splitlines()]
  require(len(rows)==report['calls_count'],'VM row count differs')
  require(report['step_limit']==8000000 and report['heap_limit']==8388608 and report['call_limit']==128,'VM limits differ')
  inputs[name]=report;plans[name]=rows
 require(inputs['main']['calls_count']==1216 and inputs['main']['cases_count']==409 and inputs['main']['distinct_requests']==406,'main VM count differs')
 require(inputs['boundaries']['calls_count']==85 and inputs['boundaries']['checks_count']==102 and not inputs['boundaries']['failed_checks'],'boundary VM count differs')
 report=dict(schema='hepta.runtime.current-config-host.native-equivalence.v1',status='RUNNING',author=PIN(Path(__file__).read_bytes()),compiler=COMPILER,compiler_development_only=True,observer=OBSERVER,build=PIN(build_raw),VM_reports=REPORTS,planned_calls=1301,native_attempts=0,native_returned=0,native_vm_full_buffer_matches=0,independent_VM_reexecuted_in_this_job=False,independent_VM_observed_calls=1301,prior_VM_full_buffer_records_replayed=True,
  original_Rust_reexecuted=False,original_Rust_rows=409,original_Rust_distinct_requests=406,original_Rust_binary=inputs['main']['original_binary'],original_Rust_receipt=inputs['main']['original_receipt'],original_Rust_output=inputs['main']['original_output'],original_typed_refusals=140,original_canonical_byte_comparisons=269,original_projection_byte_comparisons=269,original_completed_host_comparisons=250,first_regex_suspension_comparisons=19,regex_child_executed=False,regex_complete_predicate_equivalence_claimed=False,typed_error_text_equivalence_claimed=False,
  reuse_semantics='exact observed prior buffer bytes restored into fresh guarded allocations',same_physical_native_allocation_reused=False,native_child_timeout_seconds=20,native_child_cpu_seconds=10,default_route_enabled=False,actual_configuration_files_loaded=False,post_host_profile_validators_executed=False,installed_qualified=False,whole_runtime_qualified=False,complete_transitive_dependency_seal=False,captured_inputs=captured,failures=[])
 (a.output/'RESULT.json').write_bytes(ENCODE(report));log=(a.output/'observations.jsonl').open('xb');evidence=tarfile.open(a.output/'native-evidence.tar.gz','w:gz',compresslevel=1)
 observations=[];current=None
 def archive(path):
  raw=path.read_bytes();item=tarfile.TarInfo(str(path.relative_to(a.output)));item.size=len(raw);item.mode=0o644;item.mtime=0;evidence.addfile(item,io.BytesIO(raw))
 try:
  number=0
  for group,rows in plans.items():
   offset=0
   with gzip.open(getattr(a,group)/'full-buffers.bin.gz','rb') as rawlog:
    for expected in rows:
     current=dict(group=group,number=number+1,label=expected['label'],kind=expected['kind'])
     header=take(rawlog,48);require(header[:8]==b'HRCCVM01','VM record magic');sequence,code,n,no,nw=struct.unpack('<5Q',header[8:])
     require(sequence>0 and n<=16777216 and 0<no<=1048576 and 0<nw<=1048576,'VM bounded record invalid')
     wire=take(rawlog,n);initial_output=take(rawlog,no);initial_workspace=take(rawlog,nw);vm_output=take(rawlog,no);vm_workspace=take(rawlog,nw)
     record=header+wire+initial_output+initial_workspace+vm_output+vm_workspace
     require(expected['code']==code and expected['raw_offset']==offset and expected['raw_bytes']==len(record) and expected['raw_sha256']==PIN(record)['sha256'],'VM record metadata differs')
     require(PIN(wire)==expected['input'] and PIN(initial_output)==expected['before_output'] and PIN(initial_workspace)==expected['before_workspace'] and PIN(vm_output)==expected['output'] and PIN(vm_workspace)==expected['workspace'],'VM recorded buffer identity differs')
     offset+=len(record);number+=1;kind=expected['kind'];member=build['members'][kind]
     directory=a.output/'cases'/str(number).zfill(4);directory.mkdir(parents=True,exist_ok=False)
     for name,data in [('request.bin',wire),('output-initial.bin',initial_output),('workspace-initial.bin',initial_workspace)]: (directory/name).write_bytes(data)
     request=dict(format='flat-x86-64-continuation-v1',source=str(directory/'request.bin'),source_sha256=PIN(wire)['sha256'],image=member['image_path'],image_sha256=member['image']['sha256'],capacity=no,workspace_size=nw,output_initial=str(directory/'output-initial.bin'),output_initial_sha256=PIN(initial_output)['sha256'],workspace_initial=str(directory/'workspace-initial.bin'),workspace_initial_sha256=PIN(initial_workspace)['sha256'],output=str(directory/'native-output.bin'),workspace=str(directory/'native-workspace.bin'))
     request_path=directory/'native-request.json';request_path.write_bytes(ENCODE(request));report['native_attempts']+=1;t=time.monotonic()
     try:child=subprocess.run([sys.executable,'-I','-B',str(a.probe),str(request_path)],capture_output=True,timeout=20,check=False)
     except subprocess.TimeoutExpired as error:
      (directory/'native.stdout').write_bytes(error.stdout or b'');(directory/'native.stderr').write_bytes(error.stderr or b'');raise
     (directory/'native.stdout').write_bytes(child.stdout);(directory/'native.stderr').write_bytes(child.stderr)
     require(child.returncode==0 and child.stderr==b'','native observer refused '+str(current))
     native=json.loads(child.stdout)
     require(native['status']=='returned' and native['abi_status']==0 and native['core_u32']==native['result_u64']==code and native['input_bytes']==n and native['input_sha256']==PIN(wire)['sha256'] and native['artifact_sha256']==member['image']['sha256'] and native['runner_sha256']==OBSERVER['sha256'],'native return identity differs')
     for key in ('source_unchanged','readonly_source','sealed_read_execute_image','inaccessible_buffer_boundary_pages','explicit_initial_buffers_verified'):require(native[key] is True,'observer guarantee absent '+key)
     require(native['forbidden_compiler_modules_loaded']==[] and native['compiler_qualification_granted'] is False and native['production_loader_admitted'] is False,'observer scope differs')
     out=(directory/'native-output.bin').read_bytes();work=(directory/'native-workspace.bin').read_bytes()
     require(native['output_sha256']==PIN(out)['sha256'] and native['workspace_sha256']==PIN(work)['sha256'],'native buffer receipt differs')
     report['native_returned']+=1
     require(out==vm_output and work==vm_workspace,'native full buffers differ '+str(current))
     for name,data in [('request.bin',wire),('output-initial.bin',initial_output),('workspace-initial.bin',initial_workspace)]:require((directory/name).read_bytes()==data,'case input changed')
     row=dict(**current,code=code,source=SOURCES[kind],image=member['image'],input=PIN(wire),before_output=PIN(initial_output),before_workspace=PIN(initial_workspace),output=PIN(out),workspace=PIN(work),native_receipt=PIN(child.stdout),native_elapsed_ns=native['native_elapsed_ns'],seconds=time.monotonic()-t,VM_steps=expected['steps'],full_output_equal=True,full_workspace_equal=True,readonly_input_unchanged=True,raw_VM_record_sha256=expected['raw_sha256'],raw_VM_record_offset=expected['raw_offset'],case_directory=str(directory.relative_to(a.output)),passed=True)
     log.write((json.dumps(row,sort_keys=True)+'\n').encode());log.flush();observations.append(row);report['native_vm_full_buffer_matches']+=1
     for path in sorted(directory.iterdir()):archive(path)
     for path in directory.iterdir():path.unlink()
     directory.rmdir()
     if number%100==0:print(json.dumps(dict(native_full_buffer_matches=number,planned=1301,failures=len(report['failures']))),flush=True)
    require(rawlog.read(1)==b'','unaccounted VM record bytes')
  require(number==report['native_returned']==report['native_vm_full_buffer_matches']==1301,'native count incomplete')
  require(all(filepin(Path(path))==pin for path,pin in captured.items()),'captured source/evidence changed')
  report.update(status='PASS',captured_inputs_unchanged=True)
 except BaseException as error:
  report['status']='FAIL';report['failures'].append(dict(case=current,error=repr(error)));(a.output/'failure.traceback').write_text(traceback.format_exc());raise
 finally:
  log.close();evidence.close();report.update(seconds=time.monotonic()-start,HIA_native_executed=report['native_attempts']>0,component_calls=dict(collections.Counter(row['kind'] for row in observations)),group_calls=dict(collections.Counter(row['group'] for row in observations)),distinct_framed_inputs=len({row['input']['sha256'] for row in observations}),max_native_elapsed_ns=max((row['native_elapsed_ns'] for row in observations),default=0),observations=filepin(a.output/'observations.jsonl'),native_evidence=filepin(a.output/'native-evidence.tar.gz'))
  (a.output/'RESULT.json').write_bytes(ENCODE(report));print(json.dumps({k:report[k] for k in ('status','native_attempts','native_returned','native_vm_full_buffer_matches','component_calls','seconds','failures')},sort_keys=True),flush=True)
if __name__=='__main__':main()
