#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify all 32 original REA file cases through the actual public executable."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,os,re,stat,subprocess,sys,time,traceback
sys.dont_write_bytecode=True
EXPECTED_CAPTURE_SHA256='e5dd5935039b33372ec202c58e93c160a32133879c154686881a43de690dfedc'
EXPECTED_HELPER_SHA256='2f3f9171fd053fb08e774dd1c0f86fd60f830e272373d273539c16a4ad7330cd'
def pin(p):
 b=Path(p).read_bytes();return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def write(p,v):Path(p).write_text(json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
def rows(p):return [json.loads(x) for x in Path(p).read_bytes().splitlines()]
def snapshot(root):
 result={}
 for p in sorted(Path(root).rglob('*')):
  s=p.lstat();v={'dev':s.st_dev,'ino':s.st_ino,'mode':s.st_mode,'nlink':s.st_nlink,'size':s.st_size,'mtime_ns':s.st_mtime_ns,'ctime_ns':s.st_ctime_ns}
  if stat.S_ISLNK(s.st_mode):v['link']=os.readlink(p)
  if stat.S_ISREG(s.st_mode):
   fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
   try:
    a=os.fstat(fd);h=hashlib.sha256()
    while b:=os.read(fd,65536):h.update(b)
    z=os.fstat(fd);key=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    assert key(s)==key(a)==key(z)
    v['sha256']=h.hexdigest()
   finally:os.close(fd)
  result[p.relative_to(root).as_posix()]=v
 return result
def verify_restored(root,receipt):
 assert receipt['schema']=='hia.rea-public-original-inputs.restored.v1' and receipt['passed']
 assert receipt['capture_sha256']==EXPECTED_CAPTURE_SHA256 and receipt['complete_original_bytes'] and receipt['original_modes_preserved']
 seen=set()
 for row in receipt['entries']:
  name=row['path'];assert name not in seen;seen.add(name)
  p=root/name;s=p.lstat();assert stat.S_IMODE(s.st_mode)==row['mode'],name
  if row['kind'] in ('regular','hardlink'):
   assert stat.S_ISREG(s.st_mode) and pin(p)=={k:row[k] for k in ('bytes','sha256')},name
   if row['kind']=='hardlink':assert s.st_ino==(root/row['target']).stat().st_ino
  elif row['kind']=='directory':assert stat.S_ISDIR(s.st_mode)
  elif row['kind']=='fifo':assert stat.S_ISFIFO(s.st_mode)
  elif row['kind']=='symlink':assert stat.S_ISLNK(s.st_mode) and os.readlink(p)==row['target']
  else:raise AssertionError(row['kind'])
 return len(seen)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('elf','inputs','output'):p.add_argument('--'+n,required=True,type=Path)
 p.add_argument('--expected-elf-sha256',required=True)
 p.add_argument('--original-config-executable',type=Path)
 a=p.parse_args();a.inputs=a.inputs.resolve(strict=True);a.elf=a.elf.resolve(strict=True)
 a.output.mkdir(parents=True,exist_ok=False);old_umask=os.umask(0o077)
 receipt=json.loads((a.inputs/'RESTORED.json').read_bytes());admitted=verify_restored(a.inputs,receipt)
 elf_pin=pin(a.elf);assert elf_pin['sha256']==a.expected_elf_sha256
 original=rows(a.inputs/'file32/original/inputs.jsonl');business=rows(a.inputs/'file32/original/oracle.jsonl')
 formatted=rows(a.inputs/'format-oracle/file32.jsonl');assert len(original)==len(business)==len(formatted)==32
 old_public=json.loads((a.inputs/'file32/original-public/report.json').read_bytes())
 assert old_public['status']=='PASS' and old_public['cases']==32 and old_public['public_business_cases']==30 and old_public['original_config_refused_cases']==2
 proof=json.loads((a.inputs/'file32/relocation-proof/report.json').read_bytes())
 assert proof['passed'] and proof['cases']==32 and proof['changed_business_ordinals']==[18,19,20] and proof['same_actual_original_sdk_service_output']
 assert proof['diagnostic_chain_only_relocations'][0]['ordinal']==21 and not proof['diagnostic_chain_only_relocations'][0]['original_public_to_string_changed']
 oldprefix=bytes.fromhex(proof['original_prefix_hex']);fixtures=a.inputs/'file32/fixtures';newprefix=os.fsencode(fixtures)
 assert re.fullmatch(rb'[A-Za-z0-9_./-]+',newprefix),'Qualification fixture prefix must use unescaped absolute ASCII path bytes'
 assert newprefix.startswith(b'/') and b'/../' not in newprefix
 def relocate(value):
  if isinstance(value,dict):return {k:relocate(v) for k,v in value.items()}
  if isinstance(value,list):return [relocate(v) for v in value]
  if isinstance(value,str):return value.replace(oldprefix.decode(),newprefix.decode()).replace(oldprefix.hex(),newprefix.hex())
  return value
 inputs=[];expected=[];goldens=[];changed=[]
 for inp,exp,fmt in zip(original,business,formatted,strict=True):
  x=copy.deepcopy(inp);x['path_hex']=bytes.fromhex(inp['path_hex']).replace(oldprefix,newprefix).hex()
  x['roots_hex']=[bytes.fromhex(v).replace(oldprefix,newprefix).hex() for v in inp['roots_hex']]
  y=relocate(exp)
  if inp['ordinal']==21:
   oldpos=bytes.fromhex(inp['roots_hex'][0]).index(b'\0');newpos=bytes.fromhex(x['roots_hex'][0]).index(b'\0')
   chain='REA configured root contains NUL: nul byte found in provided data at position: '
   assert exp['result']['chain']==chain+str(oldpos);y['result']['chain']=chain+str(newpos)
  z=relocate(fmt)
  if y['result']['text_hex']!=exp['result']['text_hex']:changed.append(inp['ordinal'])
  assert z['kind']=='result' and z['value']==dict(content=[dict(type='text',text=bytes.fromhex(y['result']['text_hex']).decode())],isError=bool(y['result']['status']))
  inputs.append(x);expected.append(y);goldens.append(z)
 assert changed==[18,19,20]
 for name,items in [('inputs',inputs),('expected-business',expected),('expected-service',goldens)]:
  (a.output/(name+'.jsonl')).write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in items))
 helper=a.inputs/'file32/helpers.py';assert pin(helper)['sha256']==EXPECTED_HELPER_SHA256
 sp=importlib.util.spec_from_file_location('captured_public_file_qualification_helpers',helper);h=importlib.util.module_from_spec(sp);sp.loader.exec_module(h)
 before=snapshot(fixtures);write(a.output/'fixtures-before.json',before)
 report={'schema':'hia.rea-public-file-boundaries.portable.v1','status':'RUNNING','public_elf':{'path':str(a.elf),**elf_pin},'test_source':pin(__file__),'capture_sha256':EXPECTED_CAPTURE_SHA256,'admitted_capture_entries':admitted,'original_reference_source':pin(a.inputs/'file32/original-public/report.json'),'actual_original_second_root_proof':pin(a.inputs/'file32/relocation-proof/report.json'),'fixture_prefix_relocation_hex':{'original':oldprefix.hex(),'actual':newprefix.hex()},'public_text_relocations':[18,19,20],'private_anyhow_chain_only_position_relocation':[21],'original_config_reexecuted':a.original_config_executable is not None,'rows':[],'private_descriptor_calls':0,'product_sources_modified':False,'whole_runtime_qualified':False}
 started=time.monotonic()
 try:
  for inp,exp,fmt,old in zip(inputs,expected,goldens,old_public['rows'],strict=True):
   key=(inp['ordinal'],inp['label']);assert key==(exp['ordinal'],exp['label'])==(fmt['ordinal'],fmt['label'])==(old['ordinal'],old['label'])
   assert fmt['negotiated_protocol']=='2025-03-26'
   root_strings=[bytes.fromhex(x).decode('utf-8') for x in inp['roots_hex']]
   process=h.PublicProcess(a.elf,a.output/('%03d-%s'%key),root_strings)
   row={'ordinal':inp['ordinal'],'label':inp['label'],'roots_hex':inp['roots_hex'],'path_hex':inp['path_hex'],'original_config_admission':old['original_config_admission']}
   try:
    cfgpin=pin(process.config_path);row['config']=cfgpin
    if a.original_config_executable is not None:
     request={'ordinal':inp['ordinal'],'label':inp['label'],'config_path_hex':os.fsencode(process.config_path).hex()}
     wire=(json.dumps(request,sort_keys=True)+'\n').encode()
     cp=subprocess.run([str(a.original_config_executable)],input=wire,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
     (process.output/'original-config-request.jsonl').write_bytes(wire);(process.output/'original-config.stdout').write_bytes(cp.stdout);(process.output/'original-config.stderr').write_bytes(cp.stderr)
     assert cp.returncode==0,cp.stderr.decode();observed=json.loads(cp.stdout)
     assert (observed['ordinal'],observed['label'])==key and observed['result']['status']==old['original_config_admission']['status']
     if observed['result']['status']==1:assert observed['result']==old['original_config_admission']
     row['actual_original_config_admission']=observed['result'];assert pin(process.config_path)==cfgpin
    if old['original_config_admission']['status']==1:
     process.close_input();process.proc.wait(timeout=30);process.drain()
     assert process.proc.returncode==78
     assert not process.responses and not process.notifications and not process.buffer and (process.output/'stdout.bin').stat().st_size==0
     row.update(stage='configuration-refusal',actual_exit_code=78,actual_stderr_hex=(process.output/'stderr.bin').read_bytes().hex(),original_config_refusal=True,public_business_invoked=False,public_diagnostic_bytes_compared=False)
    else:
     row['initialize']=process.handshake();assert row['initialize']['result']['protocolVersion']=='2025-03-26'
     baseline=process.idle();request_id='file-%s'%inp['ordinal']
     process.call(request_id,h.json_bytes({'path':bytes.fromhex(inp['path_hex']).decode('utf-8')}));response=process.receive(request_id)
     comparison=h.business(response,exp['result']['status'],exp['result']['text_hex']);comparison.update(h.formatted(response,fmt))
     assert response==json.loads(bytes.fromhex(fmt['wire_hex']))|{'id':request_id}
     process.idle(baseline);assert not process.responses
     process.close_input();process.proc.wait(timeout=30);process.finish()
     row.update(stage='public-business',response=response,comparison=comparison,resources_restored=True,public_business_invoked=True)
    row['process']=process.finalize_logs();row['passed']=True;report['rows'].append(row)
    print(json.dumps({'ordinal':inp['ordinal'],'label':inp['label'],'stage':row['stage'],'passed':True}),flush=True)
   except BaseException:
    row.update(passed=False,failure=traceback.format_exc());report['rows'].append(row)
    process.emergency_cleanup();row['process']=process.finalize_logs();raise
  assert snapshot(fixtures)==before and pin(a.elf)==elf_pin
  assert verify_restored(a.inputs,receipt)==admitted
  report.update(status='PASS',cases=32,public_business_cases=sum(x['public_business_invoked'] for x in report['rows']),original_config_refused_cases=sum(x['stage']=='configuration-refusal' for x in report['rows']),fixture_bytes_modes_and_physical_identities_unchanged=True,all_reachable_public_result_or_error_equal_original=True,all_actual_processes_reaped=True)
 except BaseException:
  report.update(status='FAIL',failure=traceback.format_exc());raise
 finally:
  report['elapsed_seconds']=time.monotonic()-started;write(a.output/'report.json',report);os.umask(old_umask)
  print(json.dumps({'status':report['status'],'report':str(a.output/'report.json'),**pin(a.output/'report.json')}),flush=True)
if __name__=='__main__':main()
