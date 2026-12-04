#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the complete frozen thirteen-case original-child lifecycle domain."""
from pathlib import Path
from hashlib import sha256
import argparse,json,os,signal,struct,subprocess,sys,time
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def words(b):return struct.unpack('<'+'Q'*(len(b)//8),b)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','source','build','owner-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 raw=(a.source/'domain.json').read_bytes();assert sha256(raw).hexdigest()=='54c8d37c0d4cd83ec0195ad372fc718621d77fa566a5ab66a1f08470e6ed4a15'
 domain=json.loads(raw);assert domain['limits']=={'application_seconds':60,'pure_seconds':180,'build_seconds':900,'workflow_minutes':15}
 assert [x['id']for x in domain['cases']]==list(range(101,114))
 build_raw=(a.build/'BUILD.json').read_bytes();build=json.loads(build_raw);assert build['passed']
 original=Path(build['original_executable']);native=a.build/'fixtures/native-harness';child=a.build/'fixtures/child-fixture'
 assert pin(original.read_bytes())==build['original_executable_pin']
 for name,pth in [('native-harness',native),('child-fixture',child)]:assert pin(pth.read_bytes())==build['fixtures'][name]
 executions=[];comparisons=[]
 def run(label,argv,area,env=None,limit=60):
  before=time.monotonic();row={'label':label,'argv':list(map(str,argv)),'limit_seconds':limit};process=None
  with (area/'process.stdout').open('xb')as stdout,(area/'process.stderr').open('xb')as stderr:
   process=subprocess.Popen(row['argv'],stdout=stdout,stderr=stderr,stdin=subprocess.DEVNULL,env=env,start_new_session=True)
   row.update(pid=process.pid,pgid=process.pid)
   try:process.wait(timeout=limit)
   except subprocess.TimeoutExpired:
    row['timed_out']=True;os.killpg(process.pid,signal.SIGKILL);process.wait()
   finally:
    row.update(returncode=process.returncode,elapsed_seconds=time.monotonic()-before)
    if process.poll()is None:os.killpg(process.pid,signal.SIGKILL);process.wait()
  row.update(stdout=pin((area/'process.stdout').read_bytes()),stderr=pin((area/'process.stderr').read_bytes()))
  (area/'execution.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');executions.append(row)
  assert not row.get('timed_out')and row['returncode']==0,(label,row,(area/'process.stderr').read_text())
 for case in domain['cases']:
  cid=case['id'];area=out/str(cid);area.mkdir();old=area/'original';old.mkdir();new=area/'native';new.mkdir()
  spec=[int.from_bytes(b'HSSCASE1','little'),cid,case['mode'],case['count'],case['deadline_ms'],case['flags'],case['entry'],case['input_bytes'],case['stdout_bytes'],case['stderr_bytes'],case['exit'],case['delay_us'],case['behavior'],case['close_input'],0,0]
  data=bytes(((i*73)^(cid*19)^(i>>3))&255 for i in range(case['input_bytes']));wire=struct.pack('<16Q',*spec)+data;input_path=area/'case.bin';input_path.write_bytes(wire)
  env=dict(os.environ,HSS_CASE=str(input_path),HSS_OUTPUT=str(old),HSS_CHILD=str(child))
  run(str(cid)+'-original',[original,build['selector'],'--exact','--nocapture','--test-threads=1'],old,env)
  run(str(cid)+'-native',[native,input_path,new,child],new)
  original_report=json.loads((old/'RUN.json').read_bytes());native_report=words((new/'RUN.bin').read_bytes());assert len(native_report)==24 and native_report[0]==int.from_bytes(b'HSSRUN01','little')
  mapped={name:native_report[index]for name,index in [('case',1),('mode',2),('requests',3),('entered',4),('dropped',5),('live',6),('spawned',8),('entry_tid',12),('caller_tid',13),('live_when_caller_gone',14),('join_pending_before_release',15),('ready_peak',16)]}
  for name in ['case','mode','requests','entered','dropped','live','spawned','live_when_caller_gone','join_pending_before_release','ready_peak']:assert original_report[name]==mapped[name],(cid,name,original_report,mapped)
  assert original_report['registry']==0 and original_report['join_started']and original_report['join_success']
  assert native_report[8]==native_report[9]and native_report[10]==native_report[11]==case['count']
  assert native_report[6]==native_report[17]==native_report[21]==native_report[22]==0 and native_report[18]==native_report[19]==native_report[20]==1
  if case['entry']:
   assert original_report['entry_tid']!=original_report['caller_tid']and mapped['entry_tid']!=mapped['caller_tid']
  if case['mode']==1:assert mapped['ready_peak']==case['count']
  results=[]
  for index in range(case['count']):
   old_raw=(old/('RESULT-'+str(index))).read_bytes();new_raw=(new/('RESULT-'+str(index))).read_bytes();ow=words(old_raw);nw=words(new_raw)
   assert len(old_raw)==len(new_raw)==96
   for k in [0,1,2,5,7,9]:assert ow[k]==nw[k],(cid,index,k,ow,nw)
   assert ow[3]==ow[4]==ow[6]==ow[8]==ow[10]==ow[11]==0
   assert nw[6]==nw[8]==nw[11]==0 and nw[10]>0
   for stream in ['stdout','stderr']:assert(old/(stream+'-'+str(index))).read_bytes()==(new/(stream+'-'+str(index))).read_bytes()
   if ow[2]:assert ow[7]==ow[9]==0
   else:assert nw[3]==nw[4]==0
   error=(old/('error-'+str(index))).read_text()if(old/('error-'+str(index))).exists()else None
   results.append({'slot':index,'original_result':pin(old_raw),'native_result':pin(new_raw),'raw_exit_and_entire_streams_equal':True,'error':error,'native_reason':nw[3],'native_errno':nw[4]})
  readback=area/'readback';log=area/'readback-process';log.mkdir()
  run(str(cid)+'-whole-journal',[sys.executable,'-B',a.runtime/'tests/hia_native/host_ssh_journal_replay.py','--runtime',a.runtime,'--owner-build',a.owner_build,'--journal',new/'HIA-JOURNAL.bin','--output',readback],log,limit=180)
  replay=json.loads((readback/'report.json').read_bytes());assert replay['passed']
  comparisons.append({'case':cid,'name':case['name'],'requests':case['count'],'original':original_report,'native':mapped,'full_journal':pin((new/'HIA-JOURNAL.bin').read_bytes()),'journal_calls':replay['calls'],'full_input_work_output_bytes':replay['full_input_work_output_bytes'],'results':results})
  print(json.dumps({'case':cid,'passed':True,'requests':case['count'],'journal_calls':replay['calls']}),flush=True)
 assert(a.source/'domain.json').read_bytes()==raw and(a.build/'BUILD.json').read_bytes()==build_raw
 report={'schema':'hepta.runtime.host-general-ssh.thirteen-lifecycle.v1','passed':True,'cases':len(comparisons),'requests_per_implementation':sum(x['requests']for x in comparisons),'actual_applications':2*len(comparisons),'journal_calls':sum(x['journal_calls']for x in comparisons),'full_input_work_output_bytes':sum(x['full_input_work_output_bytes']for x in comparisons),'original_domain':pin(raw),'source_build':pin(build_raw),'complete_original_domain_unchanged':True,'original_deadline_and_cleanup_unchanged':True,'actual_public_host_qualified':False,'whole_public_error_rendering_qualified':False,'comparisons':comparisons,'executions':executions,'elapsed_seconds':time.monotonic()-started}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k]for k in ['passed','cases','requests_per_implementation','actual_applications','journal_calls','full_input_work_output_bytes','elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
