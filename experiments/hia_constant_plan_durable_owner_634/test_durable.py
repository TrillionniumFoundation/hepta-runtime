#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual private Rust MCP owner, restart, concurrency and interruption tests."""
import argparse,asyncio,base64,concurrent.futures,copy,datetime,hashlib,json,os,select,signal,stat,subprocess,sys,time
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
import jsonschema

D=Path(__file__).resolve().parent
PROFILE='hepta.hia.experimental.agent.constant-divide-rust-mcp-durable-stdio.v1'
EMIT='hia_constant_plan_emit';VERIFY='hia_constant_plan_verify';DESCRIBE='hia_constant_plan_describe'
CAN=lambda x:json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
SHA=lambda x:hashlib.sha256(x).hexdigest()
NODE='let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>process.stdout.write(JSON.stringify(JSON.parse(s))))'
def ownkey(tool,key):return 'hia-agent-'+SHA(CAN({'tool':tool,'key':key}))
def pin(p):
 raw=p.read_bytes();s=p.stat()
 assert stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
 return {'sha256':SHA(raw),'bytes':len(raw),'inode':str(s.st_ino),'mtime_ns':str(s.st_mtime_ns)}
def main():
 p=argparse.ArgumentParser()
 for k in ('source-root','solver-root','scratch-root','fixtures-root','output','transcript'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();assert sys.flags.isolated and sys.dont_write_bytecode and not list(a.fixtures_root.iterdir())
 worker=D/'worker.py';cat=D/'catalog.json';manifest=json.loads((D/'manifest.json').read_bytes());rows=json.loads((D/'fixtures.json').read_bytes())['rows']
 sidecar=D/'sidecar'
 base=[str(sidecar),'--profile',PROFILE,'--python',str(Path(sys.executable).resolve()),'--worker',str(worker),'--catalog',str(cat),
       '--source-root',str(a.source_root),'--solver-root',str(a.solver_root),'--scratch-root',str(a.scratch_root),
       '--expected-sidecar-sha256',SHA(sidecar.read_bytes()),'--expected-worker-sha256',SHA(worker.read_bytes()),'--expected-catalog-sha256',SHA(cat.read_bytes()),
       '--expected-backend-sha256',manifest['backend_sha256']]
 transcripts=[];controls=[];original_pins=[]
 def init_store(label):
  root=a.fixtures_root/label;root.mkdir(mode=0o700)
  store_id=SHA(('synthetic-'+label).encode())
  init=base+['--state-root',str(root),'--store-id',store_id,'--store-mode','initialize','--expected-store-sha256','none']
  r=subprocess.run(init,capture_output=True,timeout=45);assert r.returncode==0 and not r.stderr,(label,r.stderr)
  identity=json.loads(r.stdout);assert pin(root/'constant-plan-local-store.json')['sha256']==identity['store_sha256']
  cmd=list(init);cmd[cmd.index('--store-mode')+1]='serve';cmd[cmd.index('--expected-store-sha256')+1]=identity['store_sha256']
  return root,identity,cmd,init
 root,identity,cmd,init=init_store('normal')
 def args(row,key,cat_sha=identity['catalog_sha256']):return {'catalog_sha256':cat_sha,'target':'x86_64-linux-gnu','core_asm':row['core_asm'],'machine_plan':row['wire'],'request_key':key}
 def v_args(row,key,object_base64,cat_sha=identity['catalog_sha256']):return {'catalog_sha256':cat_sha,'target':'x86_64-linux-gnu','core_asm':row['core_asm'],'plan_schema':row['wire']['schema'],'object_base64':object_base64,'request_key':key}
 def record(root,tool,key):
  k=ownkey(tool,key);d=root/'hia-constant-plan-local-owners'
  if d.exists():assert stat.S_IMODE(d.stat().st_mode)==0o700
  return d/(k+'.json'),d/(k+'.terminal.json'),d/(k+'.lock'),d/(k+'.terminal.pending')
 def verify_result(root,tool,original,wrap,expected_replay):
  key=original['request_key'];owner,terminal,lock,pending=record(root,tool,key)
  assert owner.is_file() and terminal.is_file() and lock.is_file() and not pending.exists()
  op=pin(owner);tp=pin(terminal);lp=pin(lock)
  b=json.loads(owner.read_bytes());t=json.loads(terminal.read_bytes())
  assert b['owner_key']==ownkey(tool,key)==wrap['owner_key'] and b['original_arguments']==original
  expect=SHA(CAN({'schema':b['schema'],'tool':tool,'arguments':original,'profile_sha256':b['profile_sha256'],'catalog_sha256':b['catalog_sha256'],'store_sha256':b['store_sha256']}))
  assert b['request_sha256']==expect==wrap['request_sha256']==t['request_sha256']
  assert t['owner_sha256']==op['sha256'] and t['worker_result']==wrap['worker_result']
  assert t['worker_result_sha256']==SHA(CAN(t['worker_result']))==wrap['worker_result_sha256']
  assert tp['sha256']==wrap['terminal_sha256'] and wrap['replayed'] is expected_replay
  return {'owner':op,'terminal':tp,'lock':lp,'request_sha256':expect,'owner_key':b['owner_key'],'terminal_sha256':wrap['terminal_sha256'],'worker_result_sha256':wrap['worker_result_sha256']}
 def positive(row,emit,verify):
  er=emit['worker_result']['result'];vr=verify['worker_result']['result']
  obj=base64.b64decode(er['object_base64'],validate=True);plan=base64.b64decode(er['exact_machine_plan_json_base64'],validate=True);proof=base64.b64decode(er['proof_json_base64'],validate=True)
  assert SHA(obj)==row['artifact_sha256']==er['artifact_sha256']==vr['artifact_sha256']
  assert SHA(plan)==row['exact_plan_sha256']==er['machine_plan_sha256']
  assert SHA(proof)==er['proof_sha256']==vr['proof_sha256'] and er['proof_json_base64']==vr['proof_json_base64']
  assert [x['result'] for x in er['obligations']]==['sat','unsat','unsat']
  assert json.loads(plan)['divisor']==int(row['wire']['divisor']) and all(x is False for x in emit['worker_result']['authority'].values())
  return {'artifact_sha256':SHA(obj),'plan_sha256':SHA(plan),'proof_sha256':SHA(proof),'divisor':row['wire']['divisor']}
 async def sdk():
  values=[]
  async with stdio_client(StdioServerParameters(command=cmd[0],args=cmd[1:]),errlog=sys.stderr) as (r,w):
   async with ClientSession(r,w,read_timeout_seconds=datetime.timedelta(seconds=60)) as s:
    h=await s.initialize();assert h.protocolVersion=='2025-11-25' and h.serverInfo.name==PROFILE
    listed=await s.list_tools();tools=[t.model_dump(mode='json',by_alias=True,exclude_none=True) for t in listed.tools]
    assert [x['name'] for x in tools]==[DESCRIBE,EMIT,VERIFY]
    durable_catalog={'schema':'hepta.hia.experimental.constant-plan-durable-tool-catalog.v1','profile':PROFILE,'worker_catalog_sha256':manifest['catalog_sha256'],'tools':tools}
    assert SHA(CAN(durable_catalog))==identity['catalog_sha256']
    schemas={t['name']:jsonschema.Draft202012Validator(t['outputSchema']) for t in tools}
    d=await s.call_tool(DESCRIBE,{});assert not d.isError and d.structuredContent['store_sha256']==identity['store_sha256'];schemas[DESCRIBE].validate(d.structuredContent)
    for j in (0,2,5,8,9,14):
     row=rows[j];ea=args(row,f'emit-{j}');e=await s.call_tool(EMIT,ea);assert not e.isError;ew=e.structuredContent;schemas[EMIT].validate(ew)
     va=v_args(row,f'verify-{j}',ew['worker_result']['result']['object_base64']);v=await s.call_tool(VERIFY,va);assert not v.isError;vw=v.structuredContent;schemas[VERIFY].validate(vw)
     ep=verify_result(root,EMIT,ea,ew,False);vp=verify_result(root,VERIFY,va,vw,False)
     values.append((j,ea,ew,ep,va,vw,vp,positive(row,ew,vw)))
    # Same-process identical request; no original owner or terminal inode changes.
    j,ea,ew,ep,*_=values[0];again=await s.call_tool(EMIT,ea);assert not again.isError
    assert verify_result(root,EMIT,ea,again.structuredContent,True)==ep
    assert again.structuredContent['worker_result']==ew['worker_result']
  return values
 values=asyncio.run(sdk())
 print('actual SDK durable six emits/verifies + same-key replay PASS',flush=True)
 class Raw:
  def __init__(self,cmd):
   self.p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);self.i=0
   self.call('initialize',{'protocolVersion':'2025-11-25','clientInfo':{'name':'raw','version':'1'},'capabilities':{}})
   self.p.stdin.write(CAN({'jsonrpc':'2.0','method':'notifications/initialized'})+b'\n');self.p.stdin.flush()
  def send_only(self,method,params):
   self.i+=1;req={'jsonrpc':'2.0','id':self.i,'method':method,'params':params}
   raw=subprocess.check_output(['node','-e',NODE],input=CAN(req),timeout=10);self.p.stdin.write(raw+b'\n');self.p.stdin.flush();return raw
  def receive(self,raw):
   assert select.select([self.p.stdout],[],[],55)[0],'local reply timeout'
   line=self.p.stdout.readline();assert line and len(line)<=65536
   response=json.loads(line);assert response['id']==json.loads(raw)['id']
   transcripts.append({'request_base64':base64.b64encode(raw).decode(),'response_base64':base64.b64encode(line).decode()})
   return response
  def call(self,method,params):return self.receive(self.send_only(method,params))
  def tool(self,name,arg):return self.call('tools/call',{'name':name,'arguments':arg})
  def done(self):
   self.p.stdin.close();assert self.p.wait(timeout=50)==0
   assert not self.p.stderr.read() and not self.p.stdout.read()
 def ok(r):
  assert not r['result']['isError'],r
  return r['result']['structuredContent']
 def refusal(label,r,code=-32603):
  assert r.get('error',{}).get('code')==code and 'result' not in r,(label,r)
  controls.append({'label':label,'code':code,'message':r['error']['message']})
 def check_initial(cmd,label):
  r=subprocess.run(cmd,capture_output=True,timeout=45,input=b'');assert r.returncode==2 and not r.stdout
  controls.append({'label':label,'exit':r.returncode})
 # Restart new actual Rust server; reuse all exact original durable results.
 c=Raw(cmd);replayed=[]
 for j,ea,ew,ep,va,vw,vp,pos in values:
  er=ok(c.tool(EMIT,ea));vr=ok(c.tool(VERIFY,va))
  assert verify_result(root,EMIT,ea,er,True)==ep and verify_result(root,VERIFY,va,vr,True)==vp
  assert er['worker_result']==ew['worker_result'] and vr['worker_result']==vw['worker_result']
  replayed.append(pos)
 wrong=copy.deepcopy(values[0][1]);wrong['core_asm']=rows[1]['core_asm']
 refusal('conflicting same key',c.tool(EMIT,wrong),-32602)
 assert verify_result(root,EMIT,values[0][1],ok(c.tool(EMIT,values[0][1])),True)==values[0][3]
 bad=copy.deepcopy(values[0][1]);bad['request_key']='../bad'
 refusal('invalid original request key',c.tool(EMIT,bad))
 bad=copy.deepcopy(values[0][1]);bad['catalog_sha256']=manifest['catalog_sha256'];bad['request_key']='old-catalog'
 refusal('prior ephemeral catalog refused',c.tool(EMIT,bad))
 # Existing valid emitted object against wrong Core: both initial rejection
 # and durable replay independently validate the counterexample.
 va=v_args(rows[1],'wrong-core',values[0][2]['worker_result']['result']['object_base64'])
 r=c.tool(VERIFY,va)['result'];assert r['isError'];w=r['structuredContent'];assert w['worker_result']['result']['obligations'][-1]['counterexample']=='2'
 wp=verify_result(root,VERIFY,va,w,False)
 r=c.tool(VERIFY,va)['result'];assert r['isError'];wr=r['structuredContent']
 assert verify_result(root,VERIFY,va,wr,True)==wp and w['worker_result']==wr['worker_result']
 controls.append({'label':'independent retained wrong-Core counterexample','counterexample':'2','proof_sha256':w['worker_result']['result']['proof_sha256']})
 # Actual retained malformed verifier refusal reruns only independent checker;
 # a rejected emit remains original terminal refusal, never a second producer.
 malformed=v_args(rows[0],'malformed-verify',base64.b64encode(b'not-ELF').decode())
 rr=c.tool(VERIFY,malformed)['result'];assert rr['isError'] and rr['structuredContent']['worker_result']['result'] is None
 wp=verify_result(root,VERIFY,malformed,rr['structuredContent'],False)
 rr2=c.tool(VERIFY,malformed)['result'];assert rr2['isError'] and verify_result(root,VERIFY,malformed,rr2['structuredContent'],True)==wp
 assert rr2['structuredContent']['worker_result']==rr['structuredContent']['worker_result']
 controls.append({'label':'retained malformed verifier refusal independently rechecked'})
 invalid=args(rows[0],'rejected-emit');invalid['machine_plan']=copy.deepcopy(invalid['machine_plan']);invalid['machine_plan']['core_sha256']='0'*64
 rr=c.tool(EMIT,invalid)['result'];assert rr['isError'] and rr['structuredContent']['worker_result']['result'] is None
 wp=verify_result(root,EMIT,invalid,rr['structuredContent'],False)
 rr2=c.tool(EMIT,invalid)['result'];assert rr2['isError'] and verify_result(root,EMIT,invalid,rr2['structuredContent'],True)==wp
 assert rr2['structuredContent']['worker_result']==rr['structuredContent']['worker_result']
 controls.append({'label':'retained rejected emit refusal without producer replay'})
 c.done()
 # Two actual process owners race the same original key; exactly one fresh
 # terminal and one independent retained observation, no duplicate publication.
 one=Raw(cmd);two=Raw(cmd);a1=args(rows[9],'concurrent')
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
  rr=list(pool.map(lambda x:ok(x.tool(EMIT,a1)),(one,two)))
 assert sorted([x['replayed'] for x in rr])==[False,True] and rr[0]['worker_result']==rr[1]['worker_result'] and rr[0]['terminal_sha256']==rr[1]['terminal_sha256']
 concurrent_pin=verify_result(root,EMIT,a1,rr[0],rr[0]['replayed']);one.done();two.done()
 check_initial(init,"existing immutable store initialization refusal") # initialized root can never be reinitialized.
 modified=list(cmd);modified[modified.index('--source-root')+1]=str(D)
 check_initial(modified,"changed original source profile refused")
 modified=list(cmd);modified[modified.index('--store-id')+1]='0'*64
 check_initial(modified,"changed original store identifier refused")
 print('actual restart twelve exact replays, conflict, counterexample and concurrent owners PASS',flush=True)
 # Separate private fixture: real process interruption after durable binding
 # becomes visible, before terminal publication. Do not resume it.
 crash_root,ci,ccmd,_=init_store('crash')
 crash=Raw(ccmd);crash_arg=args(rows[14],'interrupted',ci['catalog_sha256']);cp,ct,cl,pend=record(crash_root,EMIT,'interrupted')
 _=crash.send_only('tools/call',{'name':EMIT,'arguments':crash_arg})
 deadline=time.monotonic()+20
 while not cp.exists() and time.monotonic()<deadline:time.sleep(.002)
 assert cp.exists() and not ct.exists(),'no controlled original binding before terminal'
 os.kill(crash.p.pid,signal.SIGSTOP)
 # Only children actually belonging to this fixture process and explicit
 # worker path are considered, never arbitrary system processes.
 children=set()
 for t in Path(f'/proc/{crash.p.pid}/task').iterdir():
  try:children.update(int(x) for x in (t/'children').read_text().split())
  except FileNotFoundError:pass
 killed=0
 for pid in children:
  try:
   raw=Path(f'/proc/{pid}/cmdline').read_bytes()
   if str(worker).encode() in raw and os.getpgid(pid)==pid:os.killpg(pid,signal.SIGKILL);killed+=1
  except ProcessLookupError:pass
 os.kill(crash.p.pid,signal.SIGKILL);assert crash.p.wait(timeout=30)==-signal.SIGKILL
 crash.p.stdin.close();crash.p.stdout.close();crash.p.stderr.close()
 assert not ct.exists();before=pin(cp);cr=Raw(ccmd)
 refusal('interrupted original binding no replacement',cr.tool(EMIT,crash_arg));assert pin(cp)==before and not ct.exists();cr.done()
 # Synthetic partial staging evidence in this killed original lane, never
 # repair or replay. Original binding digest preserved.
 pend.write_bytes(b'partial terminal staging');pend.chmod(0o600)
 cr=Raw(ccmd);refusal('partial terminal staging refusal',cr.tool(EMIT,crash_arg));cr.done()
 assert pin(cp)==before and not ct.exists()
 controls.append({'label':'actual interrupted process binding','exit_signal':signal.SIGKILL.value,'binding_sha256':before['sha256'],'owned_worker_groups_killed':killed,'terminal_absent':True})
 print('actual crash and partial staging refusal PASS',flush=True)
 # Each destructive control is confined to a newly initialized synthetic
 # private store; never alter original successful test ownership.
 def seeded(label):
  rr,ii,cmd2,_=init_store(label);r=Raw(cmd2);arg=args(rows[0],label,ii['catalog_sha256']);w=ok(r.tool(EMIT,arg));verify_result(rr,EMIT,arg,w,False);r.done()
  return rr,cmd2,arg,record(rr,EMIT,label)
 # Current artifact tamper with outer hash recomputed: actual bound proof
 # hash/bytes still disagree and observation refuses.
 rr,cmd2,arg,files=seeded('tamper-object');t=json.loads(files[1].read_bytes());r=t['worker_result']['result']
 obj=bytearray(base64.b64decode(r['object_base64']));obj[-1]^=1;r['object_base64']=base64.b64encode(obj).decode()
 t['worker_result_sha256']=SHA(CAN(t['worker_result']));files[1].write_bytes(CAN(t))
 r=Raw(cmd2);refusal('retained object tamper despite recomputed outer hash',r.tool(EMIT,arg));r.done()
 # Current proof tamper with both outer and original proof hash recomputed:
 # only a fresh independent supplied-byte proof comparison catches this.
 rr,cmd2,arg,files=seeded('tamper-proof');t=json.loads(files[1].read_bytes());r=t['worker_result']['result']
 proof=json.loads(base64.b64decode(r['proof_json_base64']));proof['status']='synthetic-tampered';raw=CAN(proof)
 r['proof_json_base64']=base64.b64encode(raw).decode();r['proof_sha256']=SHA(raw);t['worker_result_sha256']=SHA(CAN(t['worker_result']));files[1].write_bytes(CAN(t))
 r=Raw(cmd2);refusal('retained proof tamper despite recomputed proof/outer hashes',r.tool(EMIT,arg));r.done()
 # Original plan bytes cannot be silently substituted even with both
 # their inline digest and outer terminal hash recomputed.
 rr,cmd2,arg,files=seeded('tamper-plan');t=json.loads(files[1].read_bytes());r=t['worker_result']['result']
 plan=json.loads(base64.b64decode(r['exact_machine_plan_json_base64']));plan['divisor']=3;raw=CAN(plan)
 r['exact_machine_plan_json_base64']=base64.b64encode(raw).decode();r['machine_plan_sha256']=SHA(raw);t['worker_result_sha256']=SHA(CAN(t['worker_result']));files[1].write_bytes(CAN(t))
 r=Raw(cmd2);refusal('retained explicit plan tamper despite recomputed plan/outer hashes',r.tool(EMIT,arg));r.done()
 # This field is not directly part of the canonical proof bytes; fresh
 # selected verification projection comparison must detect the change.
 rr,cmd2,arg,files=seeded('tamper-projection');t=json.loads(files[1].read_bytes());t['worker_result']['result']['canonical_core_bytes']+=1
 t['worker_result_sha256']=SHA(CAN(t['worker_result']));files[1].write_bytes(CAN(t))
 r=Raw(cmd2);refusal('retained proof projection tamper despite recomputed outer hash',r.tool(EMIT,arg));r.done()
 rr,cmd2,arg,files=seeded('lost-lock');files[2].unlink()
 r=Raw(cmd2);refusal('lost original immutable lock refusal',r.tool(EMIT,arg));r.done();assert not files[2].exists()
 rr,cmd2,arg,files=seeded('orphan-terminal');files[0].unlink()
 r=Raw(cmd2);refusal('orphan terminal cannot select new admission',r.tool(EMIT,arg));r.done();assert not files[0].exists()
 rr,cmd2,arg,files=seeded('partial-owner');files[0].write_bytes(b'{')
 r=Raw(cmd2);refusal('partial original binding',r.tool(EMIT,arg));r.done()
 rr,cmd2,arg,files=seeded('terminal-symlink');saved=files[1].with_suffix('.held');files[1].rename(saved);files[1].symlink_to(saved.name)
 r=Raw(cmd2);refusal('terminal symlink refusal',r.tool(EMIT,arg));r.done()
 # Physical root replacement cannot retain original identity. No alternate
 # root initialization path is used by a normal serving process.
 rr,ii,cmd2,_=init_store('root-replaced');renamed=rr.with_name('root-replaced-original');rr.rename(renamed);rr.mkdir(mode=0o700)
 check_initial(cmd2,"physical root replacement startup refusal")
 # All ordinary original successful owner/terminal records remain unchanged.
 for j,ea,ew,ep,va,vw,vp,pos in values:
  assert pin(record(root,EMIT,ea['request_key'])[0])==ep['owner'] and pin(record(root,EMIT,ea['request_key'])[1])==ep['terminal']
  assert pin(record(root,VERIFY,va['request_key'])[0])==vp['owner'] and pin(record(root,VERIFY,va['request_key'])[1])==vp['terminal']
 # Interrupted worker may have left its owned temporary import directory at
 # SIGKILL. Retain it in the disposable fixture and do not claim global clean.
 scratch_after=[x.name for x in a.scratch_root.iterdir()]
 result={'schema':'hepta.hia.experimental.constant-plan-durable-qualification.v1','sidecar_sha256':SHA(sidecar.read_bytes()),'durable_catalog_sha256':identity['catalog_sha256'],
  'original_worker_catalog_sha256':manifest['catalog_sha256'],'positive_exact_objects':replayed,'original_owner_records':[
      {'emit':ep,'verify':vp} for j,ea,ew,ep,va,vw,vp,pos in values],
  'concurrent_owner':concurrent_pin,'actual_same_process_replay_count':1,'actual_restart_replay_count':12,'controls':controls,
  'actual_transcript_rows':len(transcripts),'max_response_bytes':max(len(base64.b64decode(x['response_base64'])) for x in transcripts),
  'interrupted_scratch_entry_count':len(scratch_after),'ordinary_registration':False,'installed_authority':False,'execution':False,'adoption':False}
 a.output.write_bytes(CAN(result));a.transcript.write_bytes(CAN(transcripts))
 print('actual durable controls',len(controls),'raw rows',len(transcripts),'interrupt scratch entries',len(scratch_after),flush=True)
if __name__=='__main__':main()
