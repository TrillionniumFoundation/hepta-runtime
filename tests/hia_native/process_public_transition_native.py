#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare full public recovery with unchanged f398 Runtime and sealed HIA roles.

The last SSH transport is an explicit byte-reply fixture, with optional faults
in this test's private files. It executes no remote command. All original
Runtime business, selected HIA helpers, stores, typed admission and audits run.
"""
from pathlib import Path
import argparse,copy,hashlib,inspect,json,os,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import Controller,canonical,observed_policy
SHA=lambda b:hashlib.sha256(b).hexdigest()
def public_controller():
 original=inspect.getsource(Controller.invoke);marker='*map(len,parts),1)+b"".join(parts)'
 assert original.count(marker)==1
 changed=original.replace(marker,'*map(len,parts),2)+b"".join(parts)',1)
 assert changed.replace('*map(len,parts),2)+b"".join(parts)',marker,1)==original
 import textwrap
 ns=dict(vars(sys.modules[Controller.__module__]))
 exec(compile(textwrap.dedent(changed),"<whole-original-controller-public-mode>","exec"),ns)
 class Public(Controller):pass
 Public.invoke=ns["invoke"]
 return Public,dict(whole_original_invoke=dict(bytes=len(original.encode()),sha256=SHA(original.encode())),inverse_exact=True,only_change="HPRJB001 mode 1 to mode 2")
def binding(oracle,params):
 r=subprocess.run([str(oracle)],input=canonical({"text":json.dumps(params,ensure_ascii=False)})+b"\n",capture_output=True,check=True)
 assert not r.stderr
 q=json.loads(r.stdout);assert "binding"in q and "digest"in q,q
 return q
def prepare_transport(root,state,replies,job_id,fault):
 root.mkdir(mode=0o700,parents=True,exist_ok=False)
 (root/"fixture.marker").write_text("declared byte replies only; no remote execution\n")
 (root/"state-path").write_text(str(state))
 for i,(reply,stderr,code)in enumerate(replies,1):
  (root/("%03d.reply"%i)).write_bytes(reply);(root/("%03d.stderr"%i)).write_bytes(stderr);(root/("%03d.exit"%i)).write_text(str(code))
 if fault in ["record","both"]:(root/"001.fault-record").write_text(job_id)
 if fault in ["audit","both"]:(root/"001.fault-audit").write_text("private completion failure\n")
def observations(root):
 rows=[]
 for q in sorted(root.glob("*.stdin")):
  n=q.stem;before=root/(n+".audit-before")
  rows.append(dict(stdin=q.read_bytes().decode(),argv=[v.decode()for v in(root/(n+".argv")).read_bytes().split(b"\0")[:-1]],
              audit_before=[json.loads(s)for s in before.read_text().splitlines()]if before.exists()else[]))
 return rows
def result(reply):
 text=[c["text"]for c in reply.get("content",[])if c.get("type")=="text"];assert len(text)==1,reply
 return (1,text[0])if reply.get("isError")else(0,json.loads(text[0]))
def audit(state):
 p=state/"audit/events.jsonl"
 if not p.is_file():p=state/"audit/events.held"
 return [json.loads(s)for s in p.read_text().splitlines()]if p.is_file()else[]
def intent_fault(state):
 p=state/"audit";p.mkdir(mode=0o700,exist_ok=True);(p/"events.jsonl").mkdir(mode=0o700)
def cases():
 rows=[]
 def add(name,params=None,state="pending",ack="valid",fault="",status="value"):
  rows.append(dict(name=name,changes=params or {},state=state,ack=ack,fault=fault,status=status))
 add("pending-omitted-options")
 add("pending-explicit-nulls",dict(args=['quoted "nice":19','中🙂'],env={"nice":"nested-value"},nice=None,stdin=None,cwd=None,timeout_seconds=None,cpu_quota_percent=None,memory_max_bytes=None))
 add("pending-explicit-zero",dict(nice=0,stdin="",cwd="/",timeout_seconds=1,cpu_quota_percent=1,memory_max_bytes=16777216))
 add("launch-failed-full-options",dict(args=["",'\\"nice\\":null',"[{\"nice\":19}]"],env={"A":"中🙂\n","nice":"false"},nice=19,stdin="中🙂\n",cwd="/中/🙂",timeout_seconds=604800,cpu_quota_percent=1000,memory_max_bytes=(1<<64)-1),state="launch_failed")
 add("null-cwd-with-nested-nice",dict(args=['{"nice":18}',"xx\"nice\":8"],env={"nice":"{\"nice\":2}","B":"\\\""},nice=7,stdin=""))
 for state in ["launched","cancelled","launch_unknown","", "x"*56,"x"*57,"中"*57]:
  add("observe-"+(state if len(state)<20 else str(len(state.encode()))+"-bytes"),state=state)
 for ack in ["missing-ok","false-ok","integer-ok","wrong-backend","wrong-job","reused-pending","reused-launch_failed","reused-launched","reused-cancelled","reused-unknown","reused-missing","invalid-json","transport-error","scalar"]:
  add("ack-"+ack,ack=ack)
 for status in ["invalid-json","transport-error","scalar","null","extra"]:
  add("status-"+status,status=status)
 for fault in ["intent","record","audit","both"]:add("fault-"+fault,fault=fault)
 add("full-stdin-1MiB",dict(stdin="\0"*1048576,nice=19,args=['"nice":1']))
 add("full-256-args",dict(args=['"nice":0-中🙂']*256,env={"E%03d"%i:'"nice":18'for i in range(128)},nice=0))
 return rows
def ack_value(kind,job_id,unit):
 q={"ok":True,"job_id":job_id,"backend":"systemd_system","unit":unit,"extra":{"preserved":[None,1,True,"中🙂"]}}
 if kind=="missing-ok":q.pop("ok")
 elif kind=="false-ok":q["ok"]=False
 elif kind=="integer-ok":q["ok"]=1
 elif kind=="wrong-backend":q["backend"]="systemd"
 elif kind=="wrong-job":q["status"]={"job_id":"foreign"}
 elif kind.startswith("reused-"):
  q["reused_remote"]=True;q["status"]={"job_id":job_id}
  if kind!="reused-missing":q["status"]["launch_state"]=kind[7:]
 elif kind=="scalar":q=[1,True,None]
 return q
def wire_reply(kind,value):
 if kind=="invalid-json":return(b'{"broken":\n',b"",0)
 if kind=="transport-error":return(b"retained-partial",b"declared stderr \xff\n",17)
 return(canonical(value)+b"\n",b"",0)

def native_observed_call(client,params,host,root,retry):
 # Observe the real PID-owned POSIX lane while the status child is held.
 # Public reconciliation must retain the lane even after a "launched" ACK;
 # observation of an already launched record must release it first.
 stage=2 if retry else 1;(root/("%03d.hold"%stage)).write_bytes(b"")
 release=root/("%03d.release"%stage);entered=root/("%03d.entered"%stage)
 from concurrent.futures import ThreadPoolExecutor
 import fcntl,ctypes,errno
 class Flock(ctypes.Structure):
  _fields_=[("kind",ctypes.c_short),("whence",ctypes.c_short),("start",ctypes.c_longlong),("length",ctypes.c_longlong),("pid",ctypes.c_int)]
 with ThreadPoolExecutor(max_workers=1)as pool:
  future=pool.submit(client.invoke,params,host)
  try:
   end=time.monotonic()+10
   while not entered.exists():
    if future.done():return future.result(),{"error":"terminal before declared observation hold"}
    assert time.monotonic()<end,"status hold was not entered";time.sleep(.005)
   lane=client.state/(".hia-start-"+params["host"]+"."+params["idempotency_key"])
   fd=os.open(lane,os.O_RDWR|os.O_CLOEXEC)
   try:
    lock=Flock(fcntl.F_WRLCK,os.SEEK_SET,0,0,0)
    got=Flock.from_buffer_copy(fcntl.fcntl(fd,fcntl.F_GETLK,bytes(lock)))
    proof=dict(locked=got.kind!=fcntl.F_UNLCK,holder_pid=got.pid,expected_locked=retry)
    if got.kind!=fcntl.F_UNLCK:
     assert got.pid>0 and got.pid!=os.getpid()
     proof["holder_image_sha256"]=SHA(Path("/proc/%d/exe"%got.pid).read_bytes())
     assert proof["holder_image_sha256"]==SHA(client.image.read_bytes())
    acquired=False
    try:fcntl.lockf(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);acquired=True
    except OSError as e:assert e.errno in[errno.EACCES,errno.EAGAIN]
    finally:
     if acquired:fcntl.lockf(fd,fcntl.LOCK_UN)
    assert proof["locked"]is retry and acquired is not retry,proof
   finally:os.close(fd)
  finally:release.write_bytes(b"")
  return future.result(),proof

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","image","controller","original-runtime","prior-config","policy-oracle","binding-oracle","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--probe-only",action="store_true")
 a=p.parse_args();a.output.mkdir(mode=0o700,parents=True,exist_ok=False);start=time.monotonic()
 sys.path.insert(0,str(a.hepta));from tools.hia_agent_native_transport import MCPStdio
 class Current(MCPStdio):
  def rpc(self,method,params):
   if method=="initialize":params={**params,"protocolVersion":"2025-11-25"}
   return super().rpc(method,params)
 Public,relation=public_controller()
 bindir=a.output/"bin";bindir.mkdir(mode=0o700);image=bindir/"ssh"
 subprocess.run(["/usr/bin/cc","-O2","-Wall","-Wextra","-Werror","-o",str(image),str(ROOT/"tests/hia_native/process_public_transition_ssh_fixture.c")],check=True);image.chmod(0o700)
 rows=[];report=dict(schema="hepta.runtime.process-public-transition.actual-original.v1",status="RUNNING",transport_fixture_only=True,
  original_runtime=dict(path=str(a.original_runtime),bytes=a.original_runtime.stat().st_size,sha256=SHA(a.original_runtime.read_bytes())),
  native_image=dict(path=str(a.image),sha256=SHA(a.image.read_bytes())),original_controller_invoke_relation=relation,
  original_sources={n:dict(bytes=(ROOT/n).stat().st_size,sha256=SHA((ROOT/n).read_bytes()))for n in ["src/mcp/runtime/jobs.rs","src/mcp/runtime/ssh.rs","src/mcp/runtime/config.rs","src/mcp/hia_request_prepare.rs","Cargo.lock"]},
  remote_commands_executed=False,public_process_gateway=False)
 try:
  for index,case in enumerate(cases()[:1]if a.probe_only else cases()):
   label=case["name"];area=a.output/label;area.mkdir(mode=0o700)
   params=dict(host="configured",executable="/bin/true",idempotency_key="public-recovery-"+str(index),**case["changes"])
   bound=binding(a.binding_oracle,params);typed=bound["params"];job_id="public-transition-"+str(index)
   hostbase=dict(ssh_target=str(area/"native-ssh"),platform="linux",execution_mode="isolated",remote_state_dir="/declared/remote-state",allow_execute=True,allowed_cwd_prefixes=[])
   policy,host=observed_policy(a.policy_oracle,params,{"hosts":{"configured":hostbase}});assert policy["result"]=={"Ok":None},policy
   record=dict(execution_mode="isolated",system_jobctl=True,id=job_id,host="configured",ssh_target=host["ssh_target"],
    unit="hepta-runtime-job-"+job_id,remote_job_dir=host["remote_state_dir"]+"/jobs/"+job_id,executable=typed["executable"],
    args=typed["args"],cwd=typed["cwd"],env_keys=sorted(typed["env"]),created_unix_ms=1796400000000,idempotency_key=typed["idempotency_key"],
    request_fingerprint=int(bound["digest"][:16],16),request_digest=bound["digest"],launch_state=case["state"],launch_error=None)
   retry=case["state"]in["pending","launch_failed"]
   status={"job_id":job_id,"state":"running","fixture_nested":{"中":[1,None,True,"🙂"]}}
   if case["status"]=="scalar":status=[1,True,None]
   elif case["status"]=="null":status=None
   elif case["status"]=="extra":status={"job_id":job_id,"state":"future-state","extra":{"control":"\0\n","float":1.2345,"nested":[[{}]]}}
   replies=([wire_reply(case["ack"],ack_value(case["ack"],job_id,record["unit"]))]if retry else[])+[wire_reply(case["status"],status)]
   client=Public(a.image,a.controller,area/"native",ssh_image=image);original=None
   jobs=client.state/"jobs";jobs.mkdir(mode=0o700);target=jobs/(job_id+".json");target.write_bytes(canonical(record));target.chmod(0o600)
   prepare_transport(area/"native-ssh",client.state,replies,job_id,case["fault"])
   row=dict(name=label,case=case,params=params,original_binding=bound);rows.append(row)
   try:
    if case["fault"]=="intent":intent_fault(client.state)
    if label in ["pending-omitted-options","observe-launched"]:
     native,row["kernel_lane_observation"]=native_observed_call(client,params,host,area/"native-ssh",retry)
    else:native=client.invoke(params,host)
    row["native"]=native;row["native_trace"]=observations(area/"native-ssh");row["native_audit"]=audit(client.state)
    cfg=json.loads(a.prior_config.read_bytes());cfg["state_dir"]=str(area/"rust-state");cfg["controller_workspace_roots"]=[str(area),*cfg["controller_workspace_roots"]]
    cfg["hosts"]["configured"]={**hostbase,"ssh_target":str(area/"rust-ssh")}
    rust_state=Path(cfg["state_dir"]);rust_state.mkdir(mode=0o700);(rust_state/"jobs").mkdir(mode=0o700)
    rust_record={**record,"ssh_target":cfg["hosts"]["configured"]["ssh_target"]}
    rt=rust_state/"jobs"/(job_id+".json");rt.write_bytes(canonical(rust_record));rt.chmod(0o600)
    cp=area/"runtime-config.json";cp.write_bytes(canonical(cfg));prepare_transport(area/"rust-ssh",rust_state,replies,job_id,case["fault"])
    mf=a.controller/"hia-controller.json"
    original=Current([str(a.original_runtime),"mcp","--path",str(area),"--runtime-config",str(cp),"--hia-controller-manifest",str(mf),"--hia-controller-sha256",SHA(mf.read_bytes())],
     cwd=area,env={**os.environ,"PATH":str(bindir)+":"+os.environ.get("PATH",""),"RUST_LOG":"warn"},timeout=90)
    if case["fault"]=="intent":intent_fault(rust_state)
    reply=original.rpc("tools/call",{"name":"process_start","arguments":params});row["original"]=reply
    row["original_trace"]=observations(area/"rust-ssh");row["original_audit"]=audit(rust_state)
    kind,value=result(reply);assert native["kind"]==kind,(label,native,reply)
    nv=copy.deepcopy(native["response"]);rv=copy.deepcopy(value)
    if kind==0:
     assert nv["job"].pop("ssh_target")==str(area/"native-ssh")
     assert rv["job"].pop("ssh_target")==str(area/"rust-ssh")
    assert nv==rv,(label,nv,rv)
    if case["fault"]=="intent":
     assert kind==1 and nv=="Operation intent audit unavailable; no remote operation submitted"
     assert not row["native_trace"]and not row["original_trace"]
     assert json.loads(target.read_bytes())==record and json.loads(rt.read_bytes())==rust_record
    else:
     assert nv["reused"]is True and nv["retried_launch"]is retry
     for calls in [row["native_trace"],row["original_trace"]]:
      assert len(calls)==(2 if retry else 1),(label,calls)
      if retry:
       sent=json.loads(calls[0]["stdin"]);expected={k:typed[k]for k in["executable","args","cwd","env","stdin","timeout_seconds","nice","cpu_quota_percent","memory_max_bytes"]}
       expected.update(op="start",job_id=job_id);assert sent==expected,(label,sent,expected)
       intent=[r for r in calls[0]["audit_before"]if r.get("action")=="process_start_reconcile_intent"]
       assert len(intent)==1 and intent[0]["outcome"]==dict(phase="intent",remote_operation_submitted=False),(label,calls[0])
      assert json.loads(calls[-1]["stdin"])==dict(op="status",job_id=job_id)
      assert all(q["argv"][-1]=="sudo -n /usr/local/libexec/hepta-runtime-jobctl"for q in calls)
     def no_clock(events):return[{k:v for k,v in e.items()if k!="at_unix_ms"}for e in events]
     assert no_clock(row["native_audit"])==no_clock(row["original_audit"]),(label,row["native_audit"],row["original_audit"])
     if case["fault"]in["audit","both"]:assert nv["audit_recorded"]is False
     else:
      assert [e["action"]for e in row["native_audit"]]==(["process_start_reconcile_intent"]if retry else[])+["process_start_reused"]
     if case["fault"]in["record","both"]:assert nv["local_record_pending"]is True
     if case["fault"]not in["record","both"]:
      nr=json.loads(target.read_bytes());rr=json.loads(rt.read_bytes());nr.pop("ssh_target");rr.pop("ssh_target");assert nr==rr==nv["job"]
    row["status"]="PASS";print(json.dumps(dict(name=label,status="PASS",retry=retry,kind=kind,calls=len(row["native_trace"]))),flush=True)
   finally:
    client.close()
    if original:
     (area/"original-protocol.json").write_text(json.dumps(original.protocol_records,ensure_ascii=False,indent=2)+"\n")
     (area/"original-stderr").write_text(original.stderr());original.close()
  report.update(status="PASS",cases=rows,case_count=len(rows),seconds=time.monotonic()-start)
 except BaseException as error:
  report.update(status="FAIL",exception=repr(error),traceback=traceback.format_exc(),cases=rows);raise
 finally:(a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({k:v for k,v in report.items()if k!="cases"}),flush=True)
if __name__=="__main__":main()
