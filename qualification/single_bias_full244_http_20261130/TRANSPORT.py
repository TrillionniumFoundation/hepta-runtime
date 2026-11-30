#!/usr/bin/env python3
"""Actual authenticated loopback HTTP MCP qualification of the isolated 244-word full-network family."""
import pathlib,json,hashlib,subprocess,resource,time,os,sys,socket,http.client,secrets,signal,select,math
ROOT=pathlib.Path(__file__).resolve().parent
MAX_HTTP=4*1024*1024
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def put(p,b):
 p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with p.open("xb")as f:f.write(b);f.flush();os.fsync(f.fileno())
def read_pin(pin):
 b=pathlib.Path(pin["path"]).read_bytes()
 assert len(b)==pin["bytes"]and sha(b)==pin["sha256"],pin["path"]
 return b
def expected(case):
 x=json.loads(read_pin(case["expected_report"]))
 assert x["request_sha256"]==case["request"]["sha256"]
 assert x["implementation"]=="rust_native_owned_parameters_and_same_candidate_verifier"
 assert x["named_source_binding_sha256"]=="4a220ff444068594210bfed1e1b28b37ab5660f64a756115e0047e3c1a02cdba"
 assert x["named_source_binding_is_complete_execution_closure"]is False
 unsigned=dict(x);commitment=unsigned.pop("complete_result_payload_sha256");assert sha(dump(unsigned))==commitment
 for k in ["request_sha256","implementation","named_source_binding_sha256","named_source_binding_is_complete_execution_closure","complete_result_payload_sha256"]:x.pop(k)
 return x
def read_sse(response,expected_id,data,limit=MAX_HTTP):
 # A legal data field can exceed 64 KiB; one bounded physical line must not be
 # mistaken for several independent data fields when the transport chunks it.
 event=[]
 while len(data)<=limit:
  line=response.readline(limit-len(data)+1);data.extend(line)
  assert len(data)<=limit,"SSE response exceeds fixed byte budget"
  assert line,"premature SSE end"
  assert line.endswith(b"\n"),"SSE physical line incomplete within byte budget"
  if line.strip()==b"":
   parts=[]
   for item in event:
    if item.startswith(b"data:"):
     value=item[5:]
     if value.startswith(b" "):value=value[1:]
     parts.append(value)
   payload=b"\n".join(parts);event=[]
   if payload:
    message=json.loads(payload)
    assert isinstance(message,dict),"JSON-RPC SSE payload must be an object"
    if message.get("id")==expected_id:return message
  else:event.append(line.rstrip(b"\r\n"))
 raise AssertionError("bounded complete SSE response missing")
class Http:
 def __init__(self,port,token,out,label):
  self.port=port;self.token=token;self.out=out;self.label=label;self.seq=0;self.session=None;self.protocol="2025-03-26"
 def rpc(self,method,params=None,notification=False,auth=True,origin=False):
  self.seq+=1;req={"jsonrpc":"2.0","method":method}
  if not notification:req["id"]=self.seq
  if params is not None:req["params"]=params
  raw=dump(req);headers={"Content-Type":"application/json","Accept":"application/json, text/event-stream","MCP-Protocol-Version":self.protocol}
  if auth:headers["X-Hepta-Runtime-Token"]=self.token
  if origin:headers["Origin"]="http://qualification.invalid"
  if self.session:headers["Mcp-Session-Id"]=self.session
  c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=80)
  data=bytearray();message=None;status=None;ctype=None;read_error=None
  try:
   c.request("POST","/mcp",body=raw,headers=headers);response=c.getresponse()
   status=response.status;ctype=response.getheader("Content-Type","");session=response.getheader("Mcp-Session-Id")
   if session:self.session=session
   if "text/event-stream"in ctype and status==200 and not notification:
    message=read_sse(response,req["id"],data)
   else:
    data.extend(response.read(MAX_HTTP+1));assert len(data)<=MAX_HTTP
    if data and "application/json"in ctype:message=json.loads(data)
  except BaseException as error:
   read_error={"type":type(error).__name__,"message":str(error)[:160]}
   raise
  finally:
   c.close()
   d=self.out/f"{self.label}_{self.seq:03d}";put(d/"REQUEST.json",raw);put(d/"RESPONSE.raw",bytes(data))
   metadata={"method":method,"rpc_id":req.get("id"),"status":status,"content_type":ctype,"response_bytes":len(data),"response_sha256":sha(data),"authenticated_header_supplied":bool(auth),"origin_header_supplied":origin,"headers_and_tokens_retained":False,"read_error":read_error}
   put(d/"METADATA.json",dump(metadata))
  return status,message
 def initialize(self):
  status,msg=self.rpc("initialize",{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"hepta-native-owner-qualification","version":"1"}})
  assert status==200 and "result"in msg,(status,msg)
  assert self.session,"stateful HTTP MCP session header missing"
  self.protocol=msg["result"]["protocolVersion"]
  status,msg=self.rpc("notifications/initialized",notification=True);assert status in [200,202,204]
 def tool(self,name,args,want_error=False):
  status,msg=self.rpc("tools/call",{"name":name,"arguments":args})
  assert status==200 and isinstance(msg,dict),(status,msg)
  error="error"in msg or bool(msg.get("result",{}).get("isError",False))
  if want_error:
   assert error,(name,"expected refusal",msg)
   return msg
  assert not error,(name,msg)
  content=msg["result"]["content"];texts=[x["text"]for x in content if x["type"]=="text"]
  assert len(texts)==1 and len(texts[0].encode())<=262144,(name,"bounded single complete response")
  return json.loads(texts[0])
def process_identity(process,out,label,elf):
 raw=pathlib.Path(f"/proc/{process.pid}/stat").read_text();fields=raw[raw.rfind(")")+2:].split()
 put(out/(label+".PROCESS.json"),dump({"pid":process.pid,"pgrp":int(fields[2]),"start_ticks":int(fields[19]),"executable":str(elf),"purpose":"owned isolated qualification MCP server"}))
def free_port():
 s=socket.socket();s.bind(("127.0.0.1",0));port=s.getsockname()[1];s.close();return port
def launch(elf,config,token_file,out,label):
 port=free_port();argv=[str(elf),"mcp","--path",str(ROOT/"inputs"),"--runtime-config",str(config),"--bind",f"127.0.0.1:{port}","--auth-token-file",str(token_file)]
 so=(out/(label+".stdout")).open("xb");se=(out/(label+".stderr")).open("xb")
 process=subprocess.Popen(argv,cwd=str(ROOT),env={"PATH":"/usr/bin:/bin","RUST_LOG":"warn"},stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
 deadline=time.monotonic()+20
 try:
  process_identity(process,out,label,elf)
  while time.monotonic()<deadline:
   assert process.poll()is None,(label,"server exited",process.returncode)
   try:
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=1);c.request("GET","/healthz");r=c.getresponse();b=r.read(1024);c.close()
    if r.status==200 and b==b"ok\n":return process,so,se,port
   except (OSError,http.client.HTTPException):pass
   time.sleep(.05)
  raise AssertionError("server start deadline")
 except BaseException:
  stop(process,so,se);raise
def stop(process,so,se):
 if process.poll()is None:
  process.send_signal(signal.SIGTERM)
  try:process.wait(timeout=15)
  except subprocess.TimeoutExpired:
   os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)
   raise AssertionError("qualification server failed graceful shutdown")
 so.close();se.close()
 assert process.returncode==0,("server shutdown",process.returncode)
def artifact(client,summary,name,out):
 pin=summary["artifacts"][name];assert pin is not None
 total=pin["bytes"];assert 0<total<=16*1024*1024
 data=bytearray();pages=[]
 while len(data)<total:
  offset=len(data);length=min(65536,total-offset)
  r=client.tool("weight_program_read",{"receipt_id":summary["receipt_id"],"expected_terminal_sha256":summary["terminal_sha256"],"artifact":name,"expected_artifact_sha256":pin["sha256"],"offset":offset,"length":length})
  part=bytes.fromhex(r["bytes_hex"])
  assert len(part)==length and r["offset"]==offset and r["next_offset"]==offset+length
  assert r["complete_artifact_bytes"]==total and r["complete_artifact_sha256"]==pin["sha256"]
  assert r["terminal_sha256"]==summary["terminal_sha256"]and r["range_sha256"]==sha(part)
  assert r["complete_artifact_rehashed"]is True and r["new_execution"]is False
  assert r["eof"]is(offset+length==total)
  data.extend(part);pages.append({"offset":offset,"length":length,"range_sha256":sha(part)})
 assert sha(data)==pin["sha256"]
 put(out/(name+".bin"),bytes(data));put(out/(name+".PAGES.json"),dump(pages))
 return bytes(data)
def stdio_refusal(elf,config,out):
 so_path=out/"stdio.stdout";se=(out/"stdio.stderr").open("xb")
 p=subprocess.Popen([str(elf),"mcp","--path",str(ROOT/"inputs"),"--runtime-config",str(config)],cwd=str(ROOT),env={"PATH":"/usr/bin:/bin","RUST_LOG":"warn"},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=se,start_new_session=True)
 data=bytearray();buffer=bytearray();records=[]
 def send(x):
  raw=dump(x)+b"\n";records.append(x);p.stdin.write(raw);p.stdin.flush()
 def recv(expected_id):
  deadline=time.monotonic()+15
  while time.monotonic()<deadline:
   while b"\n"in buffer:
    raw,rest=buffer.split(b"\n",1);buffer[:]=rest
    if raw:
     msg=json.loads(raw)
     if msg.get("id")==expected_id:return msg
   ready,_,_=select.select([p.stdout],[],[],max(0,deadline-time.monotonic()))
   assert ready,"stdio MCP response deadline"
   b=os.read(p.stdout.fileno(),65536);assert b,"stdio MCP premature EOF"
   data.extend(b);buffer.extend(b);assert len(data)<=1024*1024
  raise AssertionError("stdio MCP response absent")
 try:
  process_identity(p,out,"stdio",elf)
  send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"hepta-stdio-authority-control","version":"1"}}})
  assert "result"in recv(1)
  send({"jsonrpc":"2.0","method":"notifications/initialized"})
  send({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"weight_program_query","arguments":{"receipt_id":"wpr1_"+"0"*64}}})
  r=recv(2);assert "error"in r or r.get("result",{}).get("isError",False)
  assert "verified runtime operator credentials"in json.dumps(r)
  p.stdin.close();p.wait(timeout=15);assert p.returncode==0
 finally:
  if p.poll()is None:
   p.send_signal(signal.SIGTERM)
   try:p.wait(timeout=10)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5)
  se.close();put(so_path,bytes(data));put(out/"stdio.REQUESTS.json",dump(records))
 return {"status":"REFUSED_WITHOUT_VERIFIED_OPERATOR","exit_code":p.returncode,"stdout_sha256":sha(data)}
def main():
 started=time.monotonic();ru=resource.getrusage(resource.RUSAGE_SELF);rc=resource.getrusage(resource.RUSAGE_CHILDREN)
 protocol=json.loads((ROOT/"PROTOCOL_FROZEN.json").read_bytes())
 assert sha(pathlib.Path(__file__).read_bytes())==protocol["driver_sha256"]
 for pin in protocol["pins"]:read_pin(pin)
 elf=pathlib.Path(protocol["elf"]["path"]);read_pin(protocol["elf"])
 out=ROOT/"execution_v1";out.mkdir(mode=0o700)
 credential_root=ROOT/"credentials";credential_root.mkdir(mode=0o700)
 # These two random strings serve only local transport authority, never world generation.
 tokens=[secrets.token_hex(32),secrets.token_hex(32)];token_paths=[]
 for i,token in enumerate(tokens):
  path=credential_root/f"operator_{i}.token";fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,"wb")as f:f.write(token.encode());f.flush();os.fsync(f.fileno())
  token_paths.append(path)
 config=ROOT/"runtime_config.json";read_pin(protocol["config"])
 cases=[];summaries=[];server=launch(elf,config,token_paths[0],out,"server_first")
 try:
  client=Http(server[3],tokens[0],out/"http","first")
  status,_=client.rpc("initialize",{},auth=False);assert status==401
  status,_=client.rpc("initialize",{},origin=True);assert status==403
  client.initialize()
  seen=[];cursor=None
  for _ in range(16):
   status,r=client.rpc("tools/list",{}if cursor is None else{"cursor":cursor});assert status==200 and "result"in r
   seen.extend(t["name"]for t in r["result"]["tools"]);cursor=r["result"].get("nextCursor")
   if not cursor:break
  assert cursor is None
  assert all(x in seen for x in ["weight_program_execute","weight_program_query","weight_program_read"])
  first=protocol["cases"][0];args={"path":first["request"]["path"],"expected_sha256":first["request"]["sha256"],"request_id":first["request_id"]}
  bad=dict(args,expected_sha256="0"*64,request_id="bad-input-digest-v1")
  client.tool("weight_program_execute",bad,True)
  client.tool("weight_program_execute",dict(args,path=protocol["outside"]["path"],expected_sha256=protocol["outside"]["sha256"],request_id="outside-root-v1"),True)
  client.tool("weight_program_execute",dict(args,unexpected_parameter=True),True)
  client.tool("weight_program_query",{"receipt_id":"wpr1_"+"0"*64},True)
  store=ROOT/"runtime_state/weight-program-receipts-v1"
  assert not store.exists()or list(store.iterdir())==[],"pre-admission controls created an intent"
  for case in protocol["cases"]:
   arg={"path":case["request"]["path"],"expected_sha256":case["request"]["sha256"],"request_id":case["request_id"]}
   summary=client.tool("weight_program_execute",arg);summaries.append(summary)
   expect=expected(case);status="ACCEPTED_ON_SUPPLIED_EVIDENCE"if expect["accepted"]else"REJECTED_AND_RESTORED"
   assert summary["status"]==status and summary["durable_receipt"]is True and summary["reused"]is False
   assert summary["production_eligible"]is False and summary["live_checkpoint_modified"]is False
   assert summary["scientific_source_verified"]is False and summary["holdout_verified"]is False
   assert summary["automatic_reexecution"]is False
   assert summary["summary"]["family"]==expect["family"]
   assert expect["family"]=="hepta_neuron_f64_charge_column_and_head"
   assert expect["head_budget_pass"]is True and expect["structure_budget_pass"]is True
   assert expect["noneditable_complete_model_semantics_preserved"]is True
   assert expect["gate"]["full_network_forward_verified_here"]is True
   assert expect["gate"]["hidden_origin_external"]is False
   assert expect["gate"]["feature_origin_verified_here"]is False
   assert expect["accepted"]is case["expected_accept"]
   q=client.tool("weight_program_query",{"receipt_id":summary["receipt_id"]})
   assert q==dict(summary,reused=True)
   detail=out/"artifacts"/case["name"]
   report=json.loads(artifact(client,summary,"report",detail))
   assert report["ok"]is True and report["post_read_guard_applied"]is True
   assert report["operation_report"]==expect
   final=artifact(client,summary,"final_checkpoint",detail)
   assert final==bytes.fromhex(expect["final_checkpoint_hex"])and sha(final)==expect["final_sha256"]
   if not expect["accepted"]:
    req=json.loads(read_pin(case["request"]));assert final==bytes.fromhex(req["parent"]["bytes_hex"])
   client.tool("weight_program_read",{"receipt_id":summary["receipt_id"],"expected_terminal_sha256":"0"*64,"artifact":"report","expected_artifact_sha256":summary["artifacts"]["report"]["sha256"],"offset":0,"length":1},True)
   client.tool("weight_program_read",{"receipt_id":summary["receipt_id"],"expected_terminal_sha256":summary["terminal_sha256"],"artifact":"report","expected_artifact_sha256":"0"*64,"offset":0,"length":1},True)
   client.tool("weight_program_read",{"receipt_id":summary["receipt_id"],"expected_terminal_sha256":summary["terminal_sha256"],"artifact":"report","expected_artifact_sha256":summary["artifacts"]["report"]["sha256"],"offset":0,"length":65537},True)
   client.tool("weight_program_read",{"receipt_id":summary["receipt_id"],"expected_terminal_sha256":summary["terminal_sha256"],"artifact":"report","expected_artifact_sha256":summary["artifacts"]["report"]["sha256"],"offset":summary["artifacts"]["report"]["bytes"],"length":1},True)
   source=pathlib.Path(case["request"]["path"]);source.rename(source.with_suffix(".captured-original"))
   repeated=client.tool("weight_program_execute",arg);assert repeated==dict(summary,reused=True)
   client.tool("weight_program_execute",dict(arg,expected_sha256="0"*64),True)
   cases.append({"name":case["name"],"status":status,"receipt_id":summary["receipt_id"],"terminal_sha256":summary["terminal_sha256"],"final_sha256":sha(final),"complete_native_report_equal_qualified_core":True,"reconcile_after_source_removed":True})
  malformed=protocol["malformed"]
  rejected=client.tool("weight_program_execute",{"path":malformed["path"],"expected_sha256":malformed["sha256"],"request_id":"invalid-kernel-input-v1"})
  assert rejected["status"]=="KERNEL_REJECTED"and rejected["durable_receipt"]is True and rejected["artifacts"]["final_checkpoint"]is None
  again=client.tool("weight_program_execute",{"path":malformed["path"],"expected_sha256":malformed["sha256"],"request_id":"invalid-kernel-input-v1"})
  assert again==dict(rejected,reused=True)
  assert len(list(store.iterdir()))==len(protocol["cases"])+1
 finally:stop(*server[:3])
 # Same token and exact config retain the original authority across a clean restart.
 server=launch(elf,config,token_paths[0],out,"server_restart")
 try:
  client=Http(server[3],tokens[0],out/"http","restart");client.initialize()
  for case,summary in zip(protocol["cases"],summaries,strict=True):
   q=client.tool("weight_program_query",{"receipt_id":summary["receipt_id"]});assert q==dict(summary,reused=True)
   q=client.tool("weight_program_execute",{"path":case["request"]["path"],"expected_sha256":case["request"]["sha256"],"request_id":case["request_id"]});assert q==dict(summary,reused=True)
 finally:stop(*server[:3])
 # A different valid operator token cannot query the first owner's original receipt.
 server=launch(elf,config,token_paths[1],out,"server_other_owner")
 try:
  client=Http(server[3],tokens[1],out/"http","other_owner");client.initialize()
  client.tool("weight_program_query",{"receipt_id":summaries[0]["receipt_id"]},True)
 finally:stop(*server[:3])
 stdio=stdio_refusal(elf,config,out)
 read_pin(protocol["elf"]);read_pin(protocol["config"])
 for case in protocol["cases"]:
  path=pathlib.Path(case["request"]["path"]).with_suffix(".captured-original");b=path.read_bytes()
  assert sha(b)==case["request"]["sha256"]and len(b)==case["request"]["bytes"]
 # Enforce the evidence claim against actual token bytes; private credentials are excluded.
 token_bytes=[x.encode() for x in tokens]
 for path in ROOT.rglob("*"):
  if path.is_file() and "credentials" not in path.relative_to(ROOT).parts:
   payload=path.read_bytes()
   assert not any(token in payload for token in token_bytes),"private authority bytes escaped credentials directory"
 u=resource.getrusage(resource.RUSAGE_SELF);c=resource.getrusage(resource.RUSAGE_CHILDREN)
 result={"schema":"hepta-runtime-authenticated-native-full-network-mcp-qualification-v1","status":"PASS",
  "protocol_sha256":sha((ROOT/"PROTOCOL_FROZEN.json").read_bytes()),"cases":cases,
  "actual_loopback_http_mcp":True,"new_private_operator_authority":True,"same_operator_restart_receipts_identical":True,
  "foreign_authenticated_owner_refused":True,"missing_token_refused":True,"origin_header_refused":True,"stdio_control":stdio,
  "full_report_and_final_checkpoint_recovered_through_bounded_pages":True,"pre_admission_controls_no_intent":True,
  "invalid_kernel_input_durable_rejection":True,"terminal_receipts":len(cases)+1,
  "native_model_calls":len(cases),"native_kernel_admission_rejection_calls":1,
  "native_model_calls_count_scope":"fixed source dispatch branches; repeated identities return immutable original terminal",
  "f32_linear_forwards":0,"f64_head_rows":protocol["calls"]["f64_head_rows"],"exact_policy_evaluations":protocol["calls"]["exact_policy_DPs"],"hidden_forwards":protocol["calls"]["hidden_forwards"],"gradient_steps":0,"new_worlds":0,
  "structure_and_head_costs_reported_separately":True,"complete_original_json_protected_except244":True,
  "acceptance_and_flat_root_full_original_byte_restore":True,"all_state_safety_claim":False,
  "feature_semantics_verified_by_native_worker":False,
  "new_randomness":"two local authentication tokens only; no scientific entropy",
  "live_checkpoint_modified":False,"production_activation":False,"holdout_verified":False,"scientific_source_verified_by_mcp":False,
  "cancel_scope":"retained lease and blocking commit checked separately by source and unit race controls; no actual mid-kernel crash induced",
  "main_wall_seconds":time.monotonic()-started,"main_cpu_seconds":u.ru_utime+u.ru_stime-ru.ru_utime-ru.ru_stime+c.ru_utime+c.ru_stime-rc.ru_utime-rc.ru_stime,
  "cost_scope":"main excludes Python import/startup; enclosing original owner includes complete child tree",
  "credentials_excluded_from_evidence":True,
  "external_effect_owner_transfer_fence_configured":False,
  "effect_fence_scope":"existing Runtime permits isolated local execution when no administrator migration fence is configured; enabled-fence behavior remains the existing Runtime contract"}
 put(out/"RESULT.json",json.dumps(result,sort_keys=True,indent=2).encode());print(json.dumps(result),flush=True)
if __name__=="__main__":
 def interrupted(signum,frame):raise TimeoutError("Original qualification owner requested termination; no automatic replay")
 signal.signal(signal.SIGTERM,interrupted)
 try:main()
 except BaseException as e:
  failure={"status":"FAILED_OR_INCOMPLETE","error":repr(e),"automatic_rerun":False}
  try:put(ROOT/"FAILURE.json",dump(failure))
  except BaseException:pass
  print(json.dumps(failure),flush=True);raise
