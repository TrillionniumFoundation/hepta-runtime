#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete Process reuse status with untouched f398 projection functions.

Only the mechanical dispatch is observed in Python. JSON, canonical equality,
terminal classification, witness admission, owner binding and lifecycle policy
all run their normally compiled HIA images. This is a component qualification.
"""
from pathlib import Path
import argparse,copy,ctypes,fcntl,hashlib,itertools,json,mmap,os,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
def compact(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def unavailable(job):return dict(job_id=job,state="status_unavailable",outcome="unknown",status_authoritative=False,automatic_retry=False)
class NativeStatus:
 def __init__(self,build,hepta,controller):
  sys.path.insert(0,str(hepta))
  from hepta.hia_json_preflight_native import NativeHiaJsonImage
  self.receipt=json.loads((build/"build.receipt.json").read_bytes());self.modules={}
  for name in ["status","json","canonical","terminal"]:
   row=self.receipt["members"][name];raw=Path(row["image"]).read_bytes();assert SHA(raw)==row["image_pin"]["sha256"]
   assert SHA(Path(row["source"]).read_bytes())==row["source_pin"]["sha256"]
   self.modules[name]=NativeHiaJsonImage(raw,SHA(raw))
  raw=(controller/"hia-worker-prepare").read_bytes();manifest=json.loads((controller/"hia-controller.json").read_bytes())
  assert SHA(raw)==manifest["files"]["hia-worker-prepare"]
  self.worker=os.memfd_create("original-process-status-worker",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
  at=0
  while at<len(raw):at+=os.write(self.worker,raw[at:])
  os.fchmod(self.worker,0o500);fcntl.fcntl(self.worker,fcntl.F_ADD_SEALS,15)
  self.state=mmap.mmap(-1,(1<<30)+64);self.guard=bytes(range(32));self.state[:32]=self.guard;self.state[-32:]=self.guard
  self.address=ctypes.addressof(ctypes.c_ubyte.from_buffer(self.state))+32
  self.plan=ctypes.create_string_buffer(self.guard+b"\xc7"*4096+self.guard,4160)
  self.empty=ctypes.create_string_buffer(self.guard*2,64);self.child_calls=0;self.native_calls=0
 def put(self,at,value):struct.pack_into("<Q",self.state,32+at,value&((1<<64)-1))
 def get(self,at):return struct.unpack_from("<Q",self.state,32+at)[0]
 def write(self,at,raw):self.state[32+at:32+at+len(raw)]=raw
 def read(self,at,size):return self.state[32+at:32+at+size]
 def call(self,name,source,size,out,cap,work,space):
  self.native_calls+=1
  return int(self.modules[name]._entry(source,size,out,cap,work,space))
 def invoke(self,value,job):
  self.write(0,bytes(131072))
  raw=compact(value);assert len(raw)<=8388608
  self.write(50331648,raw);self.put(624,len(raw));self.put(16,9)
  self.write(100000,job.encode());self.put(33360,100000);self.put(33368,len(job.encode()))
  trace=[]
  for turn in range(100):
   code=self.call("status",ctypes.byref(self.empty,32),0,ctypes.byref(self.plan,32),4096,self.address,1<<30)
   trace.append([self.get(0),code,self.get(16)])
   assert self.plan.raw[:32]==self.guard and self.plan.raw[-32:]==self.guard
   assert self.state[:32]==self.guard and self.state[-32:]==self.guard
   if code in (4,5,7):
    fields=struct.unpack_from("<6Q",self.plan.raw,32)
    for at,size in zip(fields[::2],fields[1::2]):assert at<(1<<30) and at+size<=1<<30
    a,b,c,d,e,f=fields
    result=self.call({4:"json",5:"terminal",7:"canonical"}[code],self.address+a,b,self.address+c,d,self.address+e,f)
    self.put(8,result)
   elif code==6 and self.get(16)==4:
    module,phase,role,size,cap,errcap,timeout,directory=[self.get(at) for at in range(512,576,8)]
    assert module==9 and role==1 and errcap==0 and timeout==5000000000 and directory==(1<<64)-1
    packet=self.read(33554432,size)
    run=subprocess.run(["/proc/self/fd/"+str(self.worker)],input=packet,pass_fds=(self.worker,),capture_output=True,timeout=5)
    self.child_calls+=1
    assert len(run.stdout)<=cap and not run.stderr,(run.returncode,run.stdout,run.stderr)
    self.write(50331648,run.stdout);self.put(600,0);self.put(608,run.returncode);self.put(624,len(run.stdout));self.put(632,len(run.stderr))
    self.put(16,module);self.put(0,phase);self.put(8,0)
   elif code==6 and self.get(16)==8:
    assert self.get(1600)==5 and self.get(1608)==901 and self.get(1616)==2
    at,size=self.get(35104),self.get(35112)
    assert at==318767104 and size<=16777216
    out=self.read(at,size)
    return json.loads(out),trace
   else:raise AssertionError(("unexpected native action",code,trace,self.plan.raw[32:96].hex()))
  raise AssertionError(("native status did not terminate",trace))
 def close(self):os.close(self.worker);self.state.close()
def cases(record,actual):
 job=record["id"];rows=[]
 def add(name,value):rows.append((name,copy.deepcopy(value)))
 for value in [None,False,True,0,-1,1.0,"中",[],[{"a":1}],{},{"z":{"float":1.0,"negative_zero":-0.0,"unicode":"中🙂\n"}}]:
  add("opaque-"+str(len(rows)),value)
 for state,confirmed in itertools.product(["running","activating","finalizing","completed_unknown","succeeded","failed","timed_out","cancelled","effect_unknown","unknown","中"*40,None,0],["absent",False,True,None,0,"false"]):
  value={"job_id":job,"state":state,"extra":{"escaped":"\u0000🙂","array":[1,2.0,-0.0]}}
  if confirmed!="absent":value["terminal_publication_confirmed"]=confirmed
  add("plain-state-"+str(len(rows)),value)
 files={v["path"]:v for v in actual[job]["files"]}
 receipt=json.loads(files["exit.json"]["text"]);raw=files["exit.json"]["text"].encode()
 assert SHA(raw)==files["exit.json"]["sha256"] and receipt["job_id"]==job
 nonce=receipt["launch_nonce"]
 def witnessed(value,encoded=None):
  raw=compact(value) if encoded is None else encoded
  return {"job_id":job,"_hia_terminal":{"confirmed":False,"receipt":value,"witness":{
   "protocol":[1,1,1],"job":job,"request_nonce":nonce,"nonce":nonce,"digest":SHA(raw),"raw":raw.hex()}}}
 add("actual-complete-terminal-receipt",witnessed(receipt,raw))
 for key in ["exit_code","timed_out","cancelled","output_complete","output_durable","terminal_publication_protocol","log_synced","log_eof","log_errors","log_truncated"]:
  for replacement in [None,False,True,-1,0,1,2,1.0,"0",[],{},{"stdout":True,"stderr":True}]:
   value=copy.deepcopy(receipt);value[key]=replacement;add("receipt-field-"+key+"-"+str(len(rows)),witnessed(value))
  value=copy.deepcopy(receipt);value.pop(key,None);add("receipt-missing-"+key,witnessed(value))
 for key in ["state","job_id","automatic_retry","terminal_publication_confirmed","unknown"]:
  value=copy.deepcopy(receipt);value[key]={"number":1.0,"unicode":"中🙂","list":[0,False,None]}
  add("receipt-retain-or-overwrite-"+key,witnessed(value))
 for bits in itertools.product(range(2),repeat=6):
  value={"job_id":job,"_hia_terminal":{"confirmed":False,"receipt":{"unknown":"kept","state":"ignored"},"facts":list(bits)}}
  add("legacy-facts-"+"".join(map(str,bits)),value)
 for index in range(6):
  for replacement in [-1,2,1.0,None,True,{},[],"1"]:
   facts=[0]*6;facts[index]=replacement
   add("legacy-malformed-"+str(len(rows)),{"job_id":job,"_hia_terminal":{"confirmed":False,"receipt":{},"facts":facts}})
 base=witnessed(receipt,raw)
 for key in ["protocol","job","request_nonce","nonce","digest","raw"]:
  for replacement in [None,False,0,[],{},[1,1],[1,1,4],[-1,1,1],[1.0,1,1],"","bad", "a"*129]:
   value=copy.deepcopy(base);value["_hia_terminal"]["witness"][key]=replacement;add("witness-"+key+"-"+str(len(rows)),value)
  value=copy.deepcopy(base);del value["_hia_terminal"]["witness"][key];add("witness-missing-"+key,value)
 for protocols in itertools.product(range(4),repeat=3):
  value=copy.deepcopy(base);value["_hia_terminal"]["witness"]["protocol"]=list(protocols);add("witness-protocol-"+str(protocols),value)
 for key in ["confirmed","receipt","witness"]:
  for replacement in [None,True,False,0,"x",[],{}]:
   value=copy.deepcopy(base);value["_hia_terminal"][key]=replacement;add("terminal-shape-"+str(len(rows)),value)
 for mutate in ["outer-extra","inner-extra","wrong-job","raw-mismatch","uppercase-hex","trailing-raw","nested-lifecycle"]:
  value=copy.deepcopy(base)
  if mutate=="outer-extra":value["extra"]=True
  elif mutate=="inner-extra":value["_hia_terminal"]["extra"]=True
  elif mutate=="wrong-job":value["job_id"]="other-job"
  elif mutate=="raw-mismatch":value["_hia_terminal"]["receipt"]["exit_code"]=1
  elif mutate=="uppercase-hex":value["_hia_terminal"]["witness"]["raw"]=raw.hex().upper()
  elif mutate=="trailing-raw":value["_hia_terminal"]["witness"]["raw"]=(raw+b"x").hex()
  else:
   v=copy.deepcopy(receipt);v["_hia_lifecycle"]={};value=witnessed(v)
  add(mutate,value)
 # Complete original owner-test identity from test_hia_worker_prepare.py.
 invocation="abc0"*8;owner={"starter_uid":1000,"effective_uid":1000,"starter_pid":2000,"observed_uid":1000,
 "request_job":job,"starter_job":job,"request_nonce":nonce,"starter_nonce":nonce,
 "expected_kind":"proc_start_ticks","starter_kind":"proc_start_ticks","starter_identity":"boot:123",
 "observed_kind":"proc_start_ticks","observed_identity":"boot:123","starter_invocation":invocation,"request_witness":False}
 props={"InvocationID":invocation,"Description":"Hepta Runtime job "+job+" "+nonce,"LoadState":"loaded","ActiveState":"active","SubState":"running","ExecMainCode":"1","ExecMainStatus":"0","extra":{"full":"kept"}}
 lifecycle={"job_id":job,"_hia_lifecycle":{"observations":owner,"systemd":props}}
 for load,active,sub,witness in itertools.product(["loaded","not-found","error"],["active","inactive","failed","activating","deactivating","unknown",""],["running","exited","dead","start",""],[False,True]):
  value=copy.deepcopy(lifecycle);p=value["_hia_lifecycle"]["systemd"];p.update(LoadState=load,ActiveState=active,SubState=sub)
  value["_hia_lifecycle"]["observations"]["request_witness"]=witness;add("lifecycle-grid-"+str(len(rows)),value)
 for key in owner:
  for replacement in [None,False,0,1,-1,1001,1.0,"", "other","中"*86,[],{}]:
   value=copy.deepcopy(lifecycle);value["_hia_lifecycle"]["observations"][key]=replacement;add("owner-"+key+"-"+str(len(rows)),value)
 for key in props:
  for replacement in [None,True,0,[],{}, "","中"*86,"x"*129,"x"*257]:
   value=copy.deepcopy(lifecycle);value["_hia_lifecycle"]["systemd"][key]=replacement;add("systemd-"+key+"-"+str(len(rows)),value)
 for code in ["0","+0","-0","000"," \t+0\n","\u2003-000\u3000","-1","+1","9223372036854775807","9223372036854775808","-9223372036854775808","-9223372036854775809","\u0085+1\u00a0","0 "*8,"", "+","1e0","1.0", "中"]:
  value=copy.deepcopy(lifecycle);p=value["_hia_lifecycle"]["systemd"];p.update(ActiveState="inactive",SubState="dead",ExecMainStatus=code);add("signed-exit-"+repr(code),value)
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["build","hepta","controller","oracle","prior","actual","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 prior=json.loads((a.prior/"report.json").read_bytes());record=prior["native"]["response"]["job"]
 actual=json.loads(a.actual.read_bytes());corpus=cases(record,actual)
 expected=[]
 payload=b"".join(compact({"record":record,"value":value})+b"\n" for _,value in corpus)
 oracle=subprocess.run([str(a.oracle),str(a.controller)],input=payload,capture_output=True,timeout=240)
 (a.output/"original.stdout").write_bytes(oracle.stdout);(a.output/"original.stderr").write_bytes(oracle.stderr)
 assert oracle.returncode==0 and not oracle.stderr,(oracle.returncode,oracle.stderr[-4000:])
 expected=[json.loads(line) for line in oracle.stdout.splitlines()];assert len(expected)==len(corpus)
 native=NativeStatus(a.build,a.hepta,a.controller);mismatches=[];states={};calls=[]
 try:
  with (a.output/"cases.jsonl").open("w") as output:
   for (name,value),want in zip(corpus,expected,strict=True):
    observed,trace=native.invoke(value,record["id"])
    wanted=want["value"] if want["ok"] else unavailable(record["id"])
    row={"case":name,"input":value,"original":want,"native":observed,"trace":trace,"equal":observed==wanted}
    output.write(json.dumps(row,ensure_ascii=False,separators=(",",":"))+"\n")
    if observed!=wanted:mismatches.append(row)
    if isinstance(wanted,dict):states[str(wanted.get("state"))]=states.get(str(wanted.get("state")),0)+1
  report={"schema":"hepta.runtime.process-status-complete-original.v1","status":"PASS" if not mismatches else "FAIL",
   "cases":len(corpus),"mismatches":len(mismatches),"states":states,"native_calls":native.native_calls,"actual_sealed_helper_calls":native.child_calls,
   "oracle_sha256":SHA(a.oracle.read_bytes()),"controller_manifest_sha256":SHA((a.controller/"hia-controller.json").read_bytes()),
   "normal_build_receipt_sha256":SHA((a.build/"build.receipt.json").read_bytes()),"actual_target_receipts_sha256":SHA(a.actual.read_bytes()),
   "whole_object_equality":True,"public_process_business_qualified":False,"elapsed_seconds":time.monotonic()-started}
  (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
  (a.output/"mismatches.json").write_text(json.dumps(mismatches,ensure_ascii=False,indent=2)+"\n")
  print(json.dumps(report),flush=True)
  assert not mismatches,[(r["case"],r["original"],r["native"]) for r in mismatches[:5]]
 finally:native.close()
if __name__=="__main__":main()
