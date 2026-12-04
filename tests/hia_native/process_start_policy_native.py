#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the complete original validation order and exact diagnostics in native HIA."""
from pathlib import Path
import argparse,contextlib,copy,ctypes,hashlib,itertools,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_public_params_native import cases as typed_cases
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def compact(value):return json.dumps(value,ensure_ascii=False,separators=(",",":"))
def fixture():
 return {"hosts":{"configured":{"ssh_target":"configured-target","platform":"linux","execution_mode":"operator","remote_state_dir":"/remote-state","allow_execute":True}}}
def base():return {"host":"configured","executable":"/bin/true","idempotency_key":"stable-key"}
def cases():
 rows=[]
 def add(name,params,config=None,mode=1):
  rows.append((name,{"params":params if isinstance(params,str) else compact(params),"config":config or fixture(),"mode":mode}))
 def host(name,changes,params=None,mode=1):
  cfg=fixture();cfg["hosts"]["configured"].update(changes);add(name,params or base(),cfg,mode)
 for method,name,text in typed_cases():
  if method!=1:continue
  try:json.loads(text)
  except Exception:continue
  add("retained-type-"+name,text)
 add("ordinary-valid",base())
 for missing in [None,"", " ", "\t\r\n", "\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000","x"*256,"x"*257,"中"*85,"中"*86,"\u200b","\ufeff","\0"," x "]:
  add("mandatory-key-"+repr(missing),{**base(),"idempotency_key":missing,"executable":"bad"})
 for value in [""," ","\t","\0","/bin/true\0","relative","../bin/x","/../x","/a/../x","/a//../x","/a/.../x","/a/./x","//a///x/","/","/a\n/x","/中/🙂","/trailing/"]:
  add("executable-"+repr(value),{**base(),"executable":value})
 for mode in ["operator","isolated"]:
  for allow in [False,True]:
   for exe in ["/bin/true","/bin/sh","/usr/bin/python3","/usr/bin/systemctl","/usr/bin/custom","/bin/sudo/"]:
    for denied,permitted in [([],[]),(["sh"],[]),([exe],[]),([],["sh"]),([],[exe]),([exe],[exe])]:
     host("execution-lists-"+compact([mode,allow,exe,denied,permitted]),
      {"execution_mode":mode,"allow_execute":allow,"denied_executables":denied,"allowed_dangerous_executables":permitted},{**base(),"executable":exe})
 for name in ["missing","Configured","configured "]:
  add("host-unknown-"+name,{**base(),"host":name})
  add("key-before-host-"+name,{**base(),"host":name,"idempotency_key":""})
 for field in ["executable","cwd"]:
  for value in ["/secret/child","/x/secret","/xsecret","/safe","/中/🙂","/line\n"]:
   for prefixes,substrings in [(["/secret"],[]),([""],["secret"]),(["/中"],["🙂"]),(["line\n"],[])]:
    host("protected-"+compact([field,value,prefixes,substrings]),
     {"protected_path_prefixes":prefixes,"protected_argument_substrings":substrings},{**base(),field:value})
 for cwd in [None,"", "relative","/","/tmp","/tmp/","/tmp//x","/tmp/./x","/tmp/../x","/tmpx","/root","/中","/中/x","/tmp\n","/tmp\0"]:
  for roots in [[],["/tmp"],["/tmp/"],["/tmp///"],["/"],[""],["/中"],["/tmp","/root"]]:
   host("cwd-"+compact([cwd,roots]),{"allowed_cwd_prefixes":roots},{**base(),"cwd":cwd})
 for values in [[],[""],["a"]*256,["a"]*257,["\0"]+["a"]*256,["secret"]+["a"]*256,["a"]*256+["\0"],["e\u0301","🙂","\u0085"]]:
  for protected in [[],["secret"],["\u0301"]]:
   host("args-"+compact([values[:3],len(values),protected]),{"protected_argument_substrings":protected},{**base(),"args":values})
 env_names=["","1x","_","_1","a.b","A-B","a b","中","é","🙂","PATH","LD_PRELOAD","DYLD_LIBRARY_PATH","SSH_ASKPASS"]
 for mode in ["operator","isolated"]:
  for key in env_names:
   for value in ["safe","\0","protected","safe\n"]:
    host("env-"+compact([mode,key,value]),{"execution_mode":mode,"protected_argument_substrings":["protected"]},{**base(),"env":{key:value}})
 for n in [128,129]:
  env={"N"+str(i):"v" for i in range(n)}
  add("env-count-"+str(n),{**base(),"env":env})
  for key,value in [("0BAD","v"),("ABAD","\0"),("LD_PRELOAD","v")]:
   host("env-order-"+compact([n,key,value]),{"execution_mode":"isolated"},{**base(),"env":{**env,key:value}})
 for field,values in [("stdin",[None,"","x"*1048576,"x"*1048577,"中"*349525,"中"*349526]),
                     ("timeout_seconds",[None,0,1,604800,604801,(1<<64)-1]),
                     ("nice",[None,0,19,20,255]),
                     ("cpu_quota_percent",[None,0,1,1000,1001,65535]),
                     ("memory_max_bytes",[None,0,16777215,16777216,(1<<64)-1])]:
  for value in values:
   add("limit-"+field+"-"+str(len(value) if isinstance(value,str) else value),{**base(),field:value})
 for platform,cpu,memory in itertools.product(["linux","macos"],[None,0,1,1000],[None,0,16777216,(1<<64)-1]):
  host("new-resources-"+compact([platform,cpu,memory]),{"platform":platform},{**base(),"cpu_quota_percent":cpu,"memory_max_bytes":memory},2)
 for field in ["executable","cwd"]:
  value="/"+("中"*1400000)
  add("wide-error-"+field,{**base(),field:value,"host":"configured"},fixture())
 host("wide-protected-diagnostic",{"protected_path_prefixes":["中"*1000000]},{**base(),"executable":"/"+("中"*1000000)+"/tail"})
 add("raw-duplicate-order",'{"idempotency_key":"x","host":false,"host":"configured","executable":"relative","executable":"/bin/true","env":{"z":"old","a":"A","z":"Z"}}')
 add("raw-escaped-path",'{"host":"configured","executable":"\\/bin\\/true","idempotency_key":"\\u200b","cwd":"\\u002ftmp\\u002f..\\u002fx"}')
 return rows
def frame(mode,raw):return struct.pack("<8s7Q",b"HPRXQ001",1,len(raw),mode,0,0,0,0)+raw
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("manifest","oracle","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();rows=cases()
 wire="".join(compact(req)+"\n" for _,req in rows).encode()
 run_original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,timeout=180)
 (a.output/"oracle.stdout").write_bytes(run_original.stdout);(a.output/"oracle.stderr").write_bytes(run_original.stderr)
 assert run_original.returncode==0,(run_original.returncode,run_original.stderr[-4000:])
 expected=[json.loads(x) for x in run_original.stdout.splitlines()];assert len(expected)==len(rows)
 failures=[];results=[];controls=[];valid=None;bad=None
 with NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes())) as module:
  with module.session(output_capacity=8<<20,workspace_capacity=32<<20) as session:
   for i,((name,request),want) in enumerate(zip(rows,expected,strict=True)):
    if "upstream_value_error" in want:
     results.append({"name":name,"status":"UPSTREAM_VALUE_DOMAIN","error":want["upstream_value_error"]});continue
    if "typed_error" in want:
     results.append({"name":name,"status":"RETAINED_TYPED_DOMAIN","error":want["typed_error"]});continue
    raw=frame(request["mode"],want["policy_input"].encode())
    try:
     header=session(raw);assert len(header)==128 and header[:8]==b"HPRXR001"
     words=struct.unpack("<16Q",header)
     if want["result"]=={"Ok":None}:
      assert words[1]==0 and words[2]==0 and words[4]==0,words
      valid=raw
     else:
      error=want["result"]["Err"].encode();actual=ctypes.string_at(ctypes.addressof(session._output)+128,words[2])
      assert words[1]==1 and actual==error,(words,actual[:500],error[:500])
      if len(error)<1000:bad=(raw,error)
     results.append({"name":name,"status":"PASS","business_code":words[4],"payload_bytes":words[2]})
    except Exception as error:
     failures.append({"name":name,"error":repr(error)})
     q=a.output/("failure-"+str(i));q.mkdir();(q/"request.bin").write_bytes(raw);(q/"expected.json").write_text(compact(want))
     print("FAIL",i,name,repr(error)[:900],flush=True)
  assert valid is not None and bad is not None
  for cap in [0,1,64,127,128,128+len(bad[1])-1,128+len(bad[1]),128+len(bad[1])+17]:
   code,out,work=module.invoke_raw(bad[0],output_capacity=cap,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   if cap<128:
    assert code==0xfffffffe and out==bytes([0xC7])*cap and work==bytes([0xD1])*(1<<20)
   elif cap<128+len(bad[1]):
    h=struct.unpack("<16Q",out[:128]);assert code==128 and h[1]==3 and h[3]==128+len(bad[1]) and out[128:]==bytes([0xC7])*(cap-128)
   else:
    h=struct.unpack("<16Q",out[:128]);assert code==128 and h[1]==1 and out[128:128+len(bad[1])]==bad[1] and out[128+len(bad[1]):]==bytes([0xC7])*(cap-128-len(bad[1]))
   controls.append({"kind":"output","capacity":cap,"code":code})
  for cap in [0,1,65535,65536]:
   code,out,work=module.invoke_raw(valid,output_capacity=128,workspace_capacity=cap,output_fill=0xC7,workspace_fill=0xD1)
   h=struct.unpack("<16Q",out);assert code==128 and h[1]==2 and h[3]>cap and work==bytes([0xD1])*cap
   controls.append({"kind":"workspace-growth","capacity":cap,"required":h[3]})
  invalid=[valid[:i] for i in range(64)]
  for at,value in [(0,0),(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,3),(32,1),(40,1),(48,1),(56,1)]:
   raw=bytearray(valid);struct.pack_into("<Q",raw,at,value);invalid.append(bytes(raw))
  invalid+=[valid+b"\0",valid[:-1]]
  for index,raw in enumerate(invalid):
   code,out,work=module.invoke_raw(raw,output_capacity=128,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   assert code==0xffffffff and out==bytes([0xC7])*128 and work==bytes([0xD1])*(1<<20)
   controls.append({"kind":"invalid-complete-buffer","index":index})
 report={"schema":"hepta.runtime.process-start-policy.native.v1","status":"PASS" if not failures else "FAIL","cases":results,"failures":failures,"controls":controls,
 "oracle_sha256":SHA(a.oracle.read_bytes()),"manifest_sha256":SHA(a.manifest.read_bytes()),"elapsed_seconds":time.monotonic()-started,
 "complete_original_validation_order":True,"separate_post_lookup_new_resource_gate":True,"public_process_business_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(compact({"status":report["status"],"cases":len(rows),"native":sum(r["status"]=="PASS" for r in results),"typed_retained":sum(r["status"]=="RETAINED_TYPED_DOMAIN" for r in results),"controls":len(controls),"failures":len(failures),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
 assert not failures
if __name__=="__main__":main()
