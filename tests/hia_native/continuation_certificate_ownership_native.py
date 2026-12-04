#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual two owned workers, complete SDK busy results and typed-error precedence."""
import argparse,contextlib,copy,ctypes,json,os,pathlib,signal,struct,subprocess,sys,time
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","build","port","worker","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.runtime/"scripts"));sys.path.insert(0,str(a.runtime/"tests/hia_native"))
 from hia_native_loader import NativeModule
 import continuation_certificate_public_native as h
 import continuation_certificate_params_native as fixture
 history=h.load_module(a.runtime/"runtime_support/bellman_port/recipe/port_transport.py","certificate_retained_journal")
 worker=json.loads((a.worker/"component.json").read_bytes())
 base=fixture.fixture();heavy=copy.deepcopy(base);heavy["rows"]=[copy.deepcopy(base["rows"][0]) for _ in range(4000)]
 for i,row in enumerate(heavy["rows"]):row["source_row"]=i
 bad=copy.deepcopy(base);bad["rows"][0]["target_action"]=None
 tests=[(name,fixture.compact(obj),modern) for name,obj in (("typed-before-full-pool",bad),("full-pool-capacity",base)) for modern in (False,True)]
 data=b"".join(json.dumps({"mode":"public_busy_handler","text":raw,"modern":modern},separators=(",",":")).encode()+b"\n" for _,raw,modern in tests)
 original=subprocess.run([str(a.oracle)],input=data,capture_output=True,check=True,timeout=180);assert not original.stderr
 wants=[json.loads(x) for x in original.stdout.splitlines()];assert len(wants)==len(tests)
 (a.output/"original-inputs.jsonl").write_bytes(data);(a.output/"original-results.jsonl").write_bytes(original.stdout)
 checks=[];stopped=set()
 with contextlib.ExitStack() as stack:
  mods=[]
  for name in ("certificate-public-gateway-v3","certificate-public-params-callable-v1","certificate-public-diagnostic-callable-v1","certificate-public-value-v1"):
   path=a.build/"modules"/name/"manifest.json";mods.append(stack.enter_context(NativeModule(path,manifest_sha256=h.sha(path.read_bytes()))))
  pure=[h.Pure(m) for m in mods[1:3]];value=h.Pure(mods[3],True);bridge=h.Bridge(a.runtime,a.port,a.output/"bridge")
  def canonical(raw):
   if isinstance(raw,str):raw=raw.encode()
   _,got=value.run(b"HJSMS002"+struct.pack("<2Q",1,len(raw))+raw);assert h.q(got,8)==0
   return got[32:]
  def stop_after_clock(req):
   d=h.words(req.engine["table"].bytes(64,101*64));state=ctypes.string_at(d[1],32768)
   assert h.q(state,8)==1;job=h.q(state,56);assert job>0
   end=time.monotonic()+10;pid=None;clock=False
   while time.monotonic()<end:
    for _,magic,row in history.journal_records(bridge.folder/"journal.bin"):
     if magic==b"HBWPROC1" and h.q(row,24)==job and h.q(row,40)==1:pid=h.q(row,32)
     if magic==b"HBCLOCK1" and h.q(row,16)==job:clock=True
     assert not (magic==b"HBWPL001" and h.q(row,24)==5 and h.q(row,48)==job),("completed before stop",job)
    if pid and clock:break
    time.sleep(.001)
   assert pid and clock and os.getpgid(pid)==os.getpgid(0)
   stopped.add(pid);os.kill(pid,signal.SIGSTOP)
   while time.monotonic()<end:
    observed=(pathlib.Path("/proc")/str(pid)/"status").read_bytes()
    if any(line.startswith(b"State:") and b"T" in line for line in observed.splitlines()):
     for _,magic,row in history.journal_records(bridge.folder/"journal.bin"):
      assert not (magic==b"HBWPL001" and h.q(row,24)==5 and h.q(row,48)==job),("completed while stopping",job)
     return {"job":job,"pid":pid,"pgid":os.getpgid(pid),"status_sha256":h.sha(observed),"actual_clock_observed":True}
    time.sleep(.001)
   raise AssertionError("own worker did not stop")
  live=[]
  try:
   for _ in range(2):
    request=h.Request(mods[0],pure,bridge,canonical(fixture.compact(heavy)))
    assert request.advance()==False;live.append(request)
    checks.append({"name":"actual-owned-worker-stopped-after-clock","status":"PASS",**stop_after_clock(request)})
   req=live[0];e=req.engine;s=e["source"];before=e["table"].bytes();d=h.words(e["table"].bytes(64,101*64));state=ctypes.string_at(d[1],32768)
   for ptr,size,mode in ((s.ptr+1,s.n,2),(s.ptr,s.n-1,2),(s.ptr,s.n,1),(s.ptr,s.n,0)):
    assert bridge.fn["test_invoke"](e["engine"].ptr,ptr,size,mode)==0xffffffff
    assert e["table"].bytes()==before and ctypes.string_at(d[1],32768)==state
   clone=h.Buffer(16384);clone.put(0,e["engine"].bytes());ct=h.Buffer(108*64);ct.put(0,e["table"].bytes());clone.put(8,struct.pack("<Q",ct.ptr))
   assert bridge.fn["test_invoke"](clone.ptr,s.ptr,s.n,2)==0xffffffff
   assert ctypes.string_at(d[1],32768)==state
   assert bridge.fn["test_destroy"](e["engine"].ptr)==2**64-22
   assert bridge.fn["runtime_certificate_hub_unbind"](bridge.cell,e["engine"].ptr)==2**64-22
   assert bridge.fn["runtime_certificate_hub_bind"](bridge.cell,e["engine"].ptr)==2**64-22
   assert bridge.fn["runtime_certificate_hub_close"](bridge.cell)==0xfffffff8
   symbols={v[0]:int(v[2],16) for line in (bridge.folder/"symbols.stdout").read_text().splitlines() if len(v:=line.split())>=3 and v[1].lower() in ("a","t")}
   reset=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_uint64)(bridge.address+symbols["runtime_certificate_request_reset"]-0x400000)
   assert reset(d[1])==2**64-22 and ctypes.string_at(d[1],32768)==state
   checks.append({"name":"pending-pointer-length-engine-mode-lifetime-rejections","status":"PASS"})
   for (name,raw,modern),want in zip(tests,wants,strict=True):
    got_args=canonical(raw);assert got_args.decode()==want["canonical_value"]
    before=bridge.starts;request=h.Request(mods[0],pure,bridge,got_args,version=3 if modern else 2)
    h.compare_result(request.wait(),want,worker)
    if want["kind"]==1:assert bridge.starts==before and [x["target"] for x in request.calls]==[0,1]
    else:assert bridge.starts==before+1 and [x["target"] for x in request.calls]==[0,2]
    checks.append({"name":name+("/modern" if modern else "/legacy"),"status":"PASS","original":want["payload"],"calls":request.calls})
   live.pop(0).drop()
   for (name,raw,modern),want in zip(tests,wants,strict=True):
    if name!="full-pool-capacity":continue
    request=h.Request(mods[0],pure,bridge,canonical(raw),version=3 if modern else 2)
    h.compare_result(request.wait(),want,worker)
    checks.append({"name":"drop-retains-physical-permit"+("/modern" if modern else "/legacy"),"status":"PASS","original":want["payload"]})
   live.pop(0).drop()
  finally:
   for pid in list(stopped):
    try:os.kill(pid,signal.SIGCONT)
    except ProcessLookupError:pass
    stopped.discard(pid)
  assert not live
  bridge.close()
 report={"schema":"hepta.runtime.continuation-certificate-public-ownership.v1","status":"PASS","checks":checks,
   "port_sha256":json.loads((a.port/"component.json").read_bytes())["executable_sha256"],
   "original_handler_prefix_sha256":h.sha((a.runtime/"src/mcp/weight_certificate.rs").read_bytes()),
   "public_stdio_qualified":False,"qualification_signals_only":True}
 (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps({"status":"PASS","checks":len(checks)}),flush=True)
if __name__=="__main__":main()
