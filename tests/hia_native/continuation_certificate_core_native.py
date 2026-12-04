#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual native worker continuation and original complete-provider comparison."""
import argparse,contextlib,copy,ctypes,hashlib,importlib.util,json,pathlib,struct,subprocess,sys,time
sys.dont_write_bytecode=True
ACTION=4096;META=16384;WORK_BYTES=683671552
def sha(raw):return hashlib.sha256(raw).hexdigest()
def module_at(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def entry(module,source,size,out,outsize,work,worksize):
 return int(module._entry(source,size,out,outsize,work,worksize))
def qwords(address,count):return struct.unpack("<"+"Q"*count,ctypes.string_at(address,count*8))
class NativeWorker:
 def __init__(self,runtime,build):
  sys.path.insert(0,str(runtime/"scripts"))
  from hia_native_loader import NativeModule
  self.stack=contextlib.ExitStack()
  names=("continuation-certificate-core-v5","continuation-certificate-params-v4","continuation-certificate-arithmetic-v2","continuation-certificate-elapsed-v1")
  self.modules=[]
  for name in names:
   path=build/"modules"/name/"manifest.json"
   self.modules.append(self.stack.enter_context(NativeModule(path,manifest_sha256=sha(path.read_bytes()))))
  self.core=self.modules[0]
  self.sessions=[self.stack.enter_context(m.session(output_capacity=0,workspace_capacity=capacity)) for m,capacity in zip(self.modules[1:],(1207959552,968576,32),strict=True)]
  self.pins=b"".join(hashlib.sha256((runtime/"src/mcp"/name).read_bytes()).digest() for name in ("weight_certificate.rs","weight_certificate_exact.rs"))
 def close(self):self.stack.close()
 def solve(self,raw,*,clock_override=None,trace=False):
  started=time.monotonic_ns()
  wire=struct.pack("<8Q",int.from_bytes(b"HWCORQ01","little"),1,1,started,0,len(raw),0,0)+self.pins+raw
  assert len(wire)<=self.core.metadata["input_capacity"]
  source=ctypes.create_string_buffer(wire,len(wire))
  clocks=[];writes=[];calls=0;sequence=0
  with self.core.session(output_capacity=1048576,workspace_capacity=WORK_BYTES) as core:
   wp=ctypes.addressof(core._workspace);op=ctypes.addressof(core._output)
   ctypes.memset(wp+WORK_BYTES,0x5a,16);ctypes.memset(op+1048576,0xa5,16)
   for _ in range(2000000):
    result=entry(self.core,source,len(wire),core._output,1048576,core._workspace,WORK_BYTES)
    calls+=1
    if result==0xffffffe0:
     desc=qwords(wp+ACTION,14)
     assert desc[0]==int.from_bytes(b"HWCVCK01","little") and desc[1]>sequence and desc[2]==1
     sequence=desc[1]
     now=time.monotonic_ns()
     if clock_override is not None:now=clock_override(desc,now)
     if desc[3]==101:
      at=qwords(wp+META+128,1)[0]+desc[6]+411041792
      fragment=ctypes.string_at(wp+at,desc[7])
      if trace:writes.append(fragment.hex())
     clocks.append((desc[3],now))
     ctypes.memmove(wp+ACTION+64,struct.pack("<6Q",sequence,now,0,0,0,0),48)
     continue
    if result==0xfffffff0:
     desc=qwords(wp+ACTION,14)
     assert desc[0]==int.from_bytes(b"HWCVAC01","little") and desc[1]>sequence and desc[3]==0
     sequence=desc[1];target=desc[2];assert target<3
     mod=self.modules[target+1];session=self.sessions[target]
     ip,ilen,out,cap=wp+desc[4],desc[5],wp+desc[6],desc[7]
     assert ilen<=mod.metadata["input_capacity"] and cap<=mod.metadata["output_capacity"]
     before=ctypes.string_at(ip,ilen);beyond=ctypes.string_at(out+cap,16)
     ctypes.memset(out+cap,0xa5,16);cwp=ctypes.addressof(session._workspace)
     ctypes.memset(cwp+session.workspace_capacity,0x5a,16)
     code=entry(mod,ip,ilen,out,cap,session._workspace,session.workspace_capacity)
     assert ctypes.string_at(ip,ilen)==before
     assert ctypes.string_at(out+cap,16)==b"\xa5"*16
     assert ctypes.string_at(cwp+session.workspace_capacity,16)==b"\x5a"*16
     ctypes.memmove(out+cap,beyond,16)
     extent=code if code<0xffff0000 else 0
     ctypes.memmove(wp+ACTION+64,struct.pack("<6Q",sequence,code,0,0,extent,0),48)
     continue
    assert result<0xffff0000 and 64<=result<=1048576,("core refusal",hex(result),qwords(wp+META,40))
    output=ctypes.string_at(op,result);h=struct.unpack("<8Q",output[:64])
    assert output[:8]==b"HWCORS01" and h[2]==result-64 and h[6:]==(0,0)
    assert ctypes.string_at(wp+WORK_BYTES,16)==b"\x5a"*16 and ctypes.string_at(op+1048576,16)==b"\xa5"*16
    assert source.raw==wire
    assert h[5]==len(clocks)
    for mod in self.modules:assert sha(mod.source_path.read_bytes())==mod.metadata["source_sha256"]
    if h[1]:actual={"error":output[64:].decode()}
    else:
     value=json.loads(output[64:])
     assert value["native_operation_wall_seconds"]>=0
     assert struct.unpack("<Q",struct.pack("<d",value["native_operation_wall_seconds"]))[0]==h[4]
     actual={"ok":value}
    return actual,{"calls":calls,"clocks":len(clocks),"write_count":sum(phase==101 for phase,_ in clocks),"writes":writes,"seconds":(time.monotonic_ns()-started)/1e9,"header":h}
   raise AssertionError("native continuation did not terminate")
def cases(params,quick):
 base=params.fixture();out=[("base",params.compact(base))]
 if quick:return out
 def add(name,p,rebind=False):
  if rebind:params.bind(p)
  out.append((name,params.compact(p)))
 for name,raw in params.cases():
  if name!="base":out.append(("params-"+name,raw))
 for name,bias in (("equality",[-1.,0.,1.,0.]),("negative-d",[1.,-1.,0.,0.]),("larger-radius",[-1.,1.,10.,0.]),("subnormal-ideal",[-5e-324,5e-324,0.,0.]),("center-overflow",[-1.,1.,1e307,0.])):
  p=copy.deepcopy(base);cp=json.loads(p["checkpoint_json"]);cp["network"]["b2"]=bias;p["checkpoint_json"]=params.compact(cp);add(name,p,True)
 for name,value in (("zero-y",0.),("negative-zero-y",-0.),("negative-y",-1.),("nan-y",float("nan")),("infinite-y",float("inf"))):
  p=copy.deepcopy(base);p["rows"][0]["multiplier_f64_le_hex"]=params.encoded([value]);add(name,p,True)
 for name,value in (("hidden-nan",float("nan")),("hidden-infinite",float("inf")),("hidden-over-bound",1.0000000000000002),("hidden-negative-over-bound",-1.0000000000000002)):
  p=copy.deepcopy(base);p["rows"][0]["hidden_f64_le_hex"]=params.encoded([value]+[0.]*47+[1.]);p["rows"][0]["hidden_sha256"]=sha(bytes.fromhex(p["rows"][0]["hidden_f64_le_hex"]));add(name,p,True)
 p=copy.deepcopy(base);p["rows"][0]["hidden_f64_le_hex"]=params.encoded([0.]*49);p["rows"][0]["hidden_sha256"]=sha(bytes.fromhex(p["rows"][0]["hidden_f64_le_hex"]));add("hidden-bias",p,True)
 for field in ("expected_checkpoint_sha256","expected_witness_sha256"):
  p=copy.deepcopy(base);p[field]="00"*32;add(field+"-mismatch",p)
 p=copy.deepcopy(base);p["rows"][0]["hidden_sha256"]="00"*32;add("hidden-sha-mismatch",p,True)
 p=copy.deepcopy(base);p["rows"].append(copy.deepcopy(p["rows"][0]));add("duplicate-comparison",p,True)
 p=copy.deepcopy(base);p["rows"][0]["legal"][3]=True;second=copy.deepcopy(p["rows"][0]);second["competitor_action"]=3;second["state_sha256"]="ff"*32;p["rows"].append(second);add("source-conflict",p,True)
 p=copy.deepcopy(base);p["rows"][0]["target_action"]=2;p["rows"][0]["competitor_action"]=1;p["rows"][0]["teacher_q_f64_le_hex"]=params.encoded([0.,1.,1.,0.,0.,0.]);add("first-max-tie-order",p,True)
 p=copy.deepcopy(base);p["rows"][0]["competitor_action"]=3;add("illegal-competitor",p,True)
 p=copy.deepcopy(base);p["rows"][0]["teacher_q_f64_le_hex"]=params.encoded([0.,float("nan"),0.,0.,0.,0.]);add("teacher-nan",p,True)
 p=copy.deepcopy(base);p["rows"][0]["state_sha256"]="FF"*32;add("state-uppercase",p)
 p=copy.deepcopy(base);p["rows"][0]["hidden_f64_le_hex"]="00";add("hidden-width",p)
 return out
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","build","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 p.add_argument("--quick",action="store_true");a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 params=module_at(a.runtime/"tests/hia_native/continuation_certificate_params_native.py","certificate_params_fixture")
 rows=cases(params,a.quick);inputs="".join(params.compact({"mode":"solve","text":raw})+"\n" for _,raw in rows).encode()
 reference=subprocess.run([str(a.oracle)],input=inputs,capture_output=True,check=True,timeout=180);assert not reference.stderr
 expected=[json.loads(x) for x in reference.stdout.splitlines()];assert len(expected)==len(rows)
 (a.output/"original-inputs.jsonl").write_bytes(inputs);(a.output/"original-results.jsonl").write_bytes(reference.stdout)
 worker=NativeWorker(a.runtime,a.build);results=[];mismatches=[]
 try:
  for (name,raw),want in zip(rows,expected,strict=True):
   if "typed_error" in want:
    results.append({"name":name,"status":"PRE_WORKER_TYPED_DOMAIN","original_error":want["typed_error"]});continue
   try:
    got,info=worker.solve(raw.encode(),trace=True)
    expected_result={k:want[k] for k in ("ok","error") if k in want}
    if "ok" in got:
     observed_time=got["ok"].pop("native_operation_wall_seconds")
     wanted_time=expected_result["ok"].pop("native_operation_wall_seconds")
     info.update(observed_elapsed_seconds=observed_time,reference_elapsed_seconds=wanted_time)
    if got!=expected_result:
     detail={"name":name,"original":expected_result,"native":got,"transport":info};mismatches.append(detail)
     print(name,"FAIL",params.compact(detail)[:500],flush=True)
    else:print(name,"PASS",round(info["seconds"],4),"calls",info["calls"],flush=True)
    info["write_stream_sha256"]=sha(b"".join(bytes.fromhex(x) for x in info.pop("writes")))
    results.append({"name":name,"status":"FAIL" if mismatches and mismatches[-1]["name"]==name else "PASS",**info})
   except Exception as e:
    mismatches.append({"name":name,"exception":repr(e)});results.append({"name":name,"status":"FAIL"});print(name,"FAIL",repr(e)[:1000],flush=True)
 finally:worker.close()
 report={"schema":"hepta.runtime.continuation-certificate-core.native.v1","status":"FAIL" if mismatches else "PASS","cases":results,"mismatches":mismatches,"public_handler_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
 print(json.dumps({"status":report["status"],"cases":len(rows),"failures":len(mismatches)}),flush=True)
 assert not mismatches,[x["name"] for x in mismatches]
if __name__=="__main__":main()
