#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual native certificate workers, shared permits, cancellation and clock gates."""
import argparse,copy,hashlib,importlib.util,json,os,pathlib,queue,struct,subprocess,sys,threading,time
sys.dont_write_bytecode=True
def sha(b):return hashlib.sha256(b).hexdigest()
def words(b):return struct.unpack("<"+"Q"*(len(b)//8),b)
def module_at(p,n):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
class Bridge:
 def __init__(self,exe,folder):
  self.folder=folder;folder.mkdir(parents=True,exist_ok=True);self.journal=(folder/"journal.bin").open("wb")
  self.process=subprocess.Popen([str(exe)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.journal,bufsize=0)
  self.events=queue.Queue();self.saved=[];self.tag=0
  def reader():
   def read(n):
    data=b""
    while len(data)<n:
     part=self.process.stdout.read(n-len(data))
     if not part:raise EOFError((n,len(data),self.process.poll()))
     data+=part
    return data
   try:
    while True:
     n=words(read(8))[0];assert 192<=n<=2*1048576,n
     raw=read(n);assert raw[:8]==b"HBPMSR01" and words(raw[8:16])[0]==n
     self.events.put(raw)
   except BaseException as e:self.events.put(e)
  self.thread=threading.Thread(target=reader,daemon=True);self.thread.start()
 def send(self,cmd,job=0,payload=b"",hold=0):
  self.tag+=1
  raw=struct.pack("<8Q",int.from_bytes(b"HBWKRQ01","little"),cmd,self.tag,job,hold,len(payload),0,0)+payload
  self.process.stdin.write(struct.pack("<Q",len(raw))+raw);self.process.stdin.flush()
  return self.tag
 def wait(self,predicate,timeout=20):
  until=time.monotonic()+timeout
  while True:
   for i,raw in enumerate(self.saved):
    if predicate(raw):return self.saved.pop(i)
   raw=self.events.get(timeout=max(0.001,until-time.monotonic()))
   if isinstance(raw,BaseException):raise raw
   self.saved.append(raw)
   if time.monotonic()>until:raise TimeoutError()
 def call(self,cmd,job=0,payload=b"",hold=0,timeout=20):
  tag=self.send(cmd,job,payload,hold)
  return self.wait(lambda b:words(b[:64])[2:4]==(1,tag),timeout)
 def ready(self,job,timeout=20):
  return self.wait(lambda b:words(b[:64])[2]==2 and words(b[:64])[4]==job,timeout)
 def held(self,job,mode,timeout=20):
  until=time.monotonic()+timeout
  target=struct.pack("<3Q",int.from_bytes(b"HBPWHLD1","little"),64,job)
  while True:
   raw=(self.folder/"journal.bin").read_bytes();at=raw.find(target)
   if at>=0 and len(raw)>=at+64:
    h=words(raw[at:at+64]);assert h[4]==mode
    return h
   if self.process.poll() is not None:raise RuntimeError(("worker exited",self.process.returncode))
   if time.monotonic()>until:raise TimeoutError(("hold",job,mode))
   time.sleep(.01)
 def close(self,timeout=20):
  self.process.stdin.close();code=self.process.wait(timeout=timeout);self.thread.join(2);self.journal.close()
  assert code==0,code
  raw=(self.folder/"journal.bin").read_bytes();at=raw.rfind(b"HBWPEND1");assert at>=0 and len(raw)>=at+64
  head=words(raw[at:at+64]);assert head[1]==len(raw)-at
  return {"journal_bytes":len(raw),"journal_sha256":sha(raw),"exit_code":code}
def pool(raw):assert raw[64:72]==b"HBPWRS01";return words(raw[64:192])
def admitted(raw):
 p=pool(raw);assert p[2]==0 and p[5]==2 and p[7]==1 and p[4]>0,p
 return p[4]
def result(raw):
 h=words(raw[:64]);assert h[5]==0 and h[6]>96
 b=raw[192:];a=words(b[:96]);assert b[:8]==b"HBWKBOD1" and a[1]==len(b) and a[3:5]==(0,0)
 c=b[96:];v=words(c[:64]);assert c[:8]==b"HWCORS01" and len(c)==a[2]==64+v[2]
 if v[1]:value={"error":c[64:].decode()}
 else:
  value={"ok":json.loads(c[64:])}
  assert a[5]<=a[11]<=a[6] and a[7]==v[4]
  assert words(struct.pack("<d",value["ok"]["native_operation_wall_seconds"]))[0]==v[4]
 return value,{"start_ns":a[5],"finish_ns":a[6],"elapsed_sample_ns":a[11],"clock_count":a[8],"core_status":v[1],"core_error":v[3]}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","component","executable","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 p.add_argument("--physical-deadline",action="store_true");a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 info=json.loads(a.component.read_bytes());assert sha(a.executable.read_bytes())==info["executable_sha256"]
 params=module_at(a.runtime/"tests/hia_native/continuation_certificate_params_native.py","params_fixture")
 base=params.fixture();raw=params.compact(base).encode()
 oracle=subprocess.run([str(a.oracle)],input=params.compact({"mode":"solve","text":raw.decode()}).encode()+b"\n",capture_output=True,check=True)
 expected=json.loads(oracle.stdout)["ok"];expected.pop("native_operation_wall_seconds")
 expected["implementation_source_sha256"]=info["members"]["core"]["source_sha256"]
 expected["arithmetic_source_sha256"]=info["members"]["arithmetic"]["source_sha256"]
 checks=[];b=Bridge(a.executable,a.output/"ordinary")
 try:
  j=admitted(b.call(1,payload=raw));b.ready(j);actual,receipt=result(b.call(4,j))
  elapsed=actual["ok"].pop("native_operation_wall_seconds");assert actual["ok"]==expected,(actual,expected)
  checks.append({"name":"complete-native-original-result","elapsed":elapsed,**receipt});print("complete-native-original-result PASS",flush=True)
  p2=copy.deepcopy(base);p2["expected_checkpoint_sha256"]="00"*32
  j=admitted(b.call(1,payload=params.compact(p2).encode()));b.ready(j);actual,receipt=result(b.call(4,j))
  assert actual=={"error":"certificate checkpoint SHA256 mismatch"};checks.append({"name":"complete-business-error",**receipt})
  j1=admitted(b.call(1,payload=raw,hold=1));b.held(j1,1)
  j2=admitted(b.call(1,payload=raw,hold=1));b.held(j2,1)
  denied=pool(b.call(1,payload=raw));assert denied[2]==1 and denied[12]==2
  cancelled=pool(b.call(3,j1));assert cancelled[6]==1 and cancelled[7]==1 and cancelled[12]==2
  denied=pool(b.call(1,payload=raw));assert denied[2]==1 and denied[12]==2
  b.call(7,j1);b.ready(j1)
  stats=pool(b.call(5));assert stats[12]==1,stats
  j3=admitted(b.call(1,payload=raw,hold=1));b.held(j3,1)
  b.call(7,j2);b.ready(j2)
  # The retained completed result consumes no permit before TAKE.
  j4=admitted(b.call(1,payload=raw,hold=1));b.held(j4,1)
  result(b.call(4,j2));b.call(3,j3);b.call(3,j4);b.call(7,j3);b.call(7,j4);b.ready(j3);b.ready(j4)
  checks.append({"name":"two-permits-retained-after-cancel-and-released-after-complete"});print(checks[-1]["name"],"PASS",flush=True)
  for _ in range(100):
   s=pool(b.call(5))
   if s[12:14]==(0,0):break
   time.sleep(.01)
  assert s[12:14]==(0,0),s
  checks.append({"name":"physical-reaping-before-retirement"})
  final=b.close();b=None
 finally:
  if b is not None:
   b.process.kill();b.process.wait();b.journal.close()
 if a.physical_deadline:
  b=Bridge(a.executable,a.output/"deadline")
  try:
   jobs=[admitted(b.call(1,payload=raw,hold=m)) for m in (2,3)]
   for j,m in zip(jobs,(2,3)):b.held(j,m)
   begin=time.monotonic();print("actual CLOCK_MONOTONIC deadline holds armed",flush=True)
   while time.monotonic()-begin<30.05:time.sleep(min(1.,30.05-(time.monotonic()-begin)))
   for j in jobs:b.call(7,j)
   for j,code in zip(jobs,(30,31)):
    b.ready(j);value,receipt=result(b.call(4,j));assert receipt["core_error"]==code and receipt["finish_ns"]-receipt["start_ns"]>=30000000000,(value,receipt)
    checks.append({"name":"actual-30-second-deadline-"+str(code),"result":value,**receipt})
   print("actual compute and canonical-write deadlines PASS",flush=True)
   final_deadline=b.close();b=None
  finally:
   if b is not None:b.process.kill();b.process.wait();b.journal.close()
 else:final_deadline=None
 # Actual EOF drops a running caller but drains the owned worker to completion.
 b=Bridge(a.executable,a.output/"eof")
 j=admitted(b.call(1,payload=raw));eof=b.close()
 checks.append({"name":"actual-eof-drains-worker","job":j,**eof});print("actual-eof-drains-worker PASS",flush=True)
 report={"schema":"hepta.runtime.continuation-certificate-worker.native.v1","status":"PASS","checks":checks,"ordinary":final,"deadline":final_deadline,"executable_sha256":info["executable_sha256"],"public_handler_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps({"status":"PASS","checks":len(checks)}),flush=True)
if __name__=="__main__":main()
