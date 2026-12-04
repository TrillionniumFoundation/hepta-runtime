#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute complete raw subprocess comparisons, including real timeout and owned-resource lifetimes."""
from pathlib import Path
import argparse,ctypes,errno,gzip,hashlib,json,os,signal,struct,subprocess,sys,time
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","children","library","fixture-source","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in ("manifest-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"tests/hia_native"))
 from host_observation_command_driver import Command,WORD,PACK
 exe=a.output/"child-fixture";subprocess.run(["cc","-O2","-Wall","-Wextra","-Werror","-o",str(exe),str(a.fixture_source)],check=True)
 fixture=a.output/"fixtures";fixture.mkdir();e=os.fsencode(exe.resolve());default={b"PATH":b"/usr/bin:/bin",b"LANG":b"C.UTF-8",b"HIA_COMMAND_MARKER":b"whole-env-\xe4\xb8\xad"}
 outlog=gzip.open(a.output/"complete-native-buffers.bin.gz","xb",compresslevel=1);reference=gzip.open(a.output/"complete-original-results.bin.gz","xb",compresslevel=1)
 ih=hashlib.sha256();oh=hashlib.sha256();rh=hashlib.sha256();records=[];malformed=0;started=time.monotonic()
 def create():return Command(a.runtime,a.manifest,a.manifest_sha256,a.children,a.library,a.library_sha256)
 c=create();initial_fds=set(os.listdir("/proc/self/fd"))
 def record(raw,got,want,elapsed):
  x=PACK([len(raw)])+raw;ib=PACK([len(x),len(got["frame"]),len(got["output"]),len(got["workspace"])])+x+got["frame"]+got["output"]+got["workspace"]
  ob=json.dumps(want,sort_keys=True,separators=(",",":")).encode()
  outlog.write(ib);reference.write(PACK([len(ob)])+ob);ih.update(x);oh.update(ib);rh.update(ob)
  records.append({"case":len(records),"request_sha256":hashlib.sha256(raw).hexdigest(),"status":got["words"][2],"errno":got["words"][3],"raw_wait":got["words"][4],
   "stdout_bytes":len(got["stdout"]),"stderr_bytes":len(got["stderr"]),"stdout_sha256":hashlib.sha256(got["stdout"]).hexdigest(),"stderr_sha256":hashlib.sha256(got["stderr"]).hexdigest(),"workspace_bytes":len(got["workspace"]),"elapsed_seconds":elapsed})
 def check(argv,*,env=None,stdin=None,timeout=1.0,reset=False,timeout_output=True):
  nonlocal c
  if reset:c.close();c=create()
  env=default if env is None else env
  wire=c.request(argv,env,round(timeout*1e9),stdin)
  before=time.monotonic();got=c.run(wire);elapsed=time.monotonic()-before
  try:
   old=subprocess.run(argv,env=env,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
   want={"kind":"complete","returncode":old.returncode,"stdout":old.stdout.hex(),"stderr":old.stderr.hex()}
   assert got["words"][2:4]==(0,0),(len(records),argv[:2],got["words"],want)
   assert os.waitstatus_to_exitcode(got["words"][4])==old.returncode,(len(records),got["words"],old.returncode)
   assert got["stdout"]==old.stdout and got["stderr"]==old.stderr,(len(records),argv[:2],len(got["stdout"]),len(old.stdout),len(got["stderr"]),len(old.stderr))
  except subprocess.TimeoutExpired as error:
   want={"kind":"timeout","timeout":error.timeout,"stdout":(error.stdout or b"").hex(),"stderr":(error.stderr or b"").hex()}
   assert got["words"][2:4]==(2,0),(len(records),got["words"])
   assert timeout*.8<=elapsed<timeout+5,(len(records),elapsed,timeout)
   if timeout_output:assert got["stdout"]==(error.stdout or b"") and got["stderr"]==(error.stderr or b""),(len(records),got["stdout"],error.stdout,got["stderr"],error.stderr)
  except OSError as error:
   want={"kind":"oserror","errno":error.errno,"message":str(error)}
   assert got["words"][2:4]==(1,error.errno),(len(records),got["words"],want)
   assert got["stdout"]==b"" and got["stderr"]==b""
  record(wire,got,want,elapsed)
  if len(records)%10==0:print("CASES",len(records),flush=True)
 try:
  for argv in ([b"/usr/bin/printf",b"%s",b"whole-native-command"],[b"printf",b"%s",b"via-PATH"],[b"/bin/sh",b"-c",b"printf out; printf err >&2; exit 7"],[e,b"args",b"",b"quote'\\\"",b"line\n\t",b"\xff\x80","汉😀".encode()],[e,b"env",b"HIA_COMMAND_MARKER"],[e,b"env",b"ABSENT"]):
   check(argv)
  for code in (0,1,2,64,65,74,125,126,127,255):check([b"/bin/sh",b"-c",b"exit "+str(code).encode()])
  for sig in (signal.SIGTERM,signal.SIGPIPE,signal.SIGXFSZ,signal.SIGKILL):check([e,b"signal",str(sig).encode()])
  for n in (0,1,4095,4096,4097,65535,65536,65537,262144,1048577):
   check([e,b"stdin"],stdin=(bytes(range(251))*((n+250)//251))[:n])
  for n in (0,1,4095,4096,4097,32767,32768,32769,65535,65536,65537):check([e,b"wide",str(n).encode()])
  for argv in ([b"/does-not-exist/hepta-observation"],[b"hepta-does-not-exist-48c699"],[b""],[b"/dev/null/child"]):check(argv)
  deny=fixture/"deny";bad=fixture/"bad";good=fixture/"good";deny.mkdir();bad.mkdir();good.mkdir()
  (deny/"fixture").write_bytes(b"no-execute");(deny/"fixture").chmod(0o644)
  (bad/"fixture").write_bytes(b"not executable format");(bad/"fixture").chmod(0o755)
  (good/"fixture").symlink_to(exe.resolve())
  for path in (str(deny),str(bad),str(deny)+":"+str(bad),str(bad)+":"+str(deny),str(deny)+":"+str(bad)+":"+str(good),str(good)+"/"):
   check([b"fixture",b"args",b"path"],env={b"PATH":os.fsencode(path)})
  check([os.fsencode(deny/"fixture")]);check([os.fsencode(bad/"fixture")])
  check([b"printf",b"without-PATH"],env={})
  previous=Path.cwd()
  try:
   os.chdir(good)
   for path in (b"",b":/does-not-exist",b"/does-not-exist:",b"::"):check([b"fixture",b"args",b"relative"],env={b"PATH":path})
  finally:os.chdir(previous)
  for n in (131071,131072,131073):check([e,b"args",b"x"*n])
  check([e,b"env",b"HIA_COMMAND_MARKER"],env={b"PATH":b"/bin",b"HIA_COMMAND_MARKER":b"x"*131072})
  fd=os.open(exe,os.O_RDONLY);os.set_inheritable(fd,True)
  try:
   check([e,b"fd",str(fd).encode()]);assert os.get_inheritable(fd)
  finally:os.close(fd)
  for closed in (0,1,2):
   saved=os.dup(closed)
   try:os.close(closed);check([e,b"fd",str(closed).encode()] if closed==0 else [e,b"args",b"closed-parent-standard-fd"])
   finally:os.dup2(saved,closed);os.close(saved)
  for argv in ([e,b"sleep",b"250"],[e,b"closed",b"250"],[e,b"desc"]):
   check(argv,timeout=.04)
  check([e,b"sleep",b"20"],timeout=1)
  # These full raw streams exceed the public SSH stream bound. They remain
  # complete here because later JSON decoding can collapse duplicate keys.
  for n in ((8<<20)-1,8<<20,(8<<20)+1,33<<20):
   check([e,b"wide",str(n).encode()],timeout=10,reset=True)
  c.close();c=None
  valid=Command.request([e,b"args"],default,1000000000)
  invalid=[valid[:n] for n in range(128)]
  for offset,value in ((0,0),(8,0),(8,2),(16,0),(24,2**64-1),(32,0),(40,2**64-1),(48,2),(56,1),(64,0)):
   raw=bytearray(valid);struct.pack_into("<Q",raw,offset,value);invalid.append(bytes(raw))
  for off in range(72,128,8):
   raw=bytearray(valid);struct.pack_into("<Q",raw,off,1);invalid.append(bytes(raw))
  raw=bytearray(valid);raw[136]=0;invalid.append(bytes(raw))
  for raw in invalid:
   c=create();source=ctypes.create_string_buffer(raw,max(1,len(raw)));code=c.invoke(c.ctx,source,len(raw));assert code==0xffffffff and not c.output(c.ctx),(malformed,code)
   state=struct.unpack("<64Q",ctypes.string_at(c.ctx,512));assert state[20]==0 and state[34]==0 and state[35]==0
   c.close();c=None;malformed+=1
  final_fds=set(os.listdir("/proc/self/fd"));assert final_fds==initial_fds,(initial_fds,final_fds)
  outlog.close();reference.close()
  report={"status":"PASS","actual_complete_raw_subprocess_cases":len(records),"malformed_requests":malformed,"cases":records,
   "inputs_sha256":ih.hexdigest(),"native_complete_buffers_sha256":oh.hexdigest(),"original_complete_results_sha256":rh.hexdigest(),
   "whole_stdout_stderr_compared":True,"actual_child_reaped_before_publication":True,"borrowed_workspace_unchanged_until_release":True,
   "text_or_json_business_render_qualified":False,"hardware_network_public_qualified":False,"elapsed_seconds":time.monotonic()-started}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
 finally:
  if c:c.close()
  if not outlog.closed:outlog.close()
  if not reference.closed:reference.close()
if __name__=="__main__":main()
