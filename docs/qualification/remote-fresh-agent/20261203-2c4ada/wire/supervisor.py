from pathlib import Path
from hashlib import sha256,sha1
import importlib.util,json,os,selectors,signal,subprocess,sys,time
base=Path("/home/qian-qi/HeptaRuntimeTasks/hia-remote-agent-controls-20261203-2c4ada-v2")
folder=base/"wire-control-v1";folder.mkdir(mode=0o700)
source=base/"tests/hia_current_native_remote_agent.py"
assert sha256(source.read_bytes()).hexdigest()=="fe175f1fe6564156cfa6db12ce095141130401bb03e1bedf1ec0b1c636138556"
spec=importlib.util.spec_from_file_location("remote",source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
reference=base/"references/hia_current_native_agent.py";raw=reference.read_bytes()
assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="4e971e79b6e4193490a31756d9edc3a41a4c2c45"
nonce=os.urandom(16).hex()
remote_output=str(base/"wire-server-v1")
arguments=m.remote_bootstrap_argv("/home/qian-qi/hia-compiler-gates-20261202-a0c846c577cc-env/bin/python",
 str(source),"fe175f1fe6564156cfa6db12ce095141130401bb03e1bedf1ec0b1c636138556",
 ["wire-control-service","--output",remote_output,"--nonce",nonce])
command=m.ssh_command("/usr/bin/ssh","rog",arguments)
env=m.local_ssh_environment()
route=m.public_ssh_route(command,env)
descriptor={"schema":"hepta.runtime.fresh-agent-proxy.v1","command":command,"cwd":str(base),
 "output":str(folder/"proxy"),"service":m.pin(m.ordinary("/usr/bin/ssh",64<<20)),"bound_inputs":{},
 "catalog_sha256":"a"*64,"request_prefix":"transport-control-"+nonce+"/",
 "target_slot":"transport-control-"+nonce,"environment":env}
descriptor_path=folder/"descriptor.json";descriptor_pin=m.save_new(descriptor_path,descriptor)
loader="from pathlib import Path;from hashlib import sha1;import sys;p=Path(sys.argv[1]);b=p.read_bytes();assert sha1(b'blob '+str(len(b)).encode()+b'\\0'+b).hexdigest()=='4e971e79b6e4193490a31756d9edc3a41a4c2c45';n={'__file__':str(p),'__name__':'frozen_proxy_reference'};exec(compile(b,str(p),'exec'),n);sys.exit(n['stdio_proxy'](sys.argv[2],sys.argv[3]))"
argv=[sys.executable,"-I","-B","-c",loader,str(reference),str(descriptor_path),descriptor_pin["sha256"]]
record={"schema":"hepta.runtime.remote-agent-live-wire-control.v1","status":"HOLD","model_invoked":False,
 "real_fresh_agent":False,"original_local_profile_pass":False,"native_installation_qualification_claimed":False,
 "provider_host":m.kernel_host_identity("desktop"),"route":route,"ssh_command":command,"nonce":nonce,
 "remote_output":remote_output,"observer_source_sha256":sha256(source.read_bytes()).hexdigest(),
 "runtime_reference_git_blob":"4e971e79b6e4193490a31756d9edc3a41a4c2c45","work_limit_seconds":20,"cleanup_limit_seconds":3}
m.save_new(folder/"REQUEST.json",record)
requests=[
 b' { "jsonrpc" : "2.0", "id" : "init", "method" : "initialize", "params" : {"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"explicit-transport-control","version":"1"}} }\n',
 b'{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}\n',
 b'{ "jsonrpc":"2.0", "id":1, "method":"tools/list", "params":{} }\n',
 b'{"jsonrpc":"2.0","id":"1","method":"ping","params":{}}\n']
expected_ids=["init",None,1,"1"]
process=None;selector=selectors.DefaultSelector();received=[];pending=b"";started=time.monotonic()
err=(folder/"proxy.stderr").open("xb");caught=None
try:
 process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,
  cwd=base,env=env,bufsize=0,start_new_session=True)
 record["pid"]=process.pid
 os.set_blocking(process.stdout.fileno(),False);selector.register(process.stdout,selectors.EVENT_READ)
 for request,expected in zip(requests,expected_ids):
  for begin,end in ((0,1),(1,7),(7,len(request))):
   if begin<end:process.stdin.write(request[begin:end]);process.stdin.flush()
  if expected is None:continue
  while b"\n" not in pending:
   assert time.monotonic()-started<20,"control request deadline"
   if not selector.select(.02):continue
   chunk=os.read(process.stdout.fileno(),65536);assert chunk,"early proxy EOF"
   pending+=chunk;assert len(pending)<=m.LINE_LIMIT
  line,pending=pending.split(b"\n",1);wire=line+b"\n";received.append(wire)
  response=m.strict_json(line);assert type(response["id"]) is type(expected) and response["id"]==expected
  if expected=="init":assert response["result"]["serverInfo"]["nonce"]==nonce
  else:assert response["result"]["control_nonce"]==nonce
 assert not pending
 process.stdin.close()
 closed=False;shutdown=time.monotonic()
 while not closed:
  assert time.monotonic()-shutdown<3,"original proxy shutdown deadline"
  if not selector.select(.02):continue
  chunk=os.read(process.stdout.fileno(),65536)
  assert not chunk,"unexpected data after complete control responses"
  closed=True
 record["streams_complete"]=True
 terminal=None
 while terminal is None:
  assert time.monotonic()-shutdown<3,"proxy terminal deadline"
  terminal=os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
  if terminal is None:time.sleep(.005)
 record["work_elapsed_seconds"]=time.monotonic()-started
 record["status"]="LOCAL_CONTROL_COMPLETE"
except BaseException as exc:
 caught=exc;record["error"]={"type":type(exc).__name__,"message":str(exc)}
finally:
 cleanup=time.monotonic()
 if process is not None:
  try:
   os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
   try:os.killpg(process.pid,signal.SIGKILL);record["group_signal"]="SIGKILL-before-reap"
   except ProcessLookupError:record["group_signal"]="absent-before-reap"
   record["returncode"]=process.wait(timeout=max(.01,3-(time.monotonic()-cleanup)))
   record["leader_reaped"]=True
   try:os.waitpid(process.pid,os.WNOHANG)
   except ChildProcessError:record["exact_child_echild"]=True
   else:raise AssertionError("exact child remains waitable")
  except BaseException as exc:record["cleanup_error"]=str(exc)
  for stream in (process.stdin,process.stdout):
   if stream is not None and not stream.closed:stream.close()
 selector.close();err.flush();os.fsync(err.fileno());err.close()
 record["cleanup_elapsed_seconds"]=time.monotonic()-cleanup
 record["elapsed_seconds"]=time.monotonic()-started
 (folder/"requests.raw").write_bytes(b"".join(requests));(folder/"responses.raw").write_bytes(b"".join(received))
 record["requests"]=m.pin(b"".join(requests));record["responses"]=m.pin(b"".join(received))
 record["proxy_stderr"]=m.pin((folder/"proxy.stderr").read_bytes())
 proxy_path=folder/"proxy/proxy.json"
 if proxy_path.exists():record["local_proxy"]=m.strict_json(proxy_path.read_bytes())
 if not(record.get("returncode")==0 and record.get("exact_child_echild") is True and not record["proxy_stderr"]["bytes"]
        and record["status"]=="LOCAL_CONTROL_COMPLETE" and record.get("local_proxy",{}).get("status")=="PASS"
        and "cleanup_error" not in record and record["cleanup_elapsed_seconds"]<=3):
  record["status"]="HOLD"
 m.save_new(folder/"REPORT.json",record)
 print(json.dumps(record),flush=True)
sys.exit(0 if record["status"]=="LOCAL_CONTROL_COMPLETE" else 1)
