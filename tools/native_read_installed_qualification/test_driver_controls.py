import ast,copy,hashlib,json,os,sys,time,traceback
from pathlib import Path
p=Path(sys.argv[1]);raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()==sys.argv[2]
module={"__name__":"installed_success_driver_controls","__file__":str(p)}
exec(compile(raw,str(p),"exec",dont_inherit=True,optimize=0),module)
def forbid(event,args):
 if event in {"subprocess.Popen","os.system","os.exec","os.posix_spawn","os.fork","mmap.__new__"}:
  raise AssertionError("source-only test attempted execution: "+event)
sys.addaudithook(forbid)
canonical,sha=module["canonical"],module["sha"]
manifest={"schema":"hepta.hia.worker-terminal-success-native-manifest.v1","profile":module["INSTALLED_SUCCESS_PROFILE"],
 "compiler_sha256":module["SUCCESS_COMPILER"],"cold_qualified":False,"whole_stack_closure":False}
for name in ("policy_source","policy_image","compiler_input","compiler_output","compiler_receipt","manager_installation"):
 manifest[name]={"path":"/private/inert/"+name,"sha256":"d"*64}
manifest["policy_source"]["sha256"]=manifest["compiler_input"]["sha256"]=module["SUCCESS_SOURCE"]
manifest["policy_image"]["sha256"]=module["SUCCESS_IMAGE"]
def fixture():
 raw=canonical(manifest).decode()
 selection={"profile":module["INSTALLED_SUCCESS_PROFILE"],"manifest":"/private/inert/MANIFEST.json","manifest_sha256":sha(raw.encode())}
 owner={k:None for k in ("schema","owner_key","job_id","authority","tool","transport_arguments","prepared","capture","lease_subject","ledger")}
 owner.update(terminal={"selection":selection.copy(),"manifest_json":raw},manager_scope=module["INSTALLED_SUCCESS_SCOPE"])
 return owner,{"hia_worker_terminal":selection}
def reseal(owner,config,change):
 value=json.loads(owner["terminal"]["manifest_json"]);change(value)
 owner["terminal"]["manifest_json"]=canonical(value).decode()
 pin=sha(owner["terminal"]["manifest_json"].encode())
 owner["terminal"]["selection"]["manifest_sha256"]=pin;config["hia_worker_terminal"]["manifest_sha256"]=pin
cases=[]
def run(name,mutate=None,success=False):
 owner,config=fixture()
 if mutate:mutate(owner,config)
 error=None
 try:got=module["installed_terminal_capture"](owner,config)
 except Exception as exc:error={"type":type(exc).__name__,"message":str(exc)}
 if success:
  assert error is None and got==manifest,(name,error)
 else:assert error is not None,name
 cases.append({"name":name,"expected_refusal":not success,"passed":True,"error":error})
run("closed installed source-only fixture",success=True)
for profile in ("same-boot-system-manager-installed-gateway-development-v1","same-boot-native-read-system-manager-owned-parent-success-sudo-n-development-v1"):
 run("wrong terminal selection "+profile,lambda o,c,p=profile:c["hia_worker_terminal"].update(profile=p))
for protocol in ({},None,{"schema":"hepta.hia.native-read-connected-exec.selection.v1","manager_scope":"none"}):
 run("connected field present "+repr(protocol),lambda o,c,p=protocol:o.update(execution_protocol=p))
for scope in (None,"none","system-manager-installed-gateway-v1","system-manager-owned-parent-success-sudo-n-v1"):
 run("different manager scope "+repr(scope),lambda o,c,s=scope:o.update(manager_scope=s))
run("unknown owner field",lambda o,c:o.update(extra=True))
run("missing terminal",lambda o,c:o.pop("terminal"))
run("terminal capture extra",lambda o,c:o["terminal"].update(extra=True))
run("manifest pin mismatch",lambda o,c:o["terminal"].update(manifest_json=o["terminal"]["manifest_json"]+" "))
for field,value in (("schema","hepta.hia.worker-terminal-native-manifest.v1"),("profile","same-boot-system-manager-installed-gateway-development-v1"),("compiler_sha256","e"*64),("cold_qualified",True),("whole_stack_closure",True)):
 run("resigned bad manifest "+field,lambda o,c,f=field,v=value:reseal(o,c,lambda m:m.update({f:v})))
run("resigned absent installation",lambda o,c:reseal(o,c,lambda m:m.pop("manager_installation")))
run("resigned installation overlaps policy",lambda o,c:reseal(o,c,lambda m:m["manager_installation"].update(path=m["policy_source"]["path"])))
run("resigned installation zero pin",lambda o,c:reseal(o,c,lambda m:m["manager_installation"].update(sha256="0"*64)))
run("resigned changed native image",lambda o,c:reseal(o,c,lambda m:m["policy_image"].update(sha256="e"*64)))
run("resigned changed native source",lambda o,c:reseal(o,c,lambda m:m["policy_source"].update(sha256="e"*64)))
run("resigned relative member",lambda o,c:reseal(o,c,lambda m:m["manager_installation"].update(path="relative/INSTALLATION.json")))
run("resigned traversal member",lambda o,c:reseal(o,c,lambda m:m["manager_installation"].update(path="/private/../INSTALLATION.json")))
run("resigned unknown manifest field",lambda o,c:reseal(o,c,lambda m:m.update(extra=1)))
# BEGIN save error provenance controls
import types,errno
for stage in ("write","fsync"):
 primary=OSError(errno.ENOSPC,"original "+stage+" failure")
 secondary=OSError(errno.EIO,"original descriptor close failure")
 calls=[]
 def fail(error):
  def action(*args):raise error
  return action
 fake=types.SimpleNamespace(**{k:getattr(os,k) for k in ("O_WRONLY","O_CREAT","O_EXCL","O_NOFOLLOW","O_CLOEXEC")})
 fake.open=lambda *args:71
 fake.write=fail(primary) if stage=="write" else lambda fd,raw:len(raw)
 fake.fchmod=lambda *args:None
 fake.fsync=fail(primary) if stage=="fsync" else lambda *args:None
 def close(fd):
  calls.append(fd);raise secondary
 fake.close=close;original_os=module["os"];module["os"]=fake
 try:
  try:module["save"]("/inert/no-write",b"source-only")
  except OSError as caught:
   assert caught is primary
   assert primary.__notes__==["output close: "+repr(secondary)]
  else:raise AssertionError("missing original write/sync failure")
  assert calls==[71]
 finally:module["os"]=original_os
cases.append({"name":"primary write and sync errors survive close error","expected_refusal":True,"passed":True,"error":None})
secondary=OSError(errno.EIO,"original descriptor close failure")
fake=types.SimpleNamespace(**{k:getattr(os,k) for k in ("O_WRONLY","O_CREAT","O_EXCL","O_NOFOLLOW","O_CLOEXEC")})
fake.open=lambda *args:72;fake.write=lambda fd,raw:len(raw)
fake.fchmod=lambda *args:None;fake.fsync=lambda *args:None
def close(fd):
 assert fd==72;raise secondary
fake.close=close;original_os=module["os"];module["os"]=fake
try:
 try:module["save"]("/inert/no-write",b"source-only")
 except OSError as caught:
  assert caught is secondary and secondary.__notes__==["output close"]
 else:raise AssertionError("missing original close-only failure")
finally:module["os"]=original_os
cases.append({"name":"close-only failure preserved without readback","expected_refusal":True,"passed":True,"error":None})
# END save error provenance controls
assert p.read_bytes()==raw
report={"schema":"hia.audit.installed-success-mcp-driver-controls.v1","status":"PASS","source":{"path":str(p),"bytes":len(raw),"sha256":sha(raw)},"cases":cases,"passed":len(cases),"skipped":0,"actual_rust_mcp_executed":False,"actual_native_executed":False,"whole_product_qualified":False}
print(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2))
