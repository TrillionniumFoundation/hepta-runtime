"""Run the current reader source controls with the unchanged complete Owner."""
from pathlib import Path
import ast,hashlib,json,os,re,sys,time,traceback,types
ROOT=Path(__file__).absolute().parent
ACTUAL=ROOT/"actual-current-gate-v1"
def pin(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def save(path,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
 with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 assert path.read_bytes()==raw
def snapshot():
 result={}
 for path in sorted(ROOT.rglob("*")):
  if ACTUAL==path or ACTUAL in path.parents or "__pycache__" in path.parts:continue
  if path.is_dir():continue
  s=path.lstat();assert path.is_file() and not path.is_symlink() and s.st_nlink==1
  raw=path.read_bytes()
  a=path.lstat();fields=lambda q:[q.st_dev,q.st_ino,q.st_mode,q.st_nlink,q.st_uid,q.st_gid,q.st_size,q.st_mtime_ns,q.st_ctime_ns]
  assert fields(a)==fields(s)
  result[str(path.relative_to(ROOT))]={**pin(raw),"stat":fields(s)}
 return result
def load(path,name):
 raw=path.read_bytes();m=types.ModuleType(name);m.__file__=str(path);sys.modules[name]=m
 exec(compile(raw,str(path),"exec",dont_inherit=True,optimize=0),m.__dict__)
 return m
ACTUAL.mkdir(mode=0o700)
before=snapshot();save(ACTUAL/"source-before.json",before)
helper=load(ROOT/"source_pair_helper.py","_exact_source_pair_owner_loader")
owner_raw=(ROOT/"reference/hia_native_prepare.py").read_bytes()
assert pin(owner_raw)["git_blob"]=="74a9bf1c8a63fbd423b60e27a57208923d4d9984"
assert pin((ROOT/"source_pair_helper.py").read_bytes())["git_blob"]=="92479ea9cf1ba2763644d2873892698fdfab5e13"
module,identity=helper.load_owner(owner_raw,ROOT/"reference/hia_native_prepare.py")
test=ROOT/"after/test_gate_current.py"
tree=ast.parse(test.read_bytes())
expected=sorted((c.name,n.name) for c in tree.body if isinstance(c,ast.ClassDef)
 for n in c.body if isinstance(n,ast.FunctionDef) and n.name.startswith("test_"))
assert len(expected)==30
started=time.monotonic();deadline=started+60
report={"schema":"hepta.runtime.r11-current-reader-source-controls.v1","status":"HOLD","source_only":True,
 "native_executed":False,"budget_seconds":60,"cleanup_seconds":3,"HOME_inherited":True,"owner":identity,
 "expected_test_ids":expected,"source_before":before,"command":[sys.executable,"-I","-B",str(test)],
 "python":sys.version,"started_monotonic":started,"deadline_monotonic":deadline,"error":None}
owner=None;child=None;first=None
try:
 owner=module.Owner()
 child=owner.launch("controls",report["command"],ACTUAL,cwd=ROOT,env=None)
 born=module.proc_table().get(child.pid);assert born is not None and born["ppid"]==os.getpid()
 report.update(pid=child.pid,start_ticks=born["start_ticks"],ppid=born["ppid"])
 while child.returncode is None:
  owner.tick()
  if owner.interrupted:raise InterruptedError("original source owner interrupted")
  if time.monotonic()>=deadline:raise TimeoutError("original source controls sixty seconds")
  time.sleep(.01)
 assert child.returncode==0,("original controls returned",child.returncode)
 assert time.monotonic()<deadline
except BaseException as error:
 first=error;report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
finally:
 if owner is not None:
  try:
   report["cleanup"]=owner.cleanup();report["events"]=owner.events
   assert report["cleanup"]["complete"] and report["cleanup"]["observed_echild"] and report["cleanup"]["remaining_children"]==[] and report["cleanup"]["errors"]==[]
  except BaseException as error:
   if first is None:first=error;report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
   else:report.setdefault("additional_errors",[]).append(repr(error))
  finally:owner.close()
try:
 report["returncode"]=None if child is None else child.returncode
 report["stdout"]=pin((ACTUAL/"controls.stdout").read_bytes())
 stderr=(ACTUAL/"controls.stderr").read_bytes();report["stderr"]=pin(stderr)
 actual=[]
 for line in stderr.decode().splitlines():
  match=re.fullmatch(r"(test_\w+) \(__main__\.(\w+)\.\1\) \.\.\. (ok|FAIL|ERROR|skipped.*)",line)
  if match:actual.append((match[2],match[1],match[3]))
 report["actual_test_ids"]=actual
 assert len(actual)==30 and sorted((c,n) for c,n,s in actual)==expected and all(s=="ok" for c,n,s in actual)
 assert re.search(rb"Ran 30 tests in [0-9.]+s\s+OK\s*\Z",stderr)
 after=snapshot();save(ACTUAL/"source-after.json",after);report["source_after"]=after
 assert before==after
 if first is None:report["status"]="SOURCE_CONTROLS_PASS"
except BaseException as error:
 if first is None:first=error;report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
 else:report.setdefault("additional_errors",[]).append(repr(error))
report["elapsed_seconds"]=time.monotonic()-started
save(ACTUAL/"report.json",report)
print(json.dumps({"status":report["status"],"report":pin((ACTUAL/"report.json").read_bytes()),
 "actual":str(ACTUAL),"elapsed_seconds":report["elapsed_seconds"],"error":report["error"]},sort_keys=True),flush=True)
raise SystemExit(0 if report["status"]=="SOURCE_CONTROLS_PASS" else 1)
