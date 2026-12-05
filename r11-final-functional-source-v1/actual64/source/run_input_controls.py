"""Run exact current input and shared-clock source boundaries under the original Owner."""
from pathlib import Path
import ast,hashlib,json,os,re,stat,sys,time,traceback,types
ROOT=Path(__file__).absolute().parent
ACTUAL=ROOT/"actual-input-overlap-v2"
RETAINED=Path("/home/alex/HeptaRuntimeTasks/hia-r10-final-430-source-controls-a0c846c577cc-v1/source")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def fields(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(path):
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
 try:
  s=os.fstat(fd);assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
  parts=[]
  while True:
   b=os.read(fd,1<<20)
   if not b:break
   parts.append(b)
  raw=b"".join(parts);assert len(raw)==s.st_size and fields(s)==fields(os.fstat(fd))==fields(path.lstat())
  return raw,fields(s)
 finally:os.close(fd)
def save(path,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
 with path.open("xb") as f:assert f.write(raw)==len(raw);f.flush();os.fsync(f.fileno())
 assert read(path)[0]==raw
 return pin(raw)
def snapshot(root):
 result={}
 for p in sorted(root.rglob("*")):
  if ACTUAL==p or ACTUAL in p.parents or "__pycache__" in p.parts:continue
  if p.is_dir():continue
  raw,stamp=read(p);result[str(p.relative_to(root))]={"pin":pin(raw),"stat":stamp}
 return result
def load(path,name):
 raw=read(path)[0];m=types.ModuleType(name);m.__file__=str(path);sys.modules[name]=m
 exec(compile(raw,str(path),"exec",dont_inherit=True,optimize=0),m.__dict__);return m
os.umask(0o022)
assert sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:2]==(3,14)
ACTUAL.mkdir(mode=0o700)
before=snapshot(ROOT);retained_before=snapshot(RETAINED)
save(ACTUAL/"source-before.json",before);save(ACTUAL/"retained-before.json",retained_before)
helper=load(ROOT/"source_pair_helper.py","_composition_exact_owner_loader")
assert pin(read(ROOT/"source_pair_helper.py")[0])["git_blob"]=="92479ea9cf1ba2763644d2873892698fdfab5e13"
owner_path=ROOT/"reference/hia_native_prepare.py"
owner_raw=read(owner_path)[0];assert pin(owner_raw)["git_blob"]=="74a9bf1c8a63fbd423b60e27a57208923d4d9984"
module,identity=helper.load_owner(owner_raw,owner_path)
groups=[
 ("current-inputs","test_inputs.py",27),
 ("current-clock","candidate/test_gate_current.py",37)]
report={"schema":"hepta.runtime.r11-current-input-overlap-source-controls.v1","status":"HOLD","native_executed":False,
 "complete_144_statements_executed":False,"outer_seconds":300,"per_module_seconds":60,"cleanup_seconds":3,
 "HOME_inherited":True,"python":sys.version,"owner":identity,"groups":[],"source_before":before,
 "retained_before":retained_before,"first_error":None}
started=time.monotonic();whole=started+300
for label,name,count in groups:
 folder=ACTUAL/label;folder.mkdir(mode=0o700)
 test=ROOT/name;tree=ast.parse(read(test)[0])
 expected=sorted((c.name,n.name) for c in tree.body if isinstance(c,ast.ClassDef) for n in c.body
        if isinstance(n,ast.FunctionDef) and n.name.startswith("test_"))
 assert len(expected)==count
 deadline=min(whole,time.monotonic()+60);owner=None;child=None;first=None
 row={"group":label,"status":"HOLD","command":[sys.executable,"-I","-B",str(test)],
      "test_source":pin(read(test)[0]),"expected_test_ids":expected,
      "started_monotonic":time.monotonic(),"deadline_monotonic":deadline,"module_seconds":60,"cleanup_seconds":3}
 try:
  owner=module.Owner()
  environment=dict(os.environ);environment["HIA_INPUT_CONTROLS_EVIDENCE"]=str(folder/"input-evidence")
  child=owner.launch("controls",row["command"],folder,cwd=ROOT,env=environment)
  born=module.proc_table().get(child.pid);assert born is not None and born["ppid"]==os.getpid()
  row.update(pid=child.pid,start_ticks=born["start_ticks"],ppid=born["ppid"])
  while child.returncode is None:
   owner.tick()
   if owner.interrupted:raise InterruptedError("original source Owner interrupted")
   if time.monotonic()>=deadline:raise TimeoutError("original module deadline")
   time.sleep(.01)
  assert child.returncode==0,("source module returned",child.returncode)
  assert time.monotonic()<deadline
 except BaseException as error:
  first=error;row["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
 finally:
  if owner is not None:
   try:
    row["cleanup"]=owner.cleanup();row["events"]=owner.events
    assert row["cleanup"]["complete"] and row["cleanup"]["observed_echild"] and row["cleanup"]["remaining_children"]==[] and row["cleanup"]["errors"]==[]
    try:os.killpg(child.pid,0)
    except ProcessLookupError:row["process_group_absent"]=True
    else:raise AssertionError("source process group remains")
   except BaseException as error:
    if first is None:first=error;row["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    else:row.setdefault("additional_errors",[]).append(repr(error))
   finally:owner.close()
 try:
  row["returncode"]=None if child is None else child.returncode
  row["stdout"]=pin(read(folder/"controls.stdout")[0])
  stderr=read(folder/"controls.stderr")[0];row["stderr"]=pin(stderr)
  actual=[]
  for line in stderr.decode().splitlines():
   match=re.fullmatch(r"(test_\w+) \(__main__\.(\w+)\.\1\) \.\.\. (ok|FAIL|ERROR|skipped.*)",line)
   if match:actual.append((match[2],match[1],match[3]))
  row["actual_test_ids"]=actual
  assert len(actual)==count and sorted((c,n) for c,n,s in actual)==expected and all(s=="ok" for c,n,s in actual)
  assert re.search(("Ran "+str(count)+r" tests in [0-9.]+s\s+OK\s*\Z").encode(),stderr)
  if first is None:row["status"]="SOURCE_CONTROLS_PASS"
 except BaseException as error:
  if first is None:first=error;row["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
  else:row.setdefault("additional_errors",[]).append(repr(error))
 row["elapsed_seconds"]=time.monotonic()-row["started_monotonic"]
 save(folder/"report.json",row);report["groups"].append(row)
 print(json.dumps({"group":label,"status":row["status"],"error":row.get("error"),"tests":count}),flush=True)
 if first is not None:
  report["first_error"]=row.get("error")
  break
after=snapshot(ROOT);retained_after=snapshot(RETAINED)
save(ACTUAL/"source-after.json",after);save(ACTUAL/"retained-after.json",retained_after)
report.update(source_after=after,retained_after=retained_after,source_unchanged=before==after,
 retained_unchanged=retained_before==retained_after,elapsed_seconds=time.monotonic()-started)
if len(report["groups"])==2 and all(r["status"]=="SOURCE_CONTROLS_PASS" for r in report["groups"]) and before==after and retained_before==retained_after and time.monotonic()<whole:
 report["status"]="SOURCE_CONTROLS_PASS";report["tests_passed"]=64
save(ACTUAL/"report.json",report)
print(json.dumps({"status":report["status"],"tests_passed":report.get("tests_passed",0),
 "report":pin(read(ACTUAL/"report.json")[0]),"actual":str(ACTUAL),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
raise SystemExit(0 if report["status"]=="SOURCE_CONTROLS_PASS" else 1)
