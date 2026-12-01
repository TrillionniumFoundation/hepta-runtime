# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build one unchanged, source-pinned shipped Runtime under a hard wall budget."""
import hashlib,json,os,pathlib,resource,signal,subprocess,sys,time
SOURCE="d3d75c30719db966b004756f610007a7c723729e"
ROOT=pathlib.Path(sys.argv[1]).resolve()
OUT=pathlib.Path(sys.argv[2]).resolve()
OUT.mkdir(parents=True,exist_ok=True)
def digest(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  for part in iter(lambda:f.read(65536),b""):h.update(part)
 return h.hexdigest()
def run(argv):
 return subprocess.check_output(argv,cwd=ROOT,text=True).strip()
head=run(["git","rev-parse","HEAD"])
if head!=SOURCE:raise SystemExit("SOURCE_HEAD_MISMATCH")
pins={}
for p in [ROOT/"Cargo.toml",ROOT/"Cargo.lock",*sorted((ROOT/"src").rglob("*")),*sorted((ROOT/"vendor"/"ruzstd").rglob("*"))]:
 if p.is_file():
  name=str(p.relative_to(ROOT))
  if p.is_symlink():raise SystemExit("SYMLINK_SOURCE")
  pins[name]={"bytes":p.stat().st_size,"sha256":digest(p)}
(OUT/"SOURCE_PINS.json").write_text(json.dumps(pins,sort_keys=True,indent=2)+"\n")
command=["cargo","+1.95.0","build","--locked","--release","--bin","hepta-runtime","--jobs","1"]
versions={name:run([name,"+1.95.0","--version","--verbose"]) for name in ["rustc","cargo"]}
(OUT/"SOURCE.json").write_text(json.dumps({"source_commit":head,"source_tree":run(["git","rev-parse","HEAD^{tree}"]),"source_pins_sha256":digest(OUT/"SOURCE_PINS.json"),"versions":versions,"command":command,"release_profile":"unchanged Cargo.toml","build_wall_limit_seconds":900,"qualification":"build only; not the full repository CI/release gate"},sort_keys=True,indent=2)+"\n")
start=time.perf_counter()
before=resource.getrusage(resource.RUSAGE_CHILDREN)
timed_out=False
with (OUT/"BUILD.log").open("wb") as log:
 process=subprocess.Popen(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 try:code=process.wait(timeout=900)
 except subprocess.TimeoutExpired:
  timed_out=True
  os.killpg(process.pid,signal.SIGKILL)
  code=process.wait()
after=resource.getrusage(resource.RUSAGE_CHILDREN)
report={"source_commit":head,"exit_code":code,"timed_out":timed_out,"wall_seconds":time.perf_counter()-start,"cpu_user_seconds":after.ru_utime-before.ru_utime,"cpu_system_seconds":after.ru_stime-before.ru_stime,"children_peak_rss_kib":after.ru_maxrss,"log_sha256":digest(OUT/"BUILD.log"),"source_unchanged":not bool(run(["git","status","--porcelain","--untracked-files=no"]))}
binary=ROOT/"target"/"release"/"hepta-runtime"
if code==0 and report["source_unchanged"]:
 import shutil
 shutil.copyfile(binary,OUT/"hepta-runtime")
 report["binary"]={"path":"hepta-runtime","bytes":binary.stat().st_size,"sha256":digest(binary)}
(OUT/"BUILD_RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
raise SystemExit(0 if code==0 and report["source_unchanged"] else 1)
