"""Install one pinned wheel closure in an owned venv; zero model/framework calls."""
from pathlib import Path
import ctypes,hashlib,importlib.metadata as md,json,os,resource,signal,subprocess,sys,time,traceback,zipfile
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):
 h=hashlib.sha256()
 with Path(p).open("rb") as f:
  for b in iter(lambda:f.read(4*1024**2),b""):h.update(b)
 return h.hexdigest()
def need(x,m):
 if not x:raise ValueError(m)
def main():
 need(len(sys.argv)==3 and sys.flags.isolated and sys.dont_write_bytecode,"BOUND_ISOLATED_ENTRY")
 raw=Path(sys.argv[1]).read_bytes();need(sha(raw)==sys.argv[2],"CONFIG_SHA");p=json.loads(raw)
 need(p["event"]=="wsp4e1f-qwen-rtx4060-isolated-runtime-install-20261220-v1","EVENT")
 need(digest(__file__)==p["source_sha256"],"SOURCE_PIN")
 need(str(Path(sys.executable).resolve())==p["python"]["path"] and digest(sys.executable)==p["python"]["sha256"],"PYTHON_PIN")
 need(md.version("pip")=="24.0","PIP24")
 for k,w in [(resource.RLIMIT_CPU,(600,601)),(resource.RLIMIT_AS,(4*1024**3,)*2),(resource.RLIMIT_FSIZE,(2*1024**3,)*2),(resource.RLIMIT_CORE,(0,0))]:
  old=resource.getrlimit(k);v=tuple(y if x==resource.RLIM_INFINITY else min(x,y) for x,y in zip(old,w));resource.setrlimit(k,(min(v),v[1]))
 inputs={}
 for name,item in p["inputs"].items():
  b=Path(item["path"]).read_bytes();need(len(b)==item["bytes"] and sha(b)==item["sha256"],"INPUT_"+name);inputs[name]=b
 lock=json.loads(inputs["lock"]);sizes=json.loads(inputs["sizes"]);post=json.loads(inputs["postcheck"])
 need(post["status"]=="COMPLETE_POSTCHECK_SAVED_METADATA_ONLY" and post["original_failure_preserved"] is True,"POSTCHECK")
 need(sizes["status"]=="COMPLETE_HEAD_ONLY" and sizes["total_expected_wheel_bytes"]==3063753364,"HEAD_SIZES")
 rows=lock["packages"];byname={x["name"]:x for x in sizes["packages"]};need(len(rows)==len(byname)==59,"EXACT_PACKAGE_COUNT")
 for x in rows:need(all(x[k]==byname[x["name"]][k] for k in ("name","version","url","sha256")),"SIZE_LOCK_BINDING")
 root=Path(p["root"]);fs=os.statvfs(root.parent);need(fs.f_bavail*fs.f_frsize>=16*1024**3,"INITIAL_FREE_DISK")
 os.umask(0o077);root.mkdir()
 for n in ("wheels","tmp","logs","cache"):(root/n).mkdir()
 def put(name,obj):
  b=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
  with (root/name).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
  return {"path":name,"bytes":len(b),"sha256":sha(b)}
 (root/"CONFIG.json").write_bytes(raw)
 for n,b in inputs.items():(root/(n+".original.json")).write_bytes(b)
 (root/"requirements.direct.txt").write_text("".join(x["name"]+" @ "+x["url"]+" --hash=sha256:"+x["sha256"]+"\n" for x in rows))
 (root/"requirements.offline.txt").write_text("".join(x["name"]+"=="+x["version"]+" --hash=sha256:"+x["sha256"]+"\n" for x in rows))
 put("INTENT.json",{"event":p["event"],"configuration_sha256":sha(raw),"expected_packages":59,"expected_wheel_bytes":3063753364,"automatic_retry":False,"global_environment_modified":False,"framework_imports":0,"GPU_calls":0,"model_calls":0,"metadata_event_failure_preserved":True})
 env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1","PIP_CONFIG_FILE":"/dev/null","PIP_DISABLE_PIP_VERSION_CHECK":"1","PIP_NO_INPUT":"1","PIP_NO_CACHE_DIR":"1","TMPDIR":str(root/"tmp"),"XDG_CACHE_HOME":str(root/"cache"),"CUDA_VISIBLE_DEVICES":"","HF_HUB_OFFLINE":"1"}
 start=time.monotonic();stages=[];result={"status":"FAILED_NO_RETRY","event":p["event"]};libc=ctypes.CDLL(None,use_errno=True)
 def run(name,argv,seconds):
  began=time.monotonic();parent=os.getpid();child=None;code=None;failure=None
  def guard():
   if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(117)
  put(name+"_INTENT.json",{"argv":argv,"wall_seconds":seconds,"automatic_retry":False})
  try:
   with (root/"logs"/(name+".stdout")).open("xb") as out,(root/"logs"/(name+".stderr")).open("xb") as err:
    child=subprocess.Popen(argv,env=env,cwd=root,stdout=out,stderr=err,stdin=subprocess.DEVNULL,start_new_session=True,preexec_fn=guard)
    while child.poll() is None:
     if time.monotonic()-began>seconds:raise TimeoutError(name+"_WALL")
     fs=os.statvfs(root);need(fs.f_bavail*fs.f_frsize>=3*1024**3,"FREE_DISK_3G")
     need(all((root/"logs"/(name+"."+s)).stat().st_size<=8*1024**2 for s in ("stdout","stderr")),"LOG_CAP")
     time.sleep(.5)
    code=child.wait(timeout=5);need(time.monotonic()-began<=seconds,"FINAL_STAGE_WALL");need(code==0,name+"_EXIT_"+str(code))
  except BaseException as e:failure=repr(e);raise
  finally:
   if child is not None and child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=10)
   if child is not None:code=child.returncode
   entry={"name":name,"exit_code":code,"error":failure,"wall_seconds":time.monotonic()-began,"child_reaped":child is not None and child.poll() is not None}
   stages.append(entry);put(name+"_RETURN.json",entry)
 try:
  pip=[sys.executable,"-I","-B","-m","pip","--disable-pip-version-check","--no-input","--no-cache-dir","--timeout","30","--retries","0"]
  run("DOWNLOAD",pip+["download","--no-index","--no-deps","--require-hashes","--only-binary=:all:","--dest",str(root/"wheels"),"-r",str(root/"requirements.direct.txt")],2700)
  need({f.name for f in (root/"wheels").iterdir()}=={x["filename"] for x in sizes["packages"]},"EXACT_WHEELHOUSE")
  verified=[];unpacked=0;members=0
  for row in rows:
   item=byname[row["name"]];path=root/"wheels"/item["filename"]
   need(path.is_file() and not path.is_symlink() and path.stat().st_size==item["bytes"] and digest(path)==row["sha256"],"EXACT_WHEEL_SHA")
   with zipfile.ZipFile(path) as z:
    infos=z.infolist();extent=sum(x.file_size for x in infos);need(all(x.file_size<=2*1024**3 for x in infos),"SINGLE_UNPACKED_FILE")
   unpacked+=extent;members+=len(infos);verified.append({"name":row["name"],"filename":item["filename"],"bytes":item["bytes"],"sha256":row["sha256"],"uncompressed_bytes":extent,"members":len(infos)})
  need(unpacked<=9*1024**3 and members<=200000 and unpacked+3063753364<=12*1024**3,"UNPACKED_BOUND")
  fs=os.statvfs(root);need(fs.f_bavail*fs.f_frsize>=unpacked+3*1024**3,"DISK_FOR_INSTALL")
  put("VERIFIED_WHEELS.json",{"packages":verified,"total_bytes":3063753364,"uncompressed_bytes":unpacked,"members":members})
  run("VENV",[sys.executable,"-I","-B","-m","venv","--copies",str(root/"venv")],90)
  py=str(root/"venv/bin/python")
  run("OFFLINE_INSTALL",[py,"-I","-B","-m","pip","--disable-pip-version-check","--no-input","--no-cache-dir","install","--no-index","--find-links",str(root/"wheels"),"--no-deps","--require-hashes","--only-binary=:all:","--no-compile","--report",str(root/"OFFLINE_INSTALL_REPORT.json"),"-r",str(root/"requirements.offline.txt")],900)
  verifier="""from pathlib import Path
import hashlib,importlib.metadata as md,json,sys
r=Path(sys.argv[1]);cfg=json.loads((r/'CONFIG.json').read_text());lock=json.loads((r/'lock.original.json').read_text())
versions={x['name']:md.version(x['name']) for x in lock['packages']}
assert all(versions[x['name']]==x['version'] for x in lock['packages'])
d=md.distribution('transformers');observed={}
for rel,h in cfg['model_source_pins'].items():
 b=Path(d.locate_file(rel)).read_bytes();assert hashlib.sha256(b).hexdigest()==h;observed[rel]={'bytes':len(b),'sha256':h}
assert Path(sys.prefix)==r/'venv'
assert not any(n.split('.')[0] in {'torch','numpy','transformers','safetensors'} for n in sys.modules)
print(json.dumps({'status':'METADATA_AND_SOURCE_PINS_MATCH','versions':versions,'model_source_files':observed,'sys_prefix':sys.prefix,'python':sys.version,'framework_imports':0,'GPU_calls':0,'model_calls':0}))
"""
  (root/"verify_installed_metadata.py").write_text(verifier)
  run("VERIFY_METADATA",[py,"-I","-B",str(root/"verify_installed_metadata.py"),str(root)],90)
  run("PIP_CHECK",[py,"-I","-B","-m","pip","--disable-pip-version-check","check"],60)
  result.update(status="COMPLETE_ISOLATED_RUNTIME_INSTALLED_NOT_MODEL_QUALIFIED",packages_installed=59,venv_python=py,verified_wheel_bytes=3063753364,uncompressed_wheel_bytes=unpacked,framework_imports=0,GPU_calls=0,model_calls=0,global_environment_modified=False)
 except BaseException as e:result.update(error=repr(e),traceback=traceback.format_exc())
 ru=resource.getrusage(resource.RUSAGE_SELF);ch=resource.getrusage(resource.RUSAGE_CHILDREN);fs=os.statvfs(root)
 result.update(stages=stages,owner_CPU_seconds=ru.ru_utime+ru.ru_stime,reaped_child_CPU_seconds=ch.ru_utime+ch.ru_stime,wall_seconds=time.monotonic()-start,peak_child_RSS_bytes=ch.ru_maxrss*1024,free_disk_bytes=fs.f_bavail*fs.f_frsize,automatic_retry=False)
 pin=put("INSTALL_RESULT.json",result);print(json.dumps({"status":result["status"],"error":result.get("error"),"result":pin,"wall_seconds":result["wall_seconds"],"venv_python":result.get("venv_python")}),flush=True)
 return 0 if result["status"]=="COMPLETE_ISOLATED_RUNTIME_INSTALLED_NOT_MODEL_QUALIFIED" else 1
if __name__=="__main__":raise SystemExit(main())
