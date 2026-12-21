"""Runtime metadata gates for this new official reproduction only."""
import hashlib,importlib.metadata,os,resource,stat,struct,sys,time
from pathlib import Path
from byte_binding import need
NAMES=("numpy","pandas","scipy","pyarrow","threadpoolctl")
ENV={"OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"1","MKL_NUM_THREADS":"1",
     "NUMEXPR_NUM_THREADS":"1","VECLIB_MAXIMUM_THREADS":"1","BLIS_NUM_THREADS":"1",
     "PYTHONDONTWRITEBYTECODE":"1"}
def image(path,cap=268435456):
 p=Path(path).resolve();fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,"rb") as f:
  a=os.fstat(f.fileno());need(stat.S_ISREG(a.st_mode) and a.st_size<=cap,"bounded runtime image")
  h=hashlib.sha256();total=0
  while True:
   b=f.read(1048576)
   if not b:break
   h.update(b);total+=len(b)
  z=os.fstat(f.fileno())
 need(total==a.st_size and all(getattr(a,k)==getattr(z,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable complete runtime image")
 return {"path":str(p),"bytes":total,"sha256":h.hexdigest()}
def metadata():
 packages={}
 for name in NAMES:
  d=importlib.metadata.distribution(name);records={}
  for key in ("METADATA","WHEEL","RECORD"):
   text=d.read_text(key)
   if text is not None:
    b=text.encode();need(len(b)<=4194304,"bounded dependency metadata")
    records[key]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
  packages[name]={"installed":True,"version":d.version,"metadata_records":records}
 return packages
def before_import(expected):
 need(type(expected) is dict and set(expected)=={"packages","python"},"bound dependency observation required")
 need(set(expected["packages"])==set(NAMES),"all five expected packages")
 need(not any(n.split(".")[0] in ("numpy","pandas","scipy","pyarrow","corewsp") for n in sys.modules),"fresh process before scientific imports")
 limits={resource.RLIMIT_CPU:(45,46),resource.RLIMIT_AS:(1073741824,1073741824),
         resource.RLIMIT_FSIZE:(4194304,4194304),resource.RLIMIT_NOFILE:(64,64),resource.RLIMIT_CORE:(0,0)}
 need(all(resource.getrlimit(k)==v for k,v in limits.items()),"unchanged normal private process limits")
 need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64" and sys.byteorder=="little" and struct.calcsize("P")==8,"planned platform")
 need(len(os.sched_getaffinity(0))==1 and os.getpriority(os.PRIO_PROCESS,0)==15,"one CPU and nice15")
 for name,value in ENV.items():os.environ[name]=value
 sys.dont_write_bytecode=True
 actual=metadata();need(actual==expected["packages"],"same complete dependency metadata as admitted new observation")
 exe=image(sys.executable,33554432)
 ep=expected["python"];need(all(exe[k]==ep[k] for k in ("path","bytes","sha256")) and sys.version==ep["version"],"same full Python image")
 return {"packages":actual,"python":exe,"python_version":sys.version,
         "uname":list(os.uname()),"actual_rlimits":{str(k):list(resource.getrlimit(k)) for k in limits},
         "affinity":sorted(os.sched_getaffinity(0)),"nice":15,"environment":dict(ENV),
         "hash_seed_environment_observed":os.environ.get("PYTHONHASHSEED"),
         "no_hash_seed_change_or_claim":True,
         "no_scientific_import_before_this_gate":True,"elapsed_CPU_snapshot_seconds":time.process_time()}
def loaded_profile(stage,base,np,pd,scipy,pa,threadpoolctl):
 pools=threadpoolctl.threadpool_info()
 need(all(x.get("num_threads")==1 for x in pools),"loaded BLAS/OpenMP single thread")
 need(pa.cpu_count()==1 and pa.io_thread_count()==1,"Arrow CPU/IO pool limits")
 names=("numpy","numpy._core._multiarray_umath","pandas","pandas._libs.lib",
        "scipy","scipy.special._ufuncs","pyarrow","pyarrow.lib","threadpoolctl")
 paths={}
 for name in names:
  module=sys.modules.get(name)
  if module is not None and getattr(module,"__file__",None):paths["module:"+name]=module.__file__
 for i,row in enumerate(pools):
  if row.get("filepath"):paths["threadpool:"+str(i)]=row["filepath"]
 need(len(paths)<=32,"bounded selected runtime provenance")
 resolved={name:str(Path(path).resolve()) for name,path in paths.items()}
 unique=sorted(set(resolved.values()))
 need(sum(Path(p).stat().st_size for p in unique)<=1073741824,"bounded complete selected-image I/O before hash")
 by_path={path:image(path) for path in unique}
 imgs={name:by_path[path] for name,path in sorted(resolved.items())}
 return {"stage":stage,"base":base,"imported_versions":{"numpy":np.__version__,"pandas":pd.__version__,"scipy":scipy.__version__,"pyarrow":pa.__version__},
         "selected_images":imgs,"threadpools":pools,"Arrow_CPU_threads":pa.cpu_count(),"Arrow_IO_threads":pa.io_thread_count(),
         "selected_images_are_not_a_complete_OS_dependency_closure":True,"metadata_records_are_not_a_wheel_signature":True}
def verify_images_after(before,after):
 for name,p in before["selected_images"].items():need(after["selected_images"].get(name)==p,"same selected loaded runtime bytes after")
 need(metadata()==before["base"]["packages"],"dependency metadata unchanged after")
 return True

