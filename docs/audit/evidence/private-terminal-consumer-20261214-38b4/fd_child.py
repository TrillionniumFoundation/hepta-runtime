import errno,json,os,pathlib,resource,sys,time,traceback
p=json.load(sys.stdin);root=pathlib.Path(p["root"]);root.mkdir(mode=0o700)
deep=root
for index in range(16):
 deep=deep/("d"+str(index));deep.mkdir(mode=0o700)
for name in ("runtime","jobs","fd-control-38b4"):
 deep=deep/name;deep.mkdir(mode=0o700)
scope={"__name__":"hia_fd_control","DIRECTORY_SOURCE":p["directory"]}
exec(compile(p["source"],"<retained-consumer>","exec"),scope)
soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE,(min(96,hard),hard))
before=len(os.listdir("/proc/self/fd"));job=None
result={"scope":"real descriptor controls; no cgroup, helper, native ledger or Worker"}
try:
 job=scope["OriginalJob"]({"job_dir":str(deep)},time.monotonic()+10)
 job.acquire();initial=len(os.listdir("/proc/self/fd"));counts=[]
 for i in range(100):
  job.check();counts.append(len(os.listdir("/proc/self/fd")))
 result.update(status="PASS",calls=100,initial_fds=initial,max_fds=max(counts),constant=max(counts)==min(counts)==initial)
except OSError as e:
 result.update(status="EMFILE" if e.errno==errno.EMFILE else "ERROR",error=repr(e))
except BaseException:
 result.update(status="ERROR",error=traceback.format_exc())
finally:
 if job is not None:job.close()
 result.update(before_fds=before,after_fds=len(os.listdir("/proc/self/fd")))
print(json.dumps(result))
