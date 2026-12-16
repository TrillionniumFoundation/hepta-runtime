import hashlib,json,os,resource,signal,subprocess,sys,time
from pathlib import Path
signal.alarm(40)
root=Path("/Users/qianqi/wsp_f64_mac_resource_probe_20261215_5177_v1")
root.mkdir(mode=0o700,exist_ok=False)
tasks=[("CPU",resource.RLIMIT_CPU,180,900),("AS",resource.RLIMIT_AS,536870912,2147483648),("FSIZE",resource.RLIMIT_FSIZE,536870912,536870912)]
rows=[]
for name,code,soft,hard in tasks:
 script="import json,resource,sys\nk=int(sys.argv[1]);w=(int(sys.argv[2]),int(sys.argv[3]));r={'before':resource.getrlimit(k),'wanted':w}\ntry:\n resource.setrlimit(k,w);r.update(after=resource.getrlimit(k),accepted=True)\nexcept BaseException as e:r.update(accepted=False,error_type=type(e).__name__,error=str(e))\nprint(json.dumps(r))\n"
 p=subprocess.run([sys.executable,"-I","-B","-c",script,str(code),str(soft),str(hard)],capture_output=True,timeout=5,check=False)
 rows.append({"resource":name,"child_returncode":p.returncode,"result":json.loads(p.stdout),"stderr":p.stderr.decode()})
p=subprocess.run(["/bin/ps","-o","vsz=,rss=","-p",str(os.getpid())],capture_output=True,timeout=5,check=False)
result={"schema":"wsp-f64-mac-resource-probe-v1","status":"COMPLETE","python":sys.executable,"pid":os.getpid(),"resource_RLIM_INFINITY":resource.RLIM_INFINITY,"original_stage_failure":"e6a9680021c26263aaba198a934c40caddc450a26526f2bad13ba87b5b7fe97f","rows":rows,"parent_vsz_rss_KiB_text":p.stdout.decode().strip(),"ps_returncode":p.returncode,"resource_changes_scope":"three new short lived Python children only","Rust_builds":0,"Rust_tests":0,"native_calls":0,"models":0,"parent_limits_unchanged":True}
b=(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n").encode()
with (root/"RESULTS.json").open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
signal.alarm(0)
print(b.decode(),end="")
