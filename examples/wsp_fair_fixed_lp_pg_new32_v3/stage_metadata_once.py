from pathlib import Path,PurePosixPath
import ast,base64,datetime,hashlib,json,os,resource,signal,sys,time
def need(x,m):
 if not x:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def sync(p):
 d=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)
def timeout(a,b):raise TimeoutError("staging wall limit")
os.umask(0o077);resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(20,25))
signal.signal(signal.SIGALRM,timeout);signal.alarm(45);t=time.perf_counter();c=time.process_time()
raw=sys.stdin.buffer.read(1048577)
need(len(raw)==659557 and sha(raw)=="d5a45e525cfc562aad3c9fb8dbb1281b7752506fdc44861e8e79740cd324e6d3","packet identity")
p=json.loads(raw);root=Path("/home/qian-qi/wsp_fair_fixed_lp_pg_new32_20261215_5177_v3")
need(p["root"]==str(root) and len(p["files"])==25,"fixed root and count")
decoded=[];seen=set()
for i in p["files"]:
 n=i["path"];r=PurePosixPath(n);b=base64.b64decode(i["data_base64"],validate=True)
 need(n not in seen and not r.is_absolute() and ".." not in r.parts and str(r)==n,"relative member")
 need(len(b)==i["bytes"] and len(b)<=1048576 and sha(b)==i["sha256"],"member identity")
 if n.endswith(".py"):ast.parse(b,filename=n)
 seen.add(n);decoded.append((n,b,i["sha256"]))
root.mkdir(mode=0o700,exist_ok=False);sync(root.parent)
for n in ["source_v3","inputs"]:(root/n).mkdir(mode=0o700,exist_ok=False)
files={}
for n,b,h in decoded:
 with (root/n).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 x=(root/n).read_bytes();need(len(x)==len(b) and sha(x)==h,"readback")
 files[n]={"bytes":len(b),"sha256":h}
for n in ["source_v3","inputs","."]:sync(root/n)
code=sys.orig_argv[sys.orig_argv.index("-c")+1]
receipt={"schema":"new32-endpoint-v3-byte-staging-v1","status":"STAGED_ONLY_NO_SCIENCE","utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"packet":{"bytes":len(raw),"sha256":sha(raw)},"stage_script_sha256":sha(code.encode()),"root":str(root),"files":files,"file_count":25,"wall_seconds_before_receipt":time.perf_counter()-t,"CPU_seconds_before_receipt":time.process_time()-c,"checkpoint_JSON_decodes":0,"gzip_decompressions":0,"model_solver_DP_native_build_install":0,"old_inputs_modified":False,"science_dispatched":False}
b=(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
with (root/"STAGE_RECEIPT.json").open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
sync(root);signal.alarm(0)
print(json.dumps({"status":receipt["status"],"receipt":{"bytes":len(b),"sha256":sha(b)},"files":25,"wall_seconds":time.perf_counter()-t}),flush=True)
