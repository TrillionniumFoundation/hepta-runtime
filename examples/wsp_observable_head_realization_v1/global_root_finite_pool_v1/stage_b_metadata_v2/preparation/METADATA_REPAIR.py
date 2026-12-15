"""One isolated official dependency install plus frozen metadata capture; no science."""
from pathlib import Path
import contextlib,hashlib,io,json,os,resource,signal,subprocess,sys,time,traceback
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(root,n,b):
    with (root/n).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(root);return ident(b)
def pinned(path,pin,cap):
    p=Path(path);st=p.stat();need(p.is_file() and not p.is_symlink() and st.st_size<=cap,"bounded regular source")
    b=p.read_bytes();need(ident(b)=={k:pin[k] for k in ("bytes","sha256")},"exact bytes "+str(p));return b
def process(pid):
    tail=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
    return {"pid":pid,"start_ticks":int(tail[19]),"pid_namespace":os.readlink(f"/proc/{pid}/ns/pid")}
def load_config(raw,sha):
    need(len(raw)<=131072 and hashlib.sha256(raw).hexdigest()==sha,"frozen config")
    c=json.loads(raw);need(c["schema"]=="root12-isolated-threadpool-metadata-v2","schema")
    need(c["upstream"]["commit"]=="d5bf10bcf90d9a8a315fe9496fb1bc97007d2fea" and c["upstream"]["version"]=="3.6.0","official fixed dependency")
    py=Path(c["python"]["path"]);pinned(py,c["python"],32*1024**2)
    need(Path(sys.executable).resolve()==py.resolve(),"same exact interpreter")
    return c
def child(root,sha):
    begin=time.monotonic();cpu=time.process_time()
    os.sched_setaffinity(0,{0});resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(15)
    raw=(root/"CONFIG.json").read_bytes();c=load_config(raw,sha)
    try:
        source=Path(c["source_directory"]);sb=pinned(source/"SOURCE_SEAL.json",c["source_seal"],16384);seal=json.loads(sb)
        need({p.name for p in source.iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"},"exact sealed directory")
        for n,pin in seal["files"].items():pinned(source/n,pin,1024*1024)
        owner=json.loads(pinned(c["stage_a_owner"]["path"],c["stage_a_owner"],16384))
        need(owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"] and owner["exit_code"]==0,"Stage A already reaped")
        support=root/"support";support.mkdir(mode=0o700,exist_ok=False);sync(root)
        need(set(c["upstream"]["files"])=={"threadpoolctl.py","LICENSE","README.md","pyproject.toml"},"official complete selected source/license set")
        stored={}
        for n,item in c["upstream"]["files"].items():
            b=item["content"].encode();need(ident(b)=={k:item[k] for k in ("bytes","sha256")},"upstream byte identity")
            stored[n]=save(support,n,b)
        provenance={k:v for k,v in c["upstream"].items() if k!="files"}
        provenance["files"]={n:{k:v for k,v in x.items() if k!="content"} for n,x in c["upstream"]["files"].items()}
        provenance["side_effect_boundary"]="Official import may set process-local KMP_DUPLICATE_LIB_OK=True via setdefault; no thread limits/setter API requested. Only current OpenBLAS getter/introspection path is accepted."
        save(support,"PROVENANCE.json",enc(provenance))
        sys.path[:0]=[str(source),str(support),c["deps"]]
        before=os.environ.get("KMP_DUPLICATE_LIB_OK")
        from describe_runtime import main as describe
        sys.argv=["describe_runtime.py","--cpu","0"];out=io.StringIO()
        save(root,"CAPTURE_INTENT.json",enc({"describe_runtime_calls_upper_bound":1,"source_seal":c["source_seal"],"dependency_path":str(support),"model_DP_solver_HIA_calls":0,"Hepta_array_reads":0}))
        with contextlib.redirect_stdout(out):describe()
        text=out.getvalue();profile=json.loads(text);d=profile["numerical_contract"]
        import threadpoolctl
        need(Path(threadpoolctl.__file__).resolve()==support/"threadpoolctl.py" and threadpoolctl.__version__=="3.6.0","isolated API provenance")
        need(profile["kind"]=="root-observed-runtime-manifest" and d["python"]==[3,12,16]
             and d["numpy"]==c["numpy_version"] and d["numpy_core"]==c["numpy_core"]
             and d["affinity"]==[0] and d["byteorder"]=="little" and d["pointer_bits"]==64
             and d["machine"]=="x86_64" and d["threadpool_images"]==c["expected_threadpool_images"],"bound core and BLAS images")
        need(len(d["threadpool_apis"])==1 and d["threadpool_apis"][0]["internal_api"]=="openblas"
             and d["threadpool_apis"][0]["num_threads"]==1,"exactly current single-thread OpenBLAS")
        elapsed=time.monotonic()-begin;need(elapsed<14,"metadata acceptance elapsed")
        pin=save(root,"PROFILE.json",text.encode())
        receipt={"status":"COMPLETE_OFFICIAL_ISOLATED_METADATA","profile":pin,"source_seal":c["source_seal"],
          "config":ident(raw),"python":c["python"],"deps":c["deps"],"new_support_directory":str(support),
          "upstream_commit":c["upstream"]["commit"],"support_files":stored,
          "KMP_DUPLICATE_LIB_OK_before":before,"KMP_DUPLICATE_LIB_OK_after":os.environ.get("KMP_DUPLICATE_LIB_OK"),
          "scope":"metadata only; official source import and BLAS getter introspection, no model/data/DP",
          "actual_describe_runtime_calls":1,"new_qualification":0,"Hepta_array_reads":0,
          "model_DP_solver_HIA_calls":0,"previous_failed_metadata":c["previous_failed_metadata"],
          "whole_OCI_image_claim":False,"wall_seconds":elapsed,"CPU_seconds":time.process_time()-cpu}
        recpin=save(root,"RECEIPT.json",enc(receipt))
        print(json.dumps({"status":receipt["status"],"profile":pin,"receipt":recpin,"wall_seconds":elapsed}),flush=True)
    except BaseException:
        try:save(root,"FAILURE.json",enc({"status":"METADATA_FAILED_NO_SCIENCE","traceback":traceback.format_exc(),"no_retry":True}))
        except BaseException:pass
        raise
    finally:signal.alarm(0)
def main():
    os.umask(0o077)
    if sys.argv[1]=="--child":return child(Path(sys.argv[2]),sys.argv[3])
    begin=time.monotonic();resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));os.sched_setaffinity(0,{0})
    packetraw=sys.stdin.buffer.read(262145);need(len(packetraw)<=262144 and hashlib.sha256(packetraw).hexdigest()==sys.argv[1],"exact transport packet")
    packet=json.loads(packetraw);raw=packet["config"].encode();c=load_config(raw,packet["config_sha256"])
    src=packet["source"].encode();need(ident(src)==packet["source_identity"],"source identity")
    root=Path(c["root"]);need(root==Path("/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_metadata_v2"),"fresh task-owned destination")
    root.mkdir(mode=0o700,exist_ok=False);sync(root.parent)
    save(root,"CONFIG.json",raw);save(root,"METADATA_REPAIR.py",src)
    intent={"schema":"root12-metadata-owner-intent-v2","packet":ident(packetraw),"source":ident(src),"config":ident(raw),
      "owner_identity":process(os.getpid()),"possible_child_launches":1,"no_retry":True,"wait_seconds":18,"reap_seconds":2,
      "scope":"isolated official dependency and one metadata capture; no Stage B science"}
    save(root,"OWNER_INTENT.json",enc(intent));p=None;rc=None;error=None;reaped=False
    try:
        with (root/"metadata.stdout").open("xb") as out,(root/"metadata.stderr").open("xb") as err:
            p=subprocess.Popen([c["python"]["path"],"-I","-B",str(root/"METADATA_REPAIR.py"),"--child",str(root),packet["config_sha256"]],cwd=root,stdout=out,stderr=err,start_new_session=True,env=dict(os.environ))
            save(root,"CHILD_STARTED.json",enc({"identity":process(p.pid),"elapsed":time.monotonic()-begin}))
            try:rc=p.wait(timeout=max(0.,begin+18-time.monotonic()))
            except subprocess.TimeoutExpired:
                error="METADATA_CHILD_TIMEOUT";os.killpg(p.pid,signal.SIGKILL);rc=p.wait(timeout=2)
            reaped=p.poll() is not None
            out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
        if time.monotonic()>begin+20:error="OWNER_COMPLETION_LATE"
        if rc==0 and error is None:
            need((root/"RECEIPT.json").is_file(),"success requires actual receipt")
            r=json.loads((root/"RECEIPT.json").read_bytes())
            pinned(root/"PROFILE.json",r["profile"],65536);need(r["status"]=="COMPLETE_OFFICIAL_ISOLATED_METADATA","receipt status")
    except BaseException:
        error=traceback.format_exc()
        if p is not None and p.poll() is None:
            os.killpg(p.pid,signal.SIGKILL)
            try:rc=p.wait(timeout=2);reaped=True
            except BaseException:pass
    receipt={"status":"SUCCEEDED_METADATA_ONLY" if rc==0 and error is None else "FAILED_OR_INDETERMINATE_METADATA",
      "exit_code":rc,"reaped":reaped,"error":error,"child_started":p is not None,"wall_seconds":time.monotonic()-begin,
      "packet":ident(packetraw),"source":ident(src),"config":ident(raw),"no_retry":True,"model_DP_solver_HIA_calls":0}
    save(root,"OWNER_RESULT.json",enc(receipt));print(json.dumps(receipt),flush=True)
    if receipt["status"]!="SUCCEEDED_METADATA_ONLY":raise SystemExit(1)
if __name__=="__main__":main()
