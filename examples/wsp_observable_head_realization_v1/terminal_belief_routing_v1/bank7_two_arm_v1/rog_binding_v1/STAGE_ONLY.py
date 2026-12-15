"""Create-only byte staging and metadata checks; never execute BANK7 science."""
from pathlib import Path,PurePosixPath
import ast,hashlib,json,os,resource,shutil,signal,stat,sys,time
ROOT=Path("/home/qian-qi/wsp_bank7_two_arm_20261215_5177_v1")
CARRIER=Path("/home/qian-qi/wsp_bank7_two_arm_20261215_5177_v1.carrier.json")
CARRIER_ID={"bytes":204840,"sha256":"46004a2998718276f77101f465465ac5db391a542d0d96b5c148fbc801973fb7"}
started=time.monotonic();cpu0=time.process_time()
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_CPU,(15,15))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def stop(*_):raise TimeoutError("stage30s alarm")
signal.signal(signal.SIGALRM,stop);signal.alarm(30)
def need(ok,msg):
    if not ok:raise ValueError(msg)
def ident(path,expected,cap=134217728,content=False):
    p=Path(path);need(p.is_absolute() and p.resolve()==p,"absolute nonlink input")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size==expected["bytes"]
            and a.st_size<=cap,"metadata file size")
        hh=hashlib.sha256();parts=[]
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                b=f.read(1048576)
                if not b:break
                hh.update(b)
                if content:parts.append(b)
        z=os.fstat(fd)
        sid=lambda q:(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns,q.st_ctime_ns)
        need(sid(a)==sid(z) and hh.hexdigest()==expected["sha256"],"stable file SHA")
        return b"".join(parts) if content else {"bytes":a.st_size,"sha256":hh.hexdigest()}
    finally:os.close(fd)
def write_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
def save(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    need(len(raw)<=65536,"stage report cap");write_new(ROOT/name,raw)
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
    raw=ident(CARRIER,CARRIER_ID,1048576,True);bundle=json.loads(raw)
    need(bundle["schema"]=="bank7-byte-stage-carrier-v1" and bundle["root"]==str(ROOT),"carrier schema/root")
    need(len(bundle["files"])==26,"exact stage file count")
    need(shutil.disk_usage(ROOT.parent).free>=268435456,"256MiB output filesystem admission")
    ROOT.mkdir(mode=0o700,exist_ok=False)
    for name in ("source_v1","control","private_vendor"):(ROOT/name).mkdir(mode=0o700)
    save("STAGE_STARTED.json",{"carrier":CARRIER_ID,"scientific_calls":0,"qualification_replays":0})
    report={"schema":"bank7-ROG-stage-result-v1","status":"FAILED","scientific_calls":0,
        "qualification_replays":0,"original_array_decodes":0,"model_calls":0,"DP_calls":0,
        "root":str(ROOT),"files":{},"original_files":{},"dependencies":{}}
    try:
        seen=set();ast_count=0
        for row in bundle["files"]:
            rel=PurePosixPath(row["path"])
            need(not rel.is_absolute() and len(rel.parts)==2 and ".." not in rel.parts
                and rel.parts[0] in ("source_v1","control","private_vendor") and str(rel) not in seen,"stage whitelist")
            seen.add(str(rel));data=row["content"].encode()
            need(len(data)==row["bytes"] and len(data)<=1048576
                and hashlib.sha256(data).hexdigest()==row["sha256"],"carrier member bytes")
            if rel.suffix==".py":ast.parse(row["content"],filename=str(rel));ast_count+=1
            write_new(ROOT/str(rel),data)
            report["files"][str(rel)]=ident(ROOT/str(rel),row,1048576)
        binding=json.loads((ROOT/"control/ACTUAL_BINDING.json").read_bytes())
        pins=json.loads((ROOT/"source_v1/INPUT_PINS.json").read_bytes())
        seal_raw=(ROOT/"source_v1/SOURCE_SEAL.json").read_bytes()
        need(hashlib.sha256(seal_raw).hexdigest()=="1e8e8d8129e622c0f8915f04393292fc78896bcf87f2ad8919d56e08e182bac3","unchanged qualified seal")
        seal=json.loads(seal_raw);need(len(seal["files"])==13,"13 original sealed members")
        for name,pin in seal["files"].items():ident(ROOT/"source_v1"/name,pin,1048576)
        for name,pin in pins["vendor_sources"].items():ident(ROOT/"private_vendor"/name,pin,1048576)
        q=binding["qualification_receipt"];qq=json.loads(ident(q["path"],q["identity"],65536,True))
        need(qq["status"]=="PASS" and len(qq["cases"])==10 and qq["source_seal_sha256"]==binding["source_seal_sha256"],"original qualification receipt, no rerun")
        manifest_raw=ident(binding["original_manifest"],pins["original_manifest"],65536,True)
        manifest=json.loads(manifest_raw)
        need(len(manifest["files"])==232 and all(manifest["files"][n]==p for n,p in pins["files"].items()),"original selected230 metadata")
        report["original_files"][binding["original_manifest"]]=pins["original_manifest"]
        report["original_files"][binding["private_zip"]]=ident(binding["private_zip"],pins["private_zip"])
        report["original_files"][binding["parent_gzip"]]=ident(binding["parent_gzip"],pins["parent_gzip"],1048576)
        for name,pin in pins["files"].items():
            if not name.startswith("private/"):
                path=Path(binding["public_root"])/name
                report["original_files"][str(path)]=ident(path,pin,16777216)
        env=json.loads((ROOT/"control/NUMERIC_BINDING.json").read_bytes())
        need(env["python"]["path"]==sys.executable,"exact stage interpreter")
        dependencies={v["path"]:v for v in [env["python"],env["numpy_module"],env["numpy_extension"],*env["selected_loaded_libraries"]]}
        for path,pin in dependencies.items():report["dependencies"][path]=ident(path,pin)
        need(not (ROOT/"run_v1").exists() and not (ROOT/"control/owner_v1").exists(),"no scientific output or claim created")
        report.update(status="STAGED_BYTES_ONLY",ast_parsed=ast_count,source_files=14,
            restored_private_vendor_files=3,original_public_files=38,private_ZIP_full_hash_verified=True,
            checkpoint_bytes_hashed_only=True,private_arrays_decoded=0,
            source_seal_sha256=hashlib.sha256(seal_raw).hexdigest(),
            scientific_attempt_created=False,available_disk_bytes=shutil.disk_usage(ROOT).free,
            CPU_affinity=sorted(os.sched_getaffinity(0)),elapsed_seconds=time.monotonic()-started,
            CPU_seconds=time.process_time()-cpu0)
        rid=save("STAGE_RECEIPT.json",report)
        print(json.dumps({"status":report["status"],"receipt":str(ROOT/"STAGE_RECEIPT.json"),
            "receipt_identity":rid,"elapsed_seconds":report["elapsed_seconds"],
            "model_calls":0,"DP_calls":0,"qualification_replays":0},sort_keys=True),flush=True)
        return 0
    except BaseException as exc:
        report.update(error_type=type(exc).__name__,error=str(exc),elapsed_seconds=time.monotonic()-started)
        save("STAGE_FAILED.json",report)
        raise
    finally:signal.alarm(0)
if __name__=="__main__":
    raise SystemExit(main())
