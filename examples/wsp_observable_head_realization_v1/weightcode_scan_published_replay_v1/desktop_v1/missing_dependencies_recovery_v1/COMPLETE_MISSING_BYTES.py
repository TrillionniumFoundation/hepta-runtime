"""Complete only the missing official installer bytes after a retained Desktop stage timeout."""
import os,sys,json,time,signal,resource,hashlib,stat,tarfile,shutil
from pathlib import Path
SOURCE=Path("/home/qian-qi/wsp_weightcode_scan_replay_desktop_source_20261215_5177_v1")
sys.path.insert(0,str(SOURCE))
from common import ROOT,HERE,relative,read_json,read_bytes,pin,python_identity,require,save_new,write_new,verify_package,verify_checkout,verify_asset_receipt,fsync_dir
from stage_assets import fetch,parse_sums
FAILURE_PIN={"bytes":16422,"sha256":"09bd4526021ffe96d1bbd1a360e6a692ff2d6e93bd32bf172aaf3ddbc612e518"}
SEAL_PIN={"bytes":2752,"sha256":"e2b7a8f494d2f37888bc0875f22c9cdbf5c18d670413926db9ae3442c4624128"}
RECOVERY=ROOT/"asset_recovery_v1"
def alarm(*_):raise TimeoutError("separate missing-byte recovery 240s deadline")
def publish_copy(src,dest,want,mode=0o600):
    require(pin(src,64<<20)==want,"pinned completed dependency")
    if dest.exists():
        require(pin(dest,64<<20)==want,"existing destination differs")
        return "reused_exact_existing"
    require(not dest.is_symlink(),"destination symlink")
    dest.parent.mkdir(parents=True,exist_ok=True)
    require(dest.parent.resolve()==dest.parent,"canonical parent")
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as output,src.open("rb") as inp:
        shutil.copyfileobj(inp,output,1<<20);output.flush();os.fsync(output.fileno())
    fsync_dir(dest.parent);require(pin(dest,64<<20)==want,"published dependency full identity")
    return "create_only_copy"
def get_dependency(label,item,dest,cost):
    want={k:item[k] for k in ("bytes","sha256")}
    original_partial=dest.with_name(dest.name+".partial")
    if dest.exists():
        require(pin(dest,64<<20)==want,"existing completed dependency changed")
        return want,{"kind":"verified_existing_completed_dependency","source":str(dest)}
    require(not dest.is_symlink(),"destination symlink")
    if original_partial.exists():
        partial_pin=pin(original_partial,64<<20)
        cost["retained_original_partials"].append({"path":str(original_partial),**partial_pin})
        if partial_pin==want:
            mode=publish_copy(original_partial,dest,want)
            return want,{"kind":"complete_original_partial_copy","source":str(original_partial),"publication":mode}
    owned=RECOVERY/label
    cost["official_dependency_fetches_started"]+=1
    actual,origin=fetch(item["url"],owned,item["bytes"],item["sha256"],item["bytes"])
    cost["official_dependency_fetches_completed"]+=1
    mode=publish_copy(owned,dest,want)
    return actual,{**origin,"recovery_download":str(owned),"publication":mode}
def main():
    start=time.monotonic();os.umask(0o077)
    require(sys.flags.isolated and sys.dont_write_bytecode,"requires -I -B")
    seal=verify_package();require(seal==SEAL_PIN,"unchanged Desktop18 source")
    image=python_identity();require(pin(ROOT/"STAGE_FAILURE.json",1<<20)==FAILURE_PIN,"retained original failure")
    failed=read_json(ROOT/"STAGE_FAILURE.json")
    require(failed["type"]=="TimeoutError" and failed["scientific_calls"]==0 and len(failed["completed_files"])==21,"exact byte-only failed phase")
    require(not (ROOT/"ASSET_RECEIPT.json").exists() and not (ROOT/"venv").exists() and not RECOVERY.exists(),"no prior completion/setup/recovery")
    require(shutil.disk_usage(ROOT).free>=512<<20,"512MiB free before missing byte recovery")
    require(0 in os.sched_getaffinity(0),"CPU0");os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20));resource.setrlimit(resource.RLIMIT_CPU,(60,61))
    resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,64<<20));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,alarm);signal.alarm(240)
    RECOVERY.mkdir(mode=0o700);fsync_dir(ROOT)
    cost={"official_dependency_fetches_started":0,"official_dependency_fetches_completed":0,"retained_original_partials":[],"model_calls":0,"numpy_imports":0,"program_calls":0,"setup_calls":0}
    save_new(RECOVERY/"INTENT.json",{"failure":FAILURE_PIN,"source_seal":seal,"python":image,"separate_byte_recovery":True,"original_job":"1a27d3c4b28-10ced-1f6e6","original_request_replayed":False,"science_calls":0})
    files=list(failed["completed_files"])
    try:
        contract=read_json(HERE/"DOWNLOAD_CONTRACT.json")
        source=verify_checkout(ROOT/"upstream")
        hf=contract["huggingface"];manifest=hf["manifest"]
        manifest_path=ROOT/"paper_out/downloads/hf"/relative(manifest["path"])
        require(pin(manifest_path,8<<20)=={"bytes":manifest["actual_bytes"],"sha256":manifest["sha256"]},"official HF manifest")
        sums=parse_sums(read_bytes(manifest_path,8<<20));chosen={}
        for prefix in hf["selection_prefixes"]:
            hits={n:s for n,s in sums.items() if n==prefix or n.startswith(prefix)}
            require(hits,"frozen HF selection");chosen.update(hits)
        require(len(chosen)==12,"fixed12 HF assets")
        expected={"downloads/upstream.tar.gz","paper_out/downloads/hf/"+manifest["path"]}
        expected.update("paper_out/downloads/hf/"+n for n in chosen)
        expected.update("paper_out/downloads/scan/"+x["path"] for x in contract["scan"]["files"])
        require(len(expected)==21 and {x["path"] for x in files}==expected,"exact completed namespace")
        for row in files:
            require(pin(ROOT/relative(row["path"]),64<<20)=={k:row[k] for k in ("bytes","sha256")},"original completed asset changed")
        for name,digest in chosen.items():
            require(pin(ROOT/"paper_out/downloads/hf"/relative(name),32<<20)["sha256"]==digest,"selected author SHA")
        wheel=contract["numpy_wheel"];dest=ROOT/"wheels"/wheel["filename"]
        actual,origin=get_dependency("numpy.whl",wheel,dest,cost)
        files.append({"path":str(dest.relative_to(ROOT)),**actual,"origin":origin})
        uv=contract["uv_bootstrap"];archive=ROOT/"downloads"/uv["filename"]
        actual,origin=get_dependency("uv.tar.gz",uv,archive,cost)
        files.append({"path":str(archive.relative_to(ROOT)),**actual,"origin":origin})
        seen=set();total=0;prefix="uv-x86_64-unknown-linux-gnu/"
        with tarfile.open(archive,mode="r|gz") as packed:
            for member in packed:
                name=member.name.rstrip("/")
                if name==prefix.rstrip("/"):require(member.isdir(),"uv root");continue
                require(name.startswith(prefix),"uv prefix");name=name[len(prefix):]
                require(member.isreg() and name in {"uv","uvx","LICENSE-APACHE","LICENSE-MIT"} and name not in seen,"uv fixed member")
                require(0<=member.size<=64<<20,"uv member bound");total+=member.size;require(total<=128<<20,"uv total bound")
                stream=packed.extractfile(member);require(stream is not None,"uv body")
                raw=stream.read(member.size+1);require(len(raw)==member.size,"uv exact body")
                want={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()};dest=ROOT/"tools/uv"/name
                if dest.exists():require(pin(dest,64<<20)==want,"existing uv member differs")
                else:write_new(dest,raw,0o700 if name in {"uv","uvx"} else 0o600)
                files.append({"path":str(dest.relative_to(ROOT)),**want,"origin":{"kind":"pinned_official_uv_archive","archive_sha256":uv["sha256"]}})
                seen.add(name)
        require({"uv","uvx"}<=seen,"uv executables missing")
        require(verify_package()==seal and verify_checkout(ROOT/"upstream")==source,"unchanged source after byte recovery")
        hfbytes=sum(x["bytes"] for x in files if x["path"].startswith("paper_out/downloads/hf/") and x["path"]!="paper_out/downloads/hf/"+manifest["path"])
        receipt={"status":"STAGED_BYTES_ONLY","files":files,"source":source,"source_seal":seal,"python":image,
                 "hf_selected_files":len(chosen),"hf_selected_bytes":hfbytes,"elapsed_seconds":time.monotonic()-start,
                 "imports_numpy":0,"npz_decodes":0,"program_calls":0,"forward_calls":0,"retries":1,
                 "shared_environment_modified":False,"completion_mode":"separate_missing_dependency_byte_recovery",
                 "original_failure":FAILURE_PIN,"original_byte_attempts":1,"additional_byte_recovery_attempts":1,"scientific_attempts":0,
                 "recovery_counts":cost,"original_failure_and_partials_retained":True}
        result_pin=save_new(ROOT/"ASSET_RECEIPT.json",receipt)
        require(verify_asset_receipt()==result_pin,"complete final byte receipt verification")
        final={"status":"MISSING_DEPENDENCIES_COMPLETED_BYTES_ONLY","asset_receipt":result_pin,"cost":cost,"wall_seconds":time.monotonic()-start}
        save_new(RECOVERY/"RESULT.json",final);print(json.dumps(final),flush=True);return 0
    except BaseException as error:
        save_new(RECOVERY/"FAILURE.json",{"error":type(error).__name__,"message":str(error)[:4000],"cost":cost,"partial_retained":True,"original_failure_retained":True,"scientific_calls":0})
        raise
    finally:signal.alarm(0)
if __name__=="__main__":raise SystemExit(main())
