"""Create-only source staging and hash/AST admission. Never execute scientific modules."""
from pathlib import Path
import ast,hashlib,json,os,stat,sys,traceback
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1")
OWN=BASE/"label_retention_full90_outer_v1"
KEY="wsp31-full90-source-stage-20261214-5177-v1"
def need(ok,message):
    if not ok:raise RuntimeError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,cap):
    path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path,"Canonical fixed regular path required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        first=os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and first.st_nlink==1 and 0<=first.st_size<=cap,"Metadata file type/size")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(cap+1)
        last=os.fstat(fd)
        need(len(raw)==first.st_size and all(getattr(first,k)==getattr(last,k) for k in
             ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"File changed during hash read")
        return raw
    finally:os.close(fd)
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def write(path,raw):
    with path.open("xb") as stream:
        need(stream.write(raw)==len(raw),"Short source write")
        stream.flush();os.fsync(stream.fileno())
    sync(path.parent)
    need(read(path,len(raw))==raw,"Source readback differs")
def json_write(path,value):
    write(path,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())
def bound(item):
    raw=read(item["path"],item["bytes"])
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"Frozen retained/runtime identity changed")
    return {"path":item["path"],"bytes":len(raw),"sha256":sha(raw)}
def main():
    os.umask(0o077)
    need(len(sys.argv)==2 and len(sys.argv[1])==64,"Expected immutable bundle SHA argument")
    bundle_raw=sys.stdin.buffer.read(1048577)
    need(len(bundle_raw)<=1048576 and sha(bundle_raw)==sys.argv[1],"Exact staging bundle identity/size")
    bundle=json.loads(bundle_raw)
    need(bundle["schema"]=="wsp31-full90-source-staging-bundle-v1" and bundle["own_directory"]==str(OWN),
         "Fixed staging schema/directory")
    need(Path.cwd()==BASE and BASE.resolve(strict=True)==BASE,"Fixed staging cwd")
    files=bundle["files"]
    need(1<=len(files)<=32 and len({v["path"] for v in files})==len(files),"Staging whitelist size/uniqueness")
    need(all(Path(v["path"]).name==v["path"] and v["path"] not in (".","..") for v in files),"Only fixed flat source filenames")
    by_name={v["path"]:v for v in files}
    need("SOURCE_SEAL.json" in by_name and "stage_sources.py" in by_name,"Missing stage/seal sources")
    for item in files:
        raw=item["content"].encode()
        need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"Source bundle word identity")
    seal=json.loads(by_name["SOURCE_SEAL.json"]["content"])
    expected={v["path"]:v for v in seal["files"]}
    need(set(by_name)==set(expected)|{"SOURCE_SEAL.json"},"Bundle exactly covers source seal")
    for name,item in expected.items():
        need(by_name[name]["bytes"]==item["bytes"] and by_name[name]["sha256"]==item["sha256"],"Seal/source binding")
    plan=json.loads(by_name["RUN_PLAN.json"]["content"])
    proposal=json.loads(by_name["PROTOCOL_PROPOSAL_V2.json"]["content"])
    request=json.loads(by_name["RUN_REQUEST.json"]["content"])
    need(request["plan"]["sha256"]==by_name["RUN_PLAN.json"]["sha256"] and
         request["source"]["sha256"]==by_name["full_head_once.py"]["sha256"],"Run source/plan request binding")
    need(plan["own_directory"]==str(OWN) and plan["request_id"]=="wsp31-full90-ce-brier-outer-20261214-5177-v1",
         "Scientific owner remains fixed")
    free=os.statvfs(BASE)
    need(free.f_bavail*free.f_frsize>=268435456,"Insufficient free bytes before source staging")
    OWN.mkdir(mode=0o700,exist_ok=False);sync(BASE)
    json_write(OWN/"STAGING_CLAIM.json",{"key":KEY,"bundle_sha256":sys.argv[1],
        "source_file_count":len(files),"scientific_execution_started":False,"no_retry":True})
    receipt={"schema":"wsp31-full90-staging-admission-v1","status":"INCOMPLETE","key":KEY,
        "bundle_sha256":sys.argv[1],"files":[],"ast_compile_only":[],"retained_hashes":[],
        "runtime_binary_hashes":[],"science_calls":0,"solver_calls":0,"model_calls":0,
        "exp_enclosure_calls":0,"analytic_gradient_rows":0,"npz_payloads_decoded":0,
        "old_root_audit_executed":False,"scientific_attempt_created":False,"scientific_GO":False}
    try:
        for item in files:
            raw=item["content"].encode();write(OWN/item["path"],raw)
            receipt["files"].append({k:item[k] for k in ("path","bytes","sha256")})
        for item in files:
            if item["path"].endswith(".py"):
                tree=ast.parse(item["content"],filename=item["path"])
                compile(tree,item["path"],"exec",dont_inherit=True)
                receipt["ast_compile_only"].append(item["path"])
        need(not any(name in sys.modules for name in ("numpy","scipy","torch","highspy")),
             "No scientific package may be imported in staging")
        runtime=plan["runtime"]
        need(tuple(sys.version_info[:3])==tuple(runtime["python_version"]) and
             str(Path(sys.executable).absolute())==runtime["interpreter"],"Metadata interpreter version/path")
        executable=read(runtime["interpreter"],33554432)
        need(sha(executable)==runtime["python_executable_sha256"] and executable[:4]==b"\x7fELF",
             "Metadata interpreter ELF hash")
        receipt["runtime_binary_hashes"].append({"path":runtime["interpreter"],
            "bytes":len(executable),"sha256":sha(executable)})
        for binding in runtime["binary_bindings"]:receipt["runtime_binary_hashes"].append(bound(binding))
        identities=list(proposal["inputs"].values())+proposal["reused_probability_evidence"]+list(plan["provenance_files"].values())
        need(len(identities)==25,"Fixed retained/provenance hash count")
        for binding in identities:receipt["retained_hashes"].append(bound(binding))
        free=os.statvfs(OWN);receipt["free_bytes_after_staging"]=free.f_bavail*free.f_frsize
        need(receipt["free_bytes_after_staging"]>=268435456,"Insufficient remaining evidence storage")
        need(not (OWN/"attempt_v1").exists(),"Science attempt must not exist during metadata admission")
        receipt["status"]="SOURCE_AND_METADATA_ADMISSION_PASS"
    except BaseException as error:
        receipt["failure"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
        receipt["status"]="SOURCE_OR_METADATA_ADMISSION_FAILED"
    json_write(OWN/"STAGING_RECEIPT.json",receipt)
    print(json.dumps({"event":"metadata_staging_complete","status":receipt["status"],
        "key":KEY,"receipt_path":str(OWN/"STAGING_RECEIPT.json"),
        "receipt_sha256":sha(read(OWN/"STAGING_RECEIPT.json",1048576)),
        "source_file_count":len(receipt["files"]),"AST_compile_files":len(receipt["ast_compile_only"]),
        "science_calls":0,"old_audit_reexecuted":False,"scientific_GO":False},sort_keys=True),flush=True)
    return 0 if receipt["status"]=="SOURCE_AND_METADATA_ADMISSION_PASS" else 1
if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as error:
        print(json.dumps({"event":"METADATA_STAGE_FAILED","type":type(error).__name__,
            "message":str(error),"existing_paths_preserved":True,"no_retry":True,
            "science_calls":0,"scientific_GO":False},sort_keys=True),flush=True)
        raise SystemExit(2)
