"""Retain already completed functional gate; no native/model/reference re-entry."""
from pathlib import Path
import base64, datetime, hashlib, json, os, stat, zipfile
ROOT=Path("/workspace/scratch/601614ff46a5/research_resume21/hia_common")
PREP=ROOT/"f64_bridge_execution_preparation_v1"
OUT=ROOT/"f64_bridge_qualified_v1"
RUN=Path("/tmp/wsp601614-f64-native-bridge-run-20261220-v1")
TEMP=Path("/tmp/wsp601614-f64-native-qualified-custody-20261220-v1")
def sha(x):return hashlib.sha256(x).hexdigest()
def jb(x):return (json.dumps(x,indent=2,ensure_ascii=False)+"\n").encode()
def read(p):
    assert p.resolve()==p and not p.is_symlink()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<32<<20
        chunks=[]
        while True:
            x=os.read(fd,65536)
            if not x:break
            chunks.append(x)
        b=os.fstat(fd)
        assert all(getattr(a,k)==getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink"))
        raw=b"".join(chunks);assert len(raw)==a.st_size;return raw
    finally:os.close(fd)
def put(p,raw):
    with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
def main():
    launch=json.loads(read(RUN/"LAUNCH_RESULT.json"));worker=json.loads(read(RUN/"worker/RESULT.json"))
    calls=json.loads(read(RUN/"worker/CALL_RESULTS.json"));mirror=json.loads(read(RUN/"PERSISTENT_TERMINAL_MIRROR.json"))
    assert launch["passed"] is worker["passed"] is mirror["passed"] is True
    assert launch["child_returncode"]==0 and launch["unique_fork_started"]==1
    assert len(calls)==27 and all(x["passed"] for x in calls)
    assert worker["counters"]["target_call_intents"]==worker["counters"]["target_calls_returned"]==27
    assert worker["source_function_entries"]==worker["source_function_entry_caps"]
    p=json.loads(read(PREP/"PROTOCOL_FROZEN.json")); assert launch["protocol_sha256"]==sha(read(PREP/"PROTOCOL_FROZEN.json"))
    elf=read(RUN/"worker/q147_f64_bridge.so");assert len(elf)==42664 and sha(elf)=="a9198b3b9a10478897af5bdf5d51de48dab1a6f176da563efef495fd65d0e49d"
    for name in ("RESULT_SUMMARY.json","ACTUAL_ARCHIVE_MANIFEST.json","ACTUAL_ARCHIVE_RECEIPT.json"):
        assert not (OUT/name).exists()
    summary={"status":"27_OF_27_FIXED_NATIVE_CASES_PASSED","execution_key":launch["execution_key"],"protocol_sha256":launch["protocol_sha256"],"native_calls":27,"head_calls":13,"patch_calls":14,"semantic_cases":6,"refusal_cases":21,"transaction_core_checks":8,"kernel":{"bytes":len(elf),"sha256":sha(elf)},"exact_reference_counts":{"head":4,"patch":2,"F64_mul":864,"F64_add":882},"actual_function_entries":worker["source_function_entries"],"cost":{"worker_self_CPU_seconds":worker["own_CPU_seconds"],"worker_reaped_child_CPU_seconds":worker["completed_child_CPU_seconds"],"wait4_CPU_seconds":launch["wait4_usage"]["CPU_seconds"],"worker_wall_seconds":worker["wall_seconds"],"child_wall_seconds":launch["child_group_wall_seconds"],"launcher_total_wall_seconds":launch["launcher_total_wall_seconds"],"launcher_own_CPU_seconds":launch["launcher_own_usage"]["CPU_seconds"],"worker_maxrss_KiB":worker["own_maxrss_KiB"],"sampled_tree_RSS_peak_bytes":launch["sampled_RSS_sum_peak_bytes"],"cgroup_peak_claimed":False},"old_cases_repeated":0,"real_checkpoint_reads":0,"Actor_DP_optimizer_training_calls":0,"actual_saved_H_action_transfer":False,"real_owner_MCP_publication":False,"crash_recovery_qualified":False,"NDU_quality_admission":False,"production_admission":False,"completed_utc":launch["completed_utc"]}
    put(OUT/"RESULT_SUMMARY.json",jb(summary))
    copies={"LAUNCH_RESULT.json":RUN/"LAUNCH_RESULT.json","WORKER_RESULT.json":RUN/"worker/RESULT.json","CALL_RESULTS.json":RUN/"worker/CALL_RESULTS.json","TRANSACTION_CORE_RESULTS.json":RUN/"worker/TRANSACTION_CORE_RESULTS.json","BUILD_RECEIPT.json":RUN/"worker/BUILD_RECEIPT.json","COMMAND_LOG.json":RUN/"worker/COMMAND_LOG.json","EXACT_BUDGET_CASE_RESULTS.json":RUN/"worker/EXACT_BUDGET_CASE_RESULTS.json","F64_RESEARCH_PROFILE.json":RUN/"worker/F64_RESEARCH_PROFILE.json","EMISSION_RECEIPT.json":RUN/"worker/EMISSION_RECEIPT.json","FIXTURE_MANIFEST.json":RUN/"worker/FIXTURE_MANIFEST.json","PROCESS_GROUP_SAMPLES.json":RUN/"PROCESS_GROUP_SAMPLES.json","PERSISTENT_TERMINAL_MIRROR.json":RUN/"PERSISTENT_TERMINAL_MIRROR.json","ROOT_REVIEW.json":ROOT.parent/"F64_NATIVE27_FINAL_ROOT_REVIEW.json"}
    for name,path in copies.items():put(OUT/name,read(path))
    put(OUT/"q147_f64_bridge.so.base64",base64.b64encode(elf)+b"\n")
    files={};original={}
    def add(path,name):
        assert name not in files and ".." not in Path(name).parts
        raw=read(path);files[name]=raw;original[name]=path
    for base,prefix in ((RUN,"native_run"),(PREP,"execution_preparation"),(ROOT/"f64_bridge_execution_claim_v1","persistent_claim"),(OUT,"qualification")):
        for path in sorted(base.rglob("*")):
            if path.is_file():add(path,prefix+"/"+str(path.relative_to(base)))
    for row in p["source_files"]:
        path=Path(p["source_root"])/row["path"];raw=read(path)
        assert (len(raw),sha(raw))==(row["bytes"],row["sha256"]);add(path,"source/"+row["path"])
    for row in p["compiler_files"]:
        path=Path(p["compiler_root"])/row["path"];raw=read(path)
        assert (len(raw),sha(raw))==(row["bytes"],row["sha256"]);add(path,"compiler/"+row["path"])
    for name in ("SOURCE_ONLY_PROTOCOL.json","ABI_ZH.md","METHOD_ZH.md","LIBRARY_RETENTION.json","SOURCE_EMISSION_RECEIPT.json","FINAL_SOURCE_STATIC_REVIEW.json"):
        add(ROOT/"f64_bridge_preparation_v1"/name,"source_preparation/"+name)
    rows=[{"path":n,"bytes":len(raw),"sha256":sha(raw)} for n,raw in sorted(files.items())]
    manifest={"schema":"hepta.F64-Q147-native-qualified-full-custody.v1","files":rows,"file_count":len(rows),"uncompressed_payload_bytes":sum(x["bytes"] for x in rows),"no_scientific_or_native_rerun":True,"result":summary}
    mr=jb(manifest);assert not TEMP.exists();TEMP.mkdir(mode=0o700)
    target=TEMP/"HeptaRuntime_Q147_F64_Native_Functional_Qualified_Full_Evidence_20261220_v1.private.zip"
    with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,raw in sorted(files.items()):z.writestr(name,raw)
        z.writestr("MANIFEST.json",mr)
    with zipfile.ZipFile(target) as z:
        assert len(z.namelist())==len(files)+1 and len(set(z.namelist()))==len(z.namelist())
        assert z.read("MANIFEST.json")==mr
        for x in rows:
            r=z.read(x["path"]);assert (len(r),sha(r))==(x["bytes"],x["sha256"])
    for name,path in original.items():assert read(path)==files[name]
    raw=read(target);receipt={"status":"FULL_ARCHIVE_BYTE_VERIFIED","path":str(target),"filename":target.name,"bytes":len(raw),"sha256":sha(raw),"manifest_sha256":sha(mr),"manifest_files":len(rows),"archive_members":len(files)+1,"all_manifest_files_verified":True,"originals_unchanged":True,"native_calls_repeated":0}
    put(OUT/"ACTUAL_ARCHIVE_MANIFEST.json",mr);put(OUT/"ACTUAL_ARCHIVE_RECEIPT.json",jb(receipt))
    print(json.dumps({"archive":receipt,"result_summary":summary}))
if __name__=="__main__":main()

