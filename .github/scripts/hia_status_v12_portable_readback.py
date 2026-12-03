"""Read pinned source/evidence, render the status ledger, and export exact UTF-8 files.
This observer never builds native code, changes a gate, or updates a Git ref.
"""
import base64,datetime,hashlib,importlib.util,json,os,signal,subprocess,sys,time,traceback,urllib.request
from pathlib import Path
REPO="TrillionniumFoundation/hepta-runtime"
BASE_STATUS="f36d900b59033e6da29e82f60521733d0293e8a3"
API_BLOB="a0d4841cfdc275e1552f39cd1ad2e224b6591442"
FACTS_BLOB="9cf1553c0935007b6e73a6a5d8f65663bbdad93c"
LATEST_BLOB="35fafea0b6b5224b3d2843b5a0738f36d2038915"
GENERATOR_BLOB="835aab9b2727954f6ad991677a7a38f119e3f2fc"
ROOT=Path(os.environ["RUNNER_TEMP"])/"hia-status-v12-portable"
START=time.monotonic()
os.umask(0o022)
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def write(name,raw):
    path=ROOT/name;path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
    assert path.read_bytes()==raw
    return path
def jwrite(name,obj):return write(name,(json.dumps(obj,indent=2,ensure_ascii=False,allow_nan=False)+"\n").encode())
def api(url,repo=REPO):
    headers={"Accept":"application/vnd.github+json","User-Agent":"hia-status-exact-readback"}
    if repo==REPO and os.environ.get("GH_TOKEN"):headers["Authorization"]="Bearer "+os.environ["GH_TOKEN"]
    with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=30) as response:
        raw=response.read((8<<20)+1)
    assert len(raw)<=8<<20
    return raw
def blob(sha,repo=REPO):
    v=json.loads(api("https://api.github.com/repos/"+repo+"/git/blobs/"+sha,repo))
    assert v["sha"]==sha and v["encoding"]=="base64"
    raw=base64.b64decode("".join(v["content"].splitlines()),validate=True)
    assert len(raw)==v["size"] and pin(raw)["git_blob"]==sha
    return raw
def deadline(_a,_b):raise TimeoutError("portable status observation exceeded 300 seconds")
def main():
    assert sys.flags.isolated==1 and sys.dont_write_bytecode and sys.flags.optimize==0
    self_before=Path(__file__).read_bytes()
    assert pin(self_before)["git_blob"]==os.environ["OBSERVER_BLOB"]
    signal.signal(signal.SIGALRM,deadline);signal.alarm(300)
    ROOT.mkdir(parents=True,exist_ok=True)
    facts=json.loads(blob(FACTS_BLOB));latest=json.loads(blob(LATEST_BLOB))
    envelope_raw=blob(API_BLOB);envelope=json.loads(envelope_raw)
    jwrite("api-envelope.json",envelope)
    api_raw=(json.dumps(envelope["api"],indent=2,ensure_ascii=False)+"\n").encode()
    write("api-snapshot-v12.json",api_raw)
    facts["api_sha256"]=pin(api_raw)["sha256"]
    facts["api_observed_at"]=datetime.datetime.strptime(envelope["observed_at"],"%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=datetime.timezone.utc).isoformat().replace("+00:00","Z")
    write("status-input-before.json",blob("3b482463694883d556c56906e6b40961a1561da0"))
    for name,expected in (("scripts/hia_current_status.py","4f5c2e79c23014cf7febfb7f90234c725e02693c85bad40a0c5c76991b0531f0"),("tests/test_hia_current_status.py","d24395b67800574d3e2f56656349c970ca4f01f0d9543f27313dec1c89afdc02")):
        raw=api("https://raw.githubusercontent.com/"+REPO+"/"+BASE_STATUS+"/"+name)
        assert pin(raw)["sha256"]==expected
        write(name,raw)
    for row in facts["evidence"]:
        raw=blob(row["git_blob"],"TrillionniumFoundation/"+row["repo"])
        assert all(pin(raw)[key]==row[key] for key in ("bytes","sha256","git_blob"))
        row["path"]=str(write(row["name"],raw))
    for key in ("inventory_report","native_page_report"):
        record=latest[key];raw=record["raw"].encode()
        assert all(pin(raw)[item]==record[item] for item in ("bytes","sha256","git_blob"))
        record["path"]=str(write(key+".json",raw))
        facts["evidence"].append({"key":key,"name":key+".json","repo":"hepta-runtime","path":record["path"],**pin(raw)})
    original_log=blob(latest["inventory_log"]["git_blob"])
    assert all(pin(original_log)[key]==latest["inventory_log"][key] for key in ("bytes","sha256","git_blob"))
    assert b"elapsed_ns=6626848417 limit_ns=4999999542" in original_log
    write("inventory-original-nextest.log",original_log)
    walk=json.loads(latest["inventory_report"]["raw"]);page=json.loads(latest["native_page_report"]["raw"])
    assert walk["status"]=="HOLD" and walk["source_before"]==walk["source_after"] and walk["full_walk"]["pages"]==691
    assert walk["full_walk"]["accepted"] is False and walk["full_walk"]["next_cursor_is_null"] is False and walk["full_walk"]["full_identity_digest_verified"] is False
    assert (walk["original_worker_step_seconds"],walk["original_worker_total_seconds"],walk["captured_idle_lease_seconds"],walk["test_watchdog_seconds"])==(5,30,300,7200)
    assert page["status"]=="DIAGNOSIS_COMPLETE" and page["native_started"]==9 and page["actual_scheduler_bytes"]==220486 and page["actual_scheduler_runtime_entries"]==1707
    assert [x["exit_code"] for x in page["calls"]]==[0,0,0,0,0,16,0,0,16] and all(x["leader_reaped"] for x in page["calls"])
    assert page["actual_fd555_image_directly_recovered"] is False and page["installation_qualified"] is False and page["whole_parent_qualified"] is False
    observations={x["object"]:x for x in facts["observations"]}
    observations["Mac R9139 real-cohort inventory continuation"]["detail"]="The original exact R9139 task is terminal HOLD after691 pages/88448 rows of121632 captured identities,1675.376s,35065 successful supported-writer publications and29678017-byte peak. next_cursor remains non-null and the complete identity digest is unverified. Original5-second step/30-second worker/300-second idle lease/7200-second watchdog remain unchanged. Full report6334/924a8c45d3d93bbc970b58d697da9a3eff58a8ea067a6a87a3e8c8c085408d23 is Runtime Git9d07bdb52e4a106c4e37a74ef2c1f5a4d5cc6b50; complete50424-byte original nextest log is Git39dc5705349cecb1face9198bcf12becf0f4a7c3. Original budget trace at jobs_inventory_progress.rs:264 records6.626848417s against4.999999542s, after the named-stamp loop and final directory fence. It does not isolate which phase consumed the time. The5014ms field belongs to the previous successful validation. All29873 original source files/1184834074 bytes and release/tool pins remain identical. No original task was retried."
    observations["ROG original Worker installation failure"]["detail"]+=" Subsequent original-source isolated reproduction completed9 native calls in2.1567930899909697s: actual220486 bytes refused16,65536 passed,65537 refused16. All children reaped; exact input1707 hashes and unchanged source/B3/table/recipe are bound. Full17387-byte report98fd365969d1391af4a176f4f4e32fdf1cf51b3b7685296178c9c7e72268061b is Runtime Git09d979f08a65fdb7a327f1bc02d3e6687364c787. This supersedes the pending-reproduction clause; original dead FD555 bytes remain unrecovered. Current-profile repair and Page/Core/Worker acceptance are still pending."
    current=[]
    for track in facts["tracks"]:
        prefix="/repos/TrillionniumFoundation/"+track["repository"]
        current.append(track["repository"]+" main="+envelope["api"][prefix+"/commits/main"]["sha"])
        for run_id in track["run_ids"]:
            run=envelope["api"][prefix+"/actions/runs/"+str(run_id)]
            current.append(str(run_id)+"="+str(run["conclusion"] or run["status"]))
    observations["Original CI observations"]["detail"]="Complete20-object API observation at"+facts["api_observed_at"]+": "+"; ".join(current)+". Each job list is complete. API success alone does not establish original artifact, budget or installed qualification. Distinct R9139 Rust47019450392 previously completed all original feature modes and downstream release/cancellation/syscall/ZIP/backpressure gates; its source remains distinct from R483."
    observations["Current main and status custody"]["detail"]="This current API snapshot is bound to "+facts["api_observed_at"]+". Exact tracked heads remain Df477 and R483. The V11 status commit "+BASE_STATUS+" and its complete536943-byte input/d295e2604784227f14de21ee4bf8fa2c24779a0c897d5a7e1aed7ad672e4d208 remain retained. No main merge, original result relabel or production activation occurs."
    facts["gate_updates"]["process_inventory"].update(conclusion="failure",detail=observations["Mac R9139 real-cohort inventory continuation"]["detail"],evidence="https://api.github.com/repos/"+REPO+"/git/blobs/"+latest["inventory_report"]["git_blob"],evidence_sha256=latest["inventory_report"]["sha256"])
    facts["gate_updates"]["manifest"]["detail"]="Original Rcc02/Df477 installation failed74 after1167.018633106s; original-source nine-call reproduction confirmed actual220486-byte/1707-hash input refuses16 while65536 passes and65537 refuses under unchanged mode3. A new explicit current profile and full downstream Page/Core/Worker validation remain pending; installed14/16 and1146/2292 protocol are not executed."
    facts["observations"].append({"object":"Independent status execution channel","detail":"This one-time GitHub read-only observer restores complete pinned source/evidence after the local execution environment became unavailable and H read/write acknowledgements stalled. It runs the unchanged17 status-source controls and renders this ledger; it executes no native compiler/Worker/qualification and grants no deployment authority. Original Mac status generations and their separate test results are retained."})
    jwrite("status-update-facts-v12.json",facts)
    generator=write("generate_status_v12.py",blob(GENERATOR_BLOB))
    command=[sys.executable,"-I","-B",str(generator)]
    before=time.monotonic()
    done=subprocess.run(command,cwd=ROOT,stdin=subprocess.DEVNULL,capture_output=True,timeout=120)
    write("original-generator.stdout",done.stdout);write("original-generator.stderr",done.stderr)
    jwrite("original-generator.terminal.json",{"argv":command,"exit_code":done.returncode,"elapsed_seconds":time.monotonic()-before,"observer_timeout_seconds":120})
    assert done.returncode==0
    spec=importlib.util.spec_from_file_location("hia_current_status",ROOT/"scripts/hia_current_status.py")
    status=importlib.util.module_from_spec(spec);spec.loader.exec_module(status)
    first=status.load(ROOT/"docs/HIA_CURRENT_STATUS_INPUT.json");data=json.loads(json.dumps(first))
    data["observed_at"]=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")
    data["observations"].insert(1,{"object":"Observation timing","detail":"Page generation: "+data["observed_at"]+". Complete CI API snapshot: "+facts["api_observed_at"]+". Host receipts retain their independent execution/source identities; this is not a simultaneous host snapshot."})
    inverse=json.loads(json.dumps(data));inverse["observed_at"]=first["observed_at"];inverse["observations"].pop(1);assert inverse==first
    result=status.assess(data)
    assert result["all_blockers_closed"] is False and len(result["gates"])==32 and all(x["status"]=="OPEN" for x in result["requirements"])
    jwrite("final/docs/HIA_CURRENT_STATUS_INPUT.json",data)
    write("final/docs/HIA_CURRENT_STATUS.md",status.render(data,result).encode())
    jwrite("final/status-assessment.json",result)
    outputs=["final/docs/HIA_CURRENT_STATUS_INPUT.json","final/docs/HIA_CURRENT_STATUS.md","final/status-assessment.json","status-generation-v12.json","status-controls-v12.stderr","status-controls-v12.terminal.json"]
    receipt={"schema":"hepta.status-portable-exact-readback.v1","status":"PASS","source":pin(self_before),"base_status_commit":BASE_STATUS,"github_run_id":os.environ.get("GITHUB_RUN_ID"),"github_sha":os.environ.get("GITHUB_SHA"),"api_envelope_git":API_BLOB,"input_facts_git":FACTS_BLOB,"latest_terminal_inputs_git":LATEST_BLOB,"complete_evidence_reports":len(facts["evidence"]),"source_tests":17,"outputs":{p:pin((ROOT/p).read_bytes()) for p in outputs},"inverse_of_timestamp_adjustment_exact":True,"all_blockers_closed":False,"requirements_open":10,"native_work_executed":False,"production_activated":False,"git_refs_updated":False,"elapsed_seconds":time.monotonic()-START}
    jwrite("portable-readback-report.json",receipt);outputs.append("portable-readback-report.json")
    assert Path(__file__).read_bytes()==self_before
    for index,name in enumerate(outputs):
        raw=(ROOT/name).read_bytes();meta={"index":index,"name":name,**pin(raw)}
        print("HIA_STATUS_V12_BEGIN "+json.dumps(meta,separators=(",",":")),flush=True)
        encoded=base64.b64encode(raw).decode()
        parts=[encoded[a:a+24000] for a in range(0,len(encoded),24000)]
        for sequence,part in enumerate(parts):print("HIA_STATUS_V12_CHUNK "+str(index)+" "+str(sequence)+" "+part,flush=True)
        print("HIA_STATUS_V12_END "+json.dumps({"index":index,"chunks":len(parts),**pin(raw)},separators=(",",":")),flush=True)
    assert time.monotonic()-START<=300
    signal.alarm(0)
    print("HIA_STATUS_V12_COMPLETE "+json.dumps({"status":"PASS","report":pin((ROOT/"portable-readback-report.json").read_bytes()),"native_work_executed":False}),flush=True)
if __name__=="__main__":
    try:main()
    except BaseException as exc:
        fail={"status":"HOLD","error":{"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()},"elapsed_seconds":time.monotonic()-START,"all_blockers_closed":False}
        try:jwrite("portable-readback-failure.json",fail)
        finally:print("HIA_STATUS_V12_FAILED "+json.dumps(fail),flush=True)
        raise
