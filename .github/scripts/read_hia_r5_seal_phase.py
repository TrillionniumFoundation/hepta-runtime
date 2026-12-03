"""Read the fixed small R5 phase artifact without product execution.
Copyright (c) 2026 Muvon Un Limited.
"""
import base64, gzip, hashlib, json, os, signal, stat, sys, time, traceback, types, zipfile
from pathlib import Path
RUN, JOB, ARTIFACT = 47169313250, 144477968843, 15757643082
HEAD = "36c8d9b266f72af471480531cd3294010776d855"
TREE = "7f4270459d1397122469b21660ca9c5c2ce7479f"
NAME = "r5-seal-phase-36c8d9b266f72af471480531cd3294010776d855-47169313250-1"
ZIP = {"bytes":105442,"sha256":"d4c87ccc6aae0416acbbf1f6604596059eb792b989f014853c174304f8178e1a"}
FROZEN = {"bytes":28599,"sha256":"92507df915f6da06e689c2f2a9e35ab887fb58ef3f756a49ad047853d15c25ce"}
EXPECTED = {
 "hia-r5-seal-phase/profile.json":{"bytes":128385,"sha256":"ffb18ced936b3139b62ae37f93f6b993fafb37fcf98f9f2d77c4c4146ad23f52"},
 "hia-r5-seal-restore/restoration.json":{"bytes":128757,"sha256":"bdc5421dd93fed8fd184ad057d7fc00b4d48fe817dd50f723ffb73da50e8d6ca"}}
def require(v,m):
    if not v: raise ValueError(m)
def pin(raw): return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(v): return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode()
def durable(path,value):
    raw=encode(value); temporary=path.with_name(path.name+".tmp")
    with temporary.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    return pin(raw)
def frozen():
    path=Path(__file__).with_name("read_hia_native_artifact.py").absolute()
    require(path.resolve(strict=True)==path,"frozen helper parent alias")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno()); require(stat.S_ISREG(before.st_mode) and before.st_nlink==1,"frozen helper not regular")
        raw=stream.read(); after=os.fstat(stream.fileno())
        fields=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        require(fields(before)==fields(after)==fields(path.lstat()),"frozen helper changed")
    require(pin(raw)==FROZEN,"complete frozen helper bytes differ")
    module=types.ModuleType("frozen_original_complete_zip_reader"); module.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True,optimize=0),module.__dict__)
    require(module.ijson.__version__=="3.6.0","fixed parser version differs")
    return module
def totals(raw,profile,reader):
    declared,starts,returned,actual,events={},{},set(),{},0
    for line in raw.splitlines():
        row=reader.strict_json(line); events+=1; kind=row["event"]
        require(kind in ("code","start","return","unwound_without_local_return"),"unknown phase event")
        if kind=="code":
            require(row["id"] not in declared,"duplicate code identity")
            declared[row["id"]]={k:v for k,v in row.items() if k!="event"}
        elif kind=="start":
            require(row["call"] not in starts and row["code"] in declared,"duplicate or unknown call")
            starts[row["call"]]=row
        elif kind=="return":
            original=starts.get(row["call"])
            require(original is not None and row["call"] not in returned and original["code"]==row["code"] and original["thread"]==row["thread"],"return identity differs")
            require(row["wall_ns"]-original["wall_ns"]==row["elapsed_ns"] and row["elapsed_ns"]>=0 and row["cpu_elapsed_ns"]>=0,"return timing differs")
            returned.add(row["call"])
            v=actual.setdefault(row["code"],{"calls":0,"inclusive_wall_ns":0,"inclusive_cpu_ns":0,"maximum_wall_ns":0})
            v["calls"]+=1; v["inclusive_wall_ns"]+=row["elapsed_ns"]; v["inclusive_cpu_ns"]+=row["cpu_elapsed_ns"]
            v["maximum_wall_ns"]=max(v["maximum_wall_ns"],row["elapsed_ns"])
        else: require(row["call"] in starts and row["call"] not in returned,"unknown unwound call")
    original=profile["phases"]
    require(original["events"]==events and original["bytes"]==len(raw),"phase count/bytes differ")
    require(original["totals"]==actual and {r["id"]:r for r in original["registered"]}==declared,"complete phase totals differ")
    return {"events":events,"returned":len(returned),"without_return":len(starts)-len(returned),
        "all_totals_independently_recomputed":True,"inclusive_times_overlap":True,
        "ranked":sorted(({"code":declared[k],**v} for k,v in actual.items()),key=lambda v:v["inclusive_wall_ns"],reverse=True)}
def main():
    start=time.monotonic(); deadline=start+60
    output=Path(os.environ["RUNNER_TEMP"])/"hia-r5-seal-small-readback"; output.mkdir(mode=0o700,exist_ok=False)
    report={"schema":"hepta.runtime.r5-seal-small-complete-readback.v1","status":"HOLD","seconds":60,
        "original_run":RUN,"original_job":JOB,"original_head":HEAD,"original_collector_qualified":False,
        "original_phase_reexecuted":False,"members":[],"selected":{}}; completed=False
    def remaining(): require(time.monotonic()<deadline,"same absolute readback deadline exhausted")
    def expired(signum,frame): raise TimeoutError("same absolute readback deadline exhausted")
    signal.signal(signal.SIGALRM,expired); signal.setitimer(signal.ITIMER_REAL,60)
    try:
        reader=frozen(); token=os.environ["GITHUB_TOKEN"]
        require(bool(token) and "\r" not in token and "\n" not in token,"existing API identity required")
        artifact=reader.api_json("/actions/artifacts/"+str(ARTIFACT),token)
        run=reader.api_json("/actions/runs/"+str(RUN),token); job=reader.api_json("/actions/jobs/"+str(JOB),token)
        require(artifact["id"]==ARTIFACT and artifact["name"]==NAME and artifact["size_in_bytes"]==ZIP["bytes"] and artifact["digest"]=="sha256:"+ZIP["sha256"] and artifact["expired"] is False,"fixed original artifact differs")
        binding=artifact["workflow_run"]
        require(binding["id"]==RUN and binding["head_sha"]==HEAD and binding["repository_id"]==binding["head_repository_id"]==1400900949,"producer differs")
        require(run["id"]==RUN and run["head_sha"]==HEAD and run["head_commit"]["tree_id"]==TREE
            and run["repository"]["id"]==run["head_repository"]["id"]==1400900949
            and run["run_attempt"]==1 and run["status"]=="completed" and run["conclusion"]=="failure","fixed original run differs")
        require(job["id"]==JOB and job["run_id"]==RUN and job["head_sha"]==HEAD and job["status"]=="completed" and job["conclusion"]=="failure","fixed original job differs")
        steps={s["number"]:s for s in job["steps"]}
        require(all(steps[n]["conclusion"]=="success" for n in (6,8,9,10,11,13)) and steps[12]["conclusion"]=="failure","original steps differ")
        report.update(artifact=artifact,original_job_api=job)
        method=reader.download_archive
        download=types.FunctionType(method.__code__,{**method.__globals__,"ARTIFACT_ID":ARTIFACT,"ARTIFACT_SIZE":ZIP["bytes"],"ARTIFACT_SHA256":ZIP["sha256"]},method.__name__,method.__defaults__,method.__closure__)
        archive=output/"original.zip"; require(download(archive,token)==ZIP,"whole original archive differs"); remaining()
        bodies,seen,logical={},set(),0
        with reader.pinned_file(archive,ZIP) as stream,zipfile.ZipFile(stream) as z:
            infos=z.infolist(); require(0<len(infos)<=32,"small original member bound")
            for info in infos:
                name=reader.safe_member(info); require(name not in seen,"duplicate ZIP member"); seen.add(name)
                require(0<=info.file_size<=16<<20,"member logical bound"); logical+=info.file_size; require(logical<=16<<20,"whole logical bound")
                raw=z.read(info); require(len(raw)==info.file_size,"incomplete ZIP member")
                report["members"].append({"path":name,"mode":info.external_attr>>16,"crc32":info.CRC,"directory":info.is_dir(),**pin(raw),"complete_crc_sha_read":True})
                if not info.is_dir(): bodies[name]=raw
                remaining()
        for name,expected in EXPECTED.items(): require(name in bodies and pin(bodies[name])==expected,"printed original full receipt differs")
        profile=reader.strict_json(bodies["hia-r5-seal-phase/profile.json"])
        restoration=reader.strict_json(bodies["hia-r5-seal-restore/restoration.json"])
        require(profile["original_run"]==47146611381 and profile["original_job"]==144417552832 and profile["original_head"]=="24ddfd69abe1e7376a5790c1946f90f78ff4e549" and profile["status"]=="HOLD" and profile["original_collector_qualified"] is False,"original phase identity/result differs")
        require(restoration["status"]=="EXACT_ORIGINAL_DATA_RESTORED_FOR_DIAGNOSIS" and restoration["original_collector_qualified"] is False,"restoration result differs")
        for name,raw in sorted(bodies.items()):
            if name.endswith("/phase.jsonl"):
                compressed=gzip.compress(raw,compresslevel=6,mtime=0); require(gzip.decompress(compressed)==raw,"complete phase transport differs")
                report["selected"][name]={**pin(raw),"encoding":"gzip+base64","gzip":pin(compressed),"content":base64.b64encode(compressed).decode()}
                report["independent_phase_totals"]=totals(raw,profile,reader)
            else: report["selected"][name]={**pin(raw),"encoding":"base64","content":base64.b64encode(raw).decode()}
        require("independent_phase_totals" in report,"actual complete phase stream missing")
        report.update(status="COMPLETE_FIXED_DIAGNOSTIC_ARTIFACT_READ",whole_zip=ZIP,logical_bytes=logical,
            all_members_complete_crc_sha=True,original_phase_error=profile.get("error"),original_entry_seconds=profile.get("entry_seconds"))
        remaining()
    except BaseException as error:
        report["status"]="HOLD"; report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        report["elapsed_before_final_save"]=time.monotonic()-start
        try:
            first=durable(output/"readback.json",report); remaining(); raw=encode(report)
            require(len(raw)<=2<<20,"complete text packet bound")
            data=base64.b64encode(raw).decode(); print("R5_SEAL_SMALL_PACKET_BEGIN "+json.dumps(first,sort_keys=True),flush=True)
            for at in range(0,len(data),32768): print("R5_SEAL_SMALL_PACKET "+data[at:at+32768],flush=True)
            print("R5_SEAL_SMALL_PACKET_END",flush=True); remaining()
            completed=report["status"]=="COMPLETE_FIXED_DIAGNOSTIC_ARTIFACT_READ"
        except BaseException as error:
            completed=False; signal.setitimer(signal.ITIMER_REAL,0)
            durable(output/"terminal-hold.json",{"status":"HOLD","error":type(error).__name__,
                "first_report":pin((output/"readback.json").read_bytes()) if (output/"readback.json").exists() else None})
        finally: signal.setitimer(signal.ITIMER_REAL,0)
    return 0 if completed else 1
if __name__=="__main__": raise SystemExit(main())
