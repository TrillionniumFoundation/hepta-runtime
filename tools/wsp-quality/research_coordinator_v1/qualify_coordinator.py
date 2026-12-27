"""Minimal new coordinator lifecycle qualification; not a kernel-suite replay."""
import argparse,hashlib,json,os,platform,resource,subprocess,sys,time,traceback
from pathlib import Path
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def put(p,data):
    if not isinstance(data,bytes):data=(json.dumps(data,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with p.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--source",required=True);parser.add_argument("--inputs",required=True)
    parser.add_argument("--output",required=True);a=parser.parse_args()
    src=Path(a.source).resolve(strict=True);inputs=Path(a.inputs).resolve(strict=True)
    out=Path(a.output).absolute();out.mkdir(mode=0o700)
    logs=out/"commands";logs.mkdir(mode=0o700)
    calls={"parameter":0,"quality":0,"model_forward":0};commands=[];cases=[]
    start=time.monotonic();cpu=time.process_time();started_ns=time.time_ns()
    parent=(inputs/"CURRENT_CANDIDATE.safetensors").read_bytes()
    candidate=(inputs/"ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors").read_bytes()
    assert pin(parent)=={"bytes":9988,"sha256":"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"}
    assert pin(candidate)=={"bytes":9988,"sha256":"2c8fe319f7e16c7848374eea6a8cbb073ecb0d9729daa2c9efdea6a82e781a3b"}
    frozen=json.loads((src/"FROZEN_PROTOCOL.private.json").read_bytes())
    for name,identity in frozen["files"].items():assert pin((src/name).read_bytes())==identity,name
    def run(name,argv,code=0,error=None):
        command=[sys.executable,str(src/"coordinator.py"),*map(str,argv)]
        before=resource.getrusage(resource.RUSAGE_CHILDREN);t=time.monotonic();ns=time.time_ns()
        r=subprocess.run(command,cwd=src,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,
                         env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        put(logs/(name+".stdout.private.json"),r.stdout);put(logs/(name+".stderr.private.log"),r.stderr)
        result=json.loads(r.stdout)
        row={"name":name,"argv":command,"exit_code":r.returncode,
            "started_ns":str(ns),"finished_ns":str(time.time_ns()),
            "complete_child_CPU_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            "complete_child_wall_seconds":time.monotonic()-t,"stdout":pin(r.stdout),"stderr":pin(r.stderr),
            "response":result}
        put(logs/(name+".invocation.private.json"),row);commands.append(row)
        for k,n in result["native_calls_this_invocation"].items():calls[k]+=n
        assert r.returncode==code,(name,r.returncode,result)
        assert result["quality_proved"] is False and r.stderr==b"",(name,result,r.stderr)
        if error is not None:assert result["status"]=="rejected" and result["error"]["code"]==error
        else:assert result["status"]=="completed"
        return result
    def version(p):
        s=p.stat();return {"device":s.st_dev,"inode":s.st_ino,"size":s.st_size,"mtime_ns":str(s.st_mtime_ns),"mode":s.st_mode&0o777}
    try:
        discovery=run("01_describe",["describe"])["result"]
        assert discovery["promotion_supported"] is False
        inspection=run("02_inspect",["inspect","--model",inputs/"CURRENT_CANDIDATE.safetensors"])["result"]
        assert inspection["tensor_count"]==6 and inspection["F32_words"]==2379
        assert [x["words"] for x in inspection["tensors"]]==[64,2,1536,8,768,1]
        assert all(x["nonfinite_words"]==0 for x in inspection["tensors"])
        workspace=out/"valid_workspace"
        run("03_init",["init-research","--workspace",workspace,"--inputs",inputs,"--ack-research-copy"])
        planned=run("04_plan",["plan-stored-patch","--workspace",workspace])["result"]
        planpath=Path(planned["plan_path"]);planraw=planpath.read_bytes();plan=json.loads(planraw)
        assert plan["changed_words"]==1 and plan["changed_bytes"]==1
        assert plan["expected_native_calls"]=={"forward":1,"inverse_on_unproved_quality":1,"quality_gate":0}
        bound_before=version(workspace/"CURRENT.safetensors")
        applied=run("05_apply_missing_quality",["apply-isolated","--workspace",workspace,"--plan",planpath])
        assert applied["native_calls_this_invocation"]=={"parameter":2,"quality":0,"model_forward":0}
        ar=applied["result"]
        assert ar["outcome"]=="rolled_back_unproved" and ar["quality"]["state"]=="unproved_missing_evidence"
        assert ar["generation"]=="1" and ar["complete_parent_bytes_equal"] is True
        trial=workspace/"trials"/ar["trial"]
        assert (workspace/"CURRENT.safetensors").read_bytes()==parent
        assert version(workspace/"CURRENT.safetensors")==bound_before
        assert (trial/"ACTIVE.safetensors").read_bytes()==parent
        journal=json.loads((trial/"JOURNAL.json").read_bytes())
        assert journal["phase"]=="rolled_back"
        assert (trial/journal["parent"]["file"]).read_bytes()==parent
        assert (trial/journal["candidate"]["file"]).read_bytes()==candidate
        decision=json.loads((trial/"QUALITY_DECISION.private.json").read_bytes())
        assert decision["quality_proved"] is False and decision["state"]=="unproved_missing_evidence"
        saved=json.loads((trial/"CLI_RESULT.private.json").read_bytes())
        assert saved["native_inverse_publication"]["backend"]=="provided_exact_parent"
        assert saved["native_inverse_publication"]["active_changed"] is True
        for i,operation,inp,output in [(1,"forward",parent,candidate),(2,"inverse",candidate,parent)]:
            receipt=json.loads((trial/f"HIA_CALL_{i:04d}.private.json").read_bytes())
            assert receipt["operation"]==operation and receipt["packed_status"]==0
            assert receipt["input_artifact"]==pin(inp) and receipt["output_artifact"]==pin(output)
        verified=run("06_verify",["verify","--workspace",workspace])["result"]
        assert verified["all_completed_trial_files_restored"] and verified["trials"][0]["observed_native_receipts"]==2
        recovered=run("07_recover_noop",["recover","--workspace",workspace])["result"]
        assert recovered["outcome"]=="no_pending_trial"
        cases.append({"name":"valid_stored_plan_missing_quality_native_cycle","status":"passed",
            "native_parameter_calls":2,"native_quality_calls":0,"plan":pin(planraw),
            "complete_parent_restored":True,"parent":pin(parent),"candidate":pin(candidate),
            "bound_current_inode_and_mtime_unchanged":True,"quality_status":"unproved_missing_evidence"})
        state_before=(workspace/"COORDINATOR_STATE.json").read_bytes()
        trials_before=sorted(p.name for p in (workspace/"trials").iterdir())
        stale=run("08_stale_generation",["apply-isolated","--workspace",workspace,"--plan",planpath],3,"StaleGeneration")
        assert stale["native_calls_this_invocation"]=={"parameter":0,"quality":0,"model_forward":0}
        assert (workspace/"COORDINATOR_STATE.json").read_bytes()==state_before
        assert sorted(p.name for p in (workspace/"trials").iterdir())==trials_before
        assert (workspace/"CURRENT.safetensors").read_bytes()==parent and version(workspace/"CURRENT.safetensors")==bound_before
        cases.append({"name":"stale_generation_rejected_before_reservation","status":"passed","native_parameter_calls":0,
            "state_bytes_unchanged":True,"trial_count_unchanged":True,"bound_current_unchanged":True})
        wrong=out/"wrong_model_workspace"
        run("09_wrong_model_init",["init-research","--workspace",wrong,"--inputs",inputs,"--ack-research-copy"])
        wp=run("10_wrong_model_plan",["plan-stored-patch","--workspace",wrong])["result"]
        temporary=wrong/"SETUP_DIAGNOSTIC.tmp"
        put(temporary,candidate);os.chmod(temporary,0o400);os.replace(temporary,wrong/"CURRENT.safetensors")
        fd=os.open(wrong,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        setup={"schema":"hepta.wsp.coordinator-wrong-model-qualification-setup.v1",
            "scope":"explicit isolated negative-case copy only","operation":"replace bound current with the pinned synthetic engineering target",
            "before":pin(parent),"after":pin(candidate),"production_modified":False}
        put(out/"WRONG_MODEL_SETUP.private.json",setup)
        wrong_before=version(wrong/"CURRENT.safetensors");ws=(wrong/"COORDINATOR_STATE.json").read_bytes()
        rejected=run("11_wrong_model",["apply-isolated","--workspace",wrong,"--plan",wp["plan_path"]],3,"WrongModel")
        assert rejected["native_calls_this_invocation"]=={"parameter":0,"quality":0,"model_forward":0}
        assert (wrong/"CURRENT.safetensors").read_bytes()==candidate and version(wrong/"CURRENT.safetensors")==wrong_before
        assert (wrong/"COORDINATOR_STATE.json").read_bytes()==ws and list((wrong/"trials").iterdir())==[]
        cases.append({"name":"wrong_model_rejected_before_reservation","status":"passed","native_parameter_calls":0,
            "state_bytes_unchanged":True,"trial_count":0,"supplied_wrong_copy_unchanged":True})
        assert calls=={"parameter":2,"quality":0,"model_forward":0} and len(commands)==11
        result={"schema":"hepta.wsp.research-coordinator-qualification.v1","status":"passed",
            "leaf_cases":3,"CLI_invocations":11,"native_calls":calls,"cases":cases,
            "source_protocol":pin((src/"FROZEN_PROTOCOL.private.json").read_bytes()),
            "kernel":pin((inputs/"PARAMETER_TRANSACTION.so").read_bytes()),
            "quality_proved":False,"model_or_world_evaluation_calls":0,"new_entropy_for_worlds":0,"GPU_calls":0,
            "host":{"system":platform.system(),"machine":platform.machine(),"python":sys.version.split()[0]},
            "started_ns":str(started_ns),"finished_ns":str(time.time_ns()),
            "qualifier_body_CPU_seconds_excludes_waited_children":time.process_time()-cpu,
            "qualifier_body_wall_seconds":time.monotonic()-start,
            "count_scope":"actual new integration only; earlier 7379 kernel and 7 durable cases not rerun",
            "new_coordinator_crash_windows_qualified":False,
            "boundaries":["One actual forward/inverse missing-quality cycle, stale generation and wrong model only",
                "recover command was exercised as a completed-cycle no-op; interrupted coordinator lifecycle not newly injected",
                "All file publication, lock, snapshot and journal durability belongs to the unchanged host layer",
                "No external model-quality assertion is accepted or proved by this CLI",
                "Target is a newly constructed one-word engineering perturbation; no model quality or historical-parent claim"]}
        put(out/"RESULT.public.json",result)
        put(out/"COMMAND_LEDGER.private.json",commands)
        print(json.dumps({"status":result["status"],"cases":3,"CLI_invocations":11,"native_calls":calls,
                          "result":pin((out/"RESULT.public.json").read_bytes())},sort_keys=True))
    except BaseException as e:
        failure={"schema":"hepta.wsp.research-coordinator-qualification-failure.v1",
            "exception":type(e).__name__,"message":str(e),"completed_cases":cases,
            "observed_response_native_calls":calls,"completed_commands":commands,"traceback":traceback.format_exc(),
            "counts_may_be_incomplete_if_subprocess_died":True,"finished_ns":str(time.time_ns())}
        put(out/"FAILURE.private.json",failure);raise
if __name__=="__main__":main()
