"""Exactly twenty predeclared native DAG passes; no Python value DP."""
import argparse,hashlib,json,os,resource,sys,time
from pathlib import Path
START=time.monotonic()
sys.dont_write_bytecode=True

def preliminary(path,expected):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>1048576:
        raise ValueError("bounded regular source/protocol")
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError("source/protocol SHA mismatch")
    return raw

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--protocol",required=True,type=Path)
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--publication-commit",required=True)
    args=ap.parse_args()
    here=Path(__file__).resolve().parent
    raw=preliminary(args.protocol,args.protocol_sha256)
    p=json.loads(raw)
    if p["status"]!="FROZEN_ROOT_BOUND_READY_FOR_SEPARATE_GO":
        raise ValueError("adapter draft is not executable")
    if len(args.publication_commit)!=40 or any(c not in "0123456789abcdef" for c in args.publication_commit):
        raise ValueError("exact published commit required")
    if args.protocol.resolve(strict=True)!=here/"PROTOCOL_FROZEN.json":
        raise ValueError("fixed adjacent protocol")
    for name,wanted in p["source_files"].items():
        if Path(name).name!=name:raise ValueError("flat source names")
        value=preliminary(here/name,wanted["sha256"])
        if len(value)!=wanted["bytes"]:raise ValueError("source size mismatch")
    sys.path.insert(0,str(here))
    from common import Evidence,Budget,need,bound_file,parse,sha
    from authority import bind
    from retained import load
    from encode import prepare
    from measure import report,aggregate
    need(len(os.sched_getaffinity(0))>=1,"existing CPU affinity")
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(p["limits"]["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(p["limits"]["science_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(p["limits"]["retained_output_bytes"],)*2)
    out=Path(p["attempt_directory"])
    fs=os.statvfs(out.parent)
    need(fs.f_bavail*fs.f_frsize>=p["limits"]["minimum_free_bytes"],"fixed free-space admission")
    evidence=Evidence(out,p["limits"]["retained_output_bytes"])
    cost=Budget(evidence,p["limits"]["science_seconds"]);cost.start=START
    native=None;active=None;reports=[]
    try:
        evidence.json("public/ATTEMPT.json",{"schema":"wsp-fit53-q32-retained-adapter-attempt-v1",
            "attempt_key":p["attempt_key"],"publication_commit":args.publication_commit,
            "protocol_sha256":args.protocol_sha256,"cpu_affinity":sorted(os.sched_getaffinity(0)),
            "limits":p["limits"],"historical_qualification_is_not_reexecuted":True,
            "automatic_retry":False,"new_reference_DP_calls":0,"new_models":0,"new_LP":0})
        api,binding,authority=bind(p,cost)
        evidence.json("public/AUTHORITY.json",authority)
        pins=parse(bound_file(here/"RETAINED_PINS.json",p["source_files"]["RETAINED_PINS.json"]))
        groups,input_report=load(pins,cost)
        evidence.json("public/RETAINED_BINDING.json",input_report)
        jobs=[];packet_records=[]
        for group in groups:
            prepared,proof=prepare(group,api,cost)
            tag=str(group["world_index"])+"_"+group["law"]
            evidence.compressed("private/QUANTIZATION_"+tag+".json.gz",proof)
            for job in prepared:
                job["tag"]=tag+"_"+job["mode"]
                identity=evidence.write("private/INPUT_"+job["tag"]+".bin",job["packet"])
                packet_records.append({"tag":job["tag"],"input":identity,"output_extent":job["output_extent"]})
            jobs.extend(prepared)
        need(len(jobs)==20 and cost.counts["encoded_packets"]==20,"all twenty packets validated before image load")
        evidence.json("public/ALL_PACKET_PREFLIGHT.json",{"packets":packet_records,
            "prevalidated_before_image_load":True,"graph_calls":0,"all_fixed_modes_and_relaxed_mode":True})
        cost.record("all_inputs_and_twenty_packets_prevalidated")
        cost.check()
        native=api.NativeQ32DAG(Path(p["kernel"]["build_directory"]),binding)
        for job in jobs:
            active=job["tag"];cost.check()
            need(native.attempted_calls==native.returned_calls==cost.counts["native_calls_returned"],"prior call returned before next")
            cost.add("native_call_intents")
            evidence.append("public/LEDGER.jsonl",{"phase":"intent","tag":active,
                "index":cost.counts["native_call_intents"],"input_sha256":sha(job["packet"]),
                "maximum_possible_native_calls":cost.counts["native_call_intents"]})
            try:
                status,output,unchanged=native.raw(job["packet"],job["output_extent"])
            finally:
                cost.counts["native_wrapper_attempted"]=native.attempted_calls
                cost.counts["native_calls_returned"]=native.returned_calls
            evidence.append("public/LEDGER.jsonl",{"phase":"returned","tag":active,
                "native_wrapper_attempted":native.attempted_calls,"native_calls_returned":native.returned_calls,
                "status":status,"output_sha256":sha(output),"output_sentinel_unchanged":unchanged})
            evidence.write("private/OUTPUT_"+active+".bin",output)
            need(status==job["output_extent"] and not unchanged,"native valid DAG completion")
            need(cost.counts["native_successful_DAG_passes"]<20,"successful-pass cap")
            cost.counts["native_successful_DAG_passes"]+=1
            cost.check()
            observed=api.decode_output(output,job["graph"])
            cost.add("decoded_outputs")
            public,private=report(job,observed,cost)
            evidence.compressed("private/INTERVALS_"+active+".json.gz",private)
            evidence.json("public/RESULT_"+active+".json",public)
            reports.append(public);cost.record("completed_"+active)
        need(cost.counts==cost.caps,"exact complete adapter counters")
        summary=aggregate(reports)
        # Re-hash artifacts; do not decode any graph/value a second time.
        for spec in pins["archives"].values():bound_file(spec["path"],spec)
        bound_file(Path(p["kernel"]["build_directory"])/"q32_branch_dag.so",binding["files"]["q32_branch_dag.so"])
        for name,wanted in p["source_files"].items():bound_file(here/name,wanted)
        cost.record("post_run_inputs_image_sources_unchanged")
        result={"schema":"wsp-fit53-q32-retained-adapter-result-v1","status":"MEASUREMENT_COMPLETE",
            "protocol_sha256":args.protocol_sha256,"publication_commit":args.publication_commit,
            "attempt_key":p["attempt_key"],"actual_counters":dict(cost.counts),
            "native_DAG_passes":20,"new_Python_or_Fraction_or_F64_reference_DP_calls":0,
            "new_models":0,"new_checkpoints_decoded":0,"new_NPZ_arrays_decoded":0,
            "new_LP_BP_search_candidates_parameter_installations":0,
            "new_builds":0,"new_qualification_calls":0,"fresh_holdout":0,
            "authority":authority,"root_objective_bounds":summary,"groups_and_modes":reports,
            "all_8032_cached_values_inside_native_intervals":True,
            "all_20_input_packets_and_outputs_retained":True,
            "source_archives_image_and_sources_unchanged":True,
            "historical_WSP28_H_failure_preserved":True,"new_efficacy_or_complete_NDU_claim":False,
            "measurement_complete_is_not_all_state_acceptance":True,
            "wall_seconds_before_final_receipts":time.monotonic()-START}
        cost.check()
        ri=evidence.json("public/RESULTS.json",result)
        manifest=evidence.json("public/MANIFEST.json",{"schema":"wsp-fit53-q32-retained-adapter-manifest-v1",
            "files":evidence.manifest(),"manifest_and_complete_excluded_from_own_manifest":True})
        cost.check()
        evidence.json("public/COMPLETE.json",{"schema":"wsp-fit53-q32-retained-adapter-complete-v1",
            "status":"MEASUREMENT_COMPLETE","result":ri,"manifest":manifest,
            "protocol_sha256":args.protocol_sha256,"counts":dict(cost.counts),
            "acceptance_check_elapsed_seconds":time.monotonic()-START,
            "success_requires_child_exit_zero_and_no_FAILURE":True})
        cost.check()
        print(json.dumps({"status":"MEASUREMENT_COMPLETE","result":ri,"native_calls_returned":native.returned_calls,
                          "attempt_directory":str(out),"elapsed":time.monotonic()-START},sort_keys=True),flush=True)
    except BaseException as exc:
        if native is not None:
            cost.counts["native_wrapper_attempted"]=native.attempted_calls
            cost.counts["native_calls_returned"]=native.returned_calls
        failure={"schema":"wsp-fit53-q32-retained-adapter-failure-v1","protocol_sha256":args.protocol_sha256,
            "publication_commit":args.publication_commit,"attempt_key":p["attempt_key"],
            "active_native_case":active,"counts":dict(cost.counts),"completed_reports":len(reports),
            "possible_native_call_upper_bound":cost.counts["native_call_intents"],
            "error_type":type(exc).__name__,"error":str(exc)[:2048],
            "wall_seconds":time.monotonic()-START,"new_reference_DP_calls":0,"no_retry":True}
        try:evidence.json("public/FAILURE.json",failure)
        except BaseException:pass
        print(json.dumps(failure,sort_keys=True),flush=True)
        raise

if __name__=="__main__":main()
