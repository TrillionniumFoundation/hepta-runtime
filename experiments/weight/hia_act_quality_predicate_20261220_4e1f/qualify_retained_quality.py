"""R2: independently validate the retained r1 object/image after source-dependency completion."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, resource, signal, sys, time
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def write(p,d):
    raw=json.dumps(d,sort_keys=True,indent=2).encode()+b"\n"
    with p.open("xb") as f:f.write(raw)
    return sha(raw)
def oracle(a):
    cw,ce,bw,be,n,g=a
    if not 0<n<=1000000 or cw>n or bw>n or ce>n-cw or be>n-bw:return 2
    return int(g==7 and 6*cw+ce<6*bw+be)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",required=True);ap.add_argument("--protocol-sha256",required=True);a=ap.parse_args()
    root=Path(a.root).resolve();raw=(root/"public/RETAINED_VALIDATION_PROTOCOL_R2.json").read_bytes();need(sha(raw)==a.protocol_sha256,"protocol identity");p=json.loads(raw)
    out=root/"retained_validation_r2";out.mkdir(exist_ok=False);wall=time.monotonic();cpu=time.process_time();calls=0
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});sys.dont_write_bytecode=True
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("60 second retained-image event limit")));signal.alarm(60)
    try:
        def pins():
            for name,v in p["files"].items():
                b=(root/name).read_bytes();need(len(b)==v["bytes"] and sha(b)==v["sha256"],"pin drift "+name)
        pins();sys.path[:0]=[str(root/"solver_dependency"),str(root/"compiler_closure_complete_r2")]
        from hepta.hia_safe_core import validate_safe_core_artifact
        core=json.loads((root/"native_result/program.core.json").read_bytes())
        obj=(root/"native_result/candidate.o").read_bytes();image=(root/"native_result/act_quality_gate.so").read_bytes()
        began=time.monotonic();proof=validate_safe_core_artifact(core,obj,image,timeout_ms=15000,query_directory=out/"smt")
        proof_seconds=time.monotonic()-began;proof_sha=write(out/"VALIDATION.json",proof)
        need(proof.get("ok") is True and proof.get("complete") is True,"independent supplied-ELF refinement did not pass")
        need(not any(n in sys.modules for n in ("hepta.hia_program_native","hepta.hia_machine_x64","hepta.hia_machine_elf")),"producer module imported by independent consumer")
        pins()
        lib=ctypes.CDLL(str(root/"native_result/act_quality_gate.so"));fn=lib.act_quality_gate
        fn.argtypes=[ctypes.c_uint32]*6;fn.restype=ctypes.c_uint32
        workload=json.loads((root/"public/WORKLOAD.json").read_bytes());need(len(workload["cases"])==20,"fixed cases")
        rows=[]
        for i,c in enumerate(workload["cases"]):
            args=c["arguments"];expected=c["expected"]["values"][0];need(oracle(args)==expected,"frozen reference mismatch")
            value=int(fn(*args));calls+=1;rows.append({"index":i,"arguments":args,"expected":expected,"native":value,"passed":value==expected});need(value==expected,"native output mismatch")
        pins()
        result={"schema":"hepta.act-native-quality-predicate.retained-validation.v1","status":"INDEPENDENT_SMT_VALIDATED_AND_NATIVE_CASES_PASSED","source_sha256":p["files"]["public/act_quality_gate.hia"]["sha256"],"protocol_sha256":a.protocol_sha256,"prior_missing_dependency_failure_retained":True,"new_builds":0,"new_source_candidates":0,"core_sha256":proof["core_sha256"],"object_sha256":sha(obj),"native_sha256":sha(image),"native_bytes":len(image),"validation_sha256":proof_sha,"validation_status":proof["status"],"validation_profile":proof["profile"],"producer_modules_imported_by_independent_checker":False,"native_calls":calls,"case_count":len(rows),"cases":rows,"actual_cached_tuple_case_index":0,"actual_cached_tuple_native_result":rows[0]["native"],"new_model_calls":0,"new_optimizer_calls":0,"new_owner_calls":0,"production_changes":0,"quality_adoption_calls":0,"source_pins_unchanged":True,"wall_seconds":time.monotonic()-wall,"cpu_seconds":time.process_time()-cpu,"proof_wall_seconds":proof_seconds,"max_rss_KiB_linux":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,"cpu_affinity":sorted(os.sched_getaffinity(0)),"python_version":sys.version,"compiler_commit":p["compiler_commit"]}
        write(out/"RESULT.json",result);print(json.dumps({k:v for k,v in result.items() if k!="cases"},sort_keys=True))
    except BaseException as e:
        validation=getattr(e,"validation",None)
        if validation is not None:write(out/"VALIDATION_FAILURE.json",validation)
        failure={"schema":"hepta.act-native-quality-predicate.retained-failure.v1","status":"FAILED_WITH_EVIDENCE","exception_type":type(e).__name__,"message":str(e),"native_calls":calls,"new_builds":0,"protocol_sha256":a.protocol_sha256,"wall_seconds":time.monotonic()-wall}
        write(out/"FAILURE.json",failure);print(json.dumps(failure));raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
