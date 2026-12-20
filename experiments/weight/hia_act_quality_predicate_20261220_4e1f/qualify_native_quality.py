"""Frozen one-program direct HIA build, supplied-ELF validation and 20 native cases."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, resource, signal, sys, time
from pathlib import Path

def sha(raw): return hashlib.sha256(raw).hexdigest()
def need(ok, message):
    if not ok: raise RuntimeError(message)
def write(path, obj):
    raw=json.dumps(obj,sort_keys=True,indent=2).encode()+b"\n"
    with path.open("xb") as f: f.write(raw)
    return sha(raw)
def oracle(a):
    cw,ce,bw,be,n,guards=a
    if not 0<n<=1000000 or cw>n or bw>n or ce>n-cw or be>n-bw: return 2
    return int(guards==7 and 6*cw+ce<6*bw+be)

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",required=True);ap.add_argument("--protocol-sha256",required=True);args=ap.parse_args()
    root=Path(args.root).resolve();pub=root/"public";out=root/"native_result"
    protocol_raw=(pub/"LOCAL_EXECUTION_PROTOCOL.json").read_bytes()
    need(sha(protocol_raw)==args.protocol_sha256,"execution protocol SHA")
    p=json.loads(protocol_raw);out.mkdir(exist_ok=False)
    wall=time.monotonic();cpu=time.process_time();native_calls=0
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CPU,(90,90))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError("90 second local event limit")))
    signal.alarm(90);sys.dont_write_bytecode=True
    try:
        def pins():
            for name,item in p["files"].items():
                raw=(root/name).read_bytes()
                need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"frozen source drift: "+name)
        pins();sys.path[:0]=[str(root/"solver_dependency"),str(root/"compiler_closure")]
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        from hepta.hia_safe_core import validate_safe_core_artifact
        source=(pub/"act_quality_gate.hia").read_bytes()
        checked=assemble_program(source)
        (out/"program.core.json").write_bytes(checked.canonical_bytes)
        image=emit_program_machine(checked)
        (out/"candidate.o").write_bytes(image.object_bytes)
        build=compile_program_machine(image,program=checked,output=out/"act_quality_gate.so",linker="ld",parent_death_guard=True,timeout_seconds=30)
        write(out/"BUILD.json",build)
        binary=(out/"act_quality_gate.so").read_bytes();binary_sha=sha(binary)
        proof_wall=time.monotonic()
        proof=validate_safe_core_artifact(checked,image.object_bytes,binary,timeout_ms=15000,query_directory=out/"smt")
        proof_seconds=time.monotonic()-proof_wall;proof_sha=write(out/"VALIDATION.json",proof)
        need(proof.get("ok") is True and proof.get("complete") is True,"independent native refinement did not pass")
        need(sha((out/"act_quality_gate.so").read_bytes())==binary_sha,"native image drift before load")
        library=ctypes.CDLL(str(out/"act_quality_gate.so"));fn=library.act_quality_gate
        fn.argtypes=[ctypes.c_uint32]*6;fn.restype=ctypes.c_uint32
        workload=json.loads((pub/"WORKLOAD.json").read_bytes())
        need(len(workload["cases"])==20 and workload["repetitions"]==1 and workload["warmup_iterations"]==0,"fixed workload")
        rows=[]
        for i,c in enumerate(workload["cases"]):
            a=c["arguments"];expected=c["expected"]["values"][0]
            need(all(type(v) is int and 0<=v<2**32 for v in a),"u32 case domain")
            need(oracle(a)==expected,"independent integer oracle disagrees with frozen expectation")
            value=int(fn(*a));native_calls+=1
            rows.append({"index":i,"arguments":a,"expected":expected,"native":value,"passed":value==expected})
            need(value==expected,"native case mismatch")
        need(sha((out/"act_quality_gate.so").read_bytes())==binary_sha,"native image drift after calls")
        pins()
        result={"schema":"hepta.act-native-quality-predicate.result.v1","status":"INDEPENDENT_SMT_VALIDATED_AND_NATIVE_CASES_PASSED","source_sha256":sha(source),"protocol_sha256":args.protocol_sha256,"core_sha256":checked.sha256,"object_sha256":sha(image.object_bytes),"native_sha256":binary_sha,"native_bytes":len(binary),"validation_sha256":proof_sha,"validation_status":proof["status"],"validation_profile":proof["profile"],"native_calls":native_calls,"case_count":len(rows),"cases":rows,"actual_cached_tuple_case_index":0,"actual_cached_tuple_native_result":rows[0]["native"],"mathematical_scope":"Exact fixed source to supplied final native bytes within independent Safe Core/Core-x86-ELF/Z3 models and stated loader/caller assumptions. External guards remain separately established facts.","all_source_pins_unchanged":True,"new_model_calls":0,"new_optimizer_calls":0,"new_owner_calls":0,"production_changes":0,"quality_adoption_calls":0,"cpu_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-wall,"proof_wall_seconds":proof_seconds,"max_rss_KiB_linux":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,"cpu_affinity":sorted(os.sched_getaffinity(0)),"python_version":sys.version,"compiler_commit":p["compiler_commit"]}
        write(out/"RESULT.json",result)
        print(json.dumps({k:v for k,v in result.items() if k not in ("cases","mathematical_scope")},sort_keys=True))
    except BaseException as exc:
        failure={"schema":"hepta.act-native-quality-predicate.failure.v1","status":"FAILED_WITH_EVIDENCE","exception_type":type(exc).__name__,"message":str(exc),"native_calls":native_calls,"wall_seconds":time.monotonic()-wall,"protocol_sha256":args.protocol_sha256}
        validation=getattr(exc,"validation",None)
        if validation is not None: write(out/"VALIDATION_FAILURE.json",validation)
        write(out/"FAILURE.json",failure);print(json.dumps(failure,sort_keys=True));raise
    finally: signal.alarm(0)
if __name__=="__main__":main()
