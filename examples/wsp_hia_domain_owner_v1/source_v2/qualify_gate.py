# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Exactly 52 synthetic calls of the new gate; no old kernel or research data."""
import argparse
import ctypes
import json
from pathlib import Path
import sys
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from durable import checked,sha,verify_source,write_json

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--protocol-sha256",required=True)
    p.add_argument("--build",required=True,type=Path)
    p.add_argument("--build-binding-sha256",required=True)
    p.add_argument("--out",required=True,type=Path)
    a=p.parse_args()
    protocol=verify_source(HERE,(HERE/"PROTOCOL.json").read_bytes(),a.protocol_sha256)
    raw=(a.build/"BUILD_BINDING.json").read_bytes()
    if len(raw)>65536 or sha(raw)!=a.build_binding_sha256:
        raise ValueError("authenticated original build binding differs")
    b=json.loads(raw)
    if (b["schema"]!="wsp-domain-gate-build-binding-v1"
            or b["protocol_sha256"]!=a.protocol_sha256
            or b["compiler_commit"]!=protocol["compiler"]["commit"]
            or b["native_calls"]!=0 or b["qualification_started"] is not False
            or b["entry"]!="wspdomv1_f9"
            or set(b["files"])!={"owner_gate.hepta","owner_gate.so","BUILD.json"}):
        raise ValueError("original new-gate build scope differs")
    for name,pin in b["files"].items():
        checked(a.build/name,pin,4194304)
    build=json.loads((a.build/"BUILD.json").read_bytes())
    if (build["shared_build_calls_upper_bound"]!=1 or build["shared_build_calls_returned"]!=1
            or build["status"]!="BUILT_NOT_QUALIFIED" or build["native_calls"]!=0
            or build["entry"]!=b["entry"]):
        raise ValueError("build completion identity differs")
    import domain_contract as c
    from fixtures import cases
    matrix=cases()
    if len(matrix)!=52 or len({x.name for x in matrix})!=52:
        raise ValueError("closed 52-case matrix differs")
    if not a.out.is_dir() or list(a.out.iterdir()):
        raise ValueError("owner-created empty output directory required")
    start=time.monotonic()
    attempted=returned=0
    rows=[]
    failure=None
    write_json(a.out/"STARTED.json",{
        "schema":"wsp-domain-gate-qualification-start-v1","protocol_sha256":a.protocol_sha256,
        "build_binding_sha256":a.build_binding_sha256,"native_calls_declared":52,
        "old_kernel_calls":0,"no_retry":True})
    lib=ctypes.CDLL(str((a.build/"owner_gate.so").resolve(strict=True)))
    fn=getattr(lib,b["entry"])
    fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
    fn.restype=ctypes.c_uint64
    try:
        for case in matrix:
            if time.monotonic()-start>20:
                raise TimeoutError("qualification pre-call result deadline")
            state=ctypes.create_string_buffer(case.state,len(case.state))
            event=ctypes.create_string_buffer(case.event,len(case.event))
            output=ctypes.create_string_buffer(b"\xa5"*c.STATE_BYTES,c.STATE_BYTES)
            selected=state if case.mode=="alias_state" else event if case.mode=="alias_event" else output
            before=(state.raw,event.raw,output.raw)
            write_json(a.out/("CALL_%02d_INTENT.json"%(attempted+1)),{
                "ordinal":attempted+1,"name":case.name,
                "native_call_upper_bound_after_intent":attempted+1,
                "state_hex":case.state.hex(),"event_hex":case.event.hex(),
                "mode":case.mode,"expected_full_u64":str(case.expected_return)})
            attempted+=1
            status=int(fn(state,len(case.state),event,len(case.event),selected,c.STATE_BYTES))
            returned+=1
            observed=selected.raw[:c.STATE_BYTES]
            unchanged=state.raw==before[0] and event.raw==before[1]
            refusal_unchanged=(observed==before[0][:c.STATE_BYTES] if case.mode=="alias_state"
                else observed==before[1][:c.STATE_BYTES] if case.mode=="alias_event"
                else output.raw==before[2])
            ok=(status==case.expected_return and unchanged and
                (observed==case.expected_output if status==1024 else refusal_unchanged))
            row={"ordinal":attempted,"name":case.name,"actual_full_u64":str(status),
                "expected_full_u64":str(case.expected_return),"output_hex":observed.hex(),
                "expected_output_hex":case.expected_output.hex() if case.expected_output is not None else None,
                "read_only_packets_unchanged":unchanged,
                "refusal_output_unchanged":refusal_unchanged if status!=1024 else None,
                "pass":ok}
            rows.append(row)
            write_json(a.out/("CALL_%02d_RESULT.json"%attempted),row)
            if not ok:
                raise ArithmeticError("fixed case failed: "+case.name)
        if time.monotonic()-start>20:
            raise TimeoutError("qualification acceptance deadline")
    except BaseException as e:
        failure={"type":type(e).__name__,"message":str(e)[:4096]}
    result={"schema":"wsp-domain-gate-qualification-result-v1",
        "status":"PASS_SYNTHETIC_DOMAIN_MATRIX" if failure is None and returned==52 else "FAILURE_RETAINED",
        "protocol_sha256":a.protocol_sha256,"build_binding_sha256":a.build_binding_sha256,
        "image":b["files"]["owner_gate.so"],"entry":b["entry"],
        "attempted_calls_upper_bound":attempted,"returned_calls":returned,
        "passed_cases":sum(x["pass"] for x in rows),"cases":rows,"failure":failure,
        "wall_seconds":time.monotonic()-start,"old_controller_calls":0,"old_patch_calls":0,
        "DAG_calls":0,"model_calls":0,"DP_calls":0,"solver_calls":0,
        "research_arrays_read":0,"runtime_registration":False,"no_retry":True}
    pin=write_json(a.out/"RESULTS.json",result)
    if result["status"]=="PASS_SYNTHETIC_DOMAIN_MATRIX":
        write_json(a.out/"COMPLETE.json",{"schema":"wsp-domain-gate-qualified-v1",
            "results":pin,"protocol_sha256":a.protocol_sha256,
            "build_binding_sha256":a.build_binding_sha256,"native_calls":52,
            "scope":"synthetic state/identity/risk/generation protocol only"})
    print(json.dumps({"status":result["status"],"results":pin,"native_calls":returned},sort_keys=True))
    if result["status"]!="PASS_SYNTHETIC_DOMAIN_MATRIX":
        raise SystemExit(1)

if __name__=="__main__":
    main()
