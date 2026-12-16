# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Future fixed66 synthetic new-kernel qualification. No old kernel or model calls."""
from pathlib import Path
import argparse
import json
import os
import resource
import sys
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import contract as c
import fixtures
import reference as ref
from durable import identity,verify_seal,write_json
from native_api import NativePlanner,ABI_ALIAS

def need(ok,text):
    if not ok:raise AssertionError(text)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target",required=True,type=Path)
    p.add_argument("--build-binding-sha256",required=True)
    p.add_argument("--out",required=True,type=Path)
    args=p.parse_args()
    source_seal=verify_seal(HERE)
    args.out.mkdir(parents=True,exist_ok=False)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(30,30))
    start=time.monotonic();native=None;returned=0
    records=[]
    write_json(args.out/"STARTED.json",{"source_seal":source_seal,"planned_native_calls":66,
        "old_kernel_calls":0,"model_calls":0,"no_retry":True})
    try:
        native=NativePlanner(args.target,args.build_binding_sha256,source_seal)
        all_cases=fixtures.cases()
        for case in all_cases:
            if time.monotonic()-start>45:raise TimeoutError("45s qualification acceptance")
            write_json(args.out/("CALL_%03d_INTENT.json"%(native.calls+1)),
                {"name":case.name,"expected_status":case.expected_status,"base":identity(case.base),
                 "request":identity(case.request),"output_length":case.output_length})
            result=native.invoke(case.base,case.request,case.output_length)
            returned+=1
            status,expected=ref.evaluate(case.base,case.request,case.output_length)
            need(result["status"]==status==case.expected_status,"full u64 native status")
            need(result["inputs_unchanged"] and result["canaries_unchanged"],"read-only inputs/canaries")
            if status==144:
                need(result["output"]==expected,"independent exact planner output")
                changed=ref.apply_word_patch(case.base,expected[:72])
                need(ref.apply_word_patch(changed,expected[72:])==case.base,"all196 inverse")
            else:
                need(result["output"]==b"\xa5"*case.output_length,"refusal no writes")
            row={"name":case.name,"call":native.calls,"status":result["status"],
                "output":identity(result["output"]),"pass":True}
            write_json(args.out/("CALL_%03d_RESULT.json"%native.calls),row);records.append(row)
        first=all_cases[1]
        for alias in ("base","request"):
            write_json(args.out/("CALL_%03d_INTENT.json"%(native.calls+1)),
                {"name":"output_alias_"+alias,"expected_full_status":str(ABI_ALIAS)})
            result=native.invoke(first.base,first.request,alias=alias)
            returned+=1
            need(result["status"]==ABI_ALIAS and result["inputs_unchanged"]
                and result["canaries_unchanged"] and result["output"]==b"\xa5"*144,
                "wrapper rejects alias before Core, unchanged caller bytes")
            row={"name":"output_alias_"+alias,"call":native.calls,"status":result["status"],"pass":True}
            write_json(args.out/("CALL_%03d_RESULT.json"%native.calls),row);records.append(row)
        write_json(args.out/("CALL_%03d_INTENT.json"%(native.calls+1)),
            {"name":"all_three_pointers_unaligned","expected_status":144})
        result=native.invoke(first.base,first.request,unaligned=True);returned+=1
        expected=ref.evaluate(first.base,first.request,144)[1]
        need(result["status"]==144 and result["output"]==expected and result["inputs_unchanged"]
            and result["canaries_unchanged"],"byte-ABI unaligned exact output")
        row={"name":"all_three_pointers_unaligned","call":native.calls,"status":result["status"],"pass":True}
        write_json(args.out/("CALL_%03d_RESULT.json"%native.calls),row);records.append(row)
        need(native.calls==returned==len(records)==66,"fixed call budget")
        need(time.monotonic()-start<=45,"acceptance deadline")
        report={"schema":"wsp-hia-f64-bias-native-qualification-v1","status":"PASS_SYNTHETIC_ONLY",
            "source_seal":source_seal,"build_binding":identity((args.target/"BUILD_BINDING.json").read_bytes()),
            "kernel_successes":28,"kernel_refusals":36,"wrapper_alias_refusals":2,
            "native_calls_attempted":native.calls,"native_calls_returned":returned,
            "old_kernel_calls":0,"model_calls":0,"DP_calls":0,"solver_calls":0,
            "records":records,"acceptance_wall_seconds":time.monotonic()-start,
            "full_model_quality_or_production_authority":False}
        rp=write_json(args.out/"RESULTS.json",report)
        write_json(args.out/"COMPLETE.json",{"status":report["status"],"result":rp,"native_calls":66})
        print(json.dumps({"status":report["status"],"native_calls":66,"result":rp},sort_keys=True))
    except BaseException as error:
        write_json(args.out/"FAILURE.json",{"status":"FAIL_OR_UNRESOLVED","error_type":type(error).__name__,
            "error":str(error)[:4096],"native_calls_attempted":0 if native is None else native.calls,
            "native_calls_returned":returned,"no_retry":True})
        raise

if __name__=="__main__":main()
