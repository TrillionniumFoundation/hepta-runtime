# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One fixed104 synthetic direct-machine-code qualification; no old kernels/model."""
import argparse
import json
import os
from pathlib import Path
import resource
import sys
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import contract as c
import fixtures
import host_checks
import reference as ref
from durable import identity,verify_seal,write_json
from native_api import NativePlanner,ABI_ALIAS

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target",required=True,type=Path)
    p.add_argument("--build-binding-sha256",required=True)
    p.add_argument("--out",required=True,type=Path)
    args=p.parse_args()
    seal=verify_seal(HERE)
    args.out.mkdir(parents=True,exist_ok=False)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(60,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    started=time.monotonic();native=None;returned=0;records=[]
    write_json(args.out/"STARTED.json",{"source_seal":seal,"planned_new_native_calls":104,
        "old_kernel_calls":0,"model_calls":0,"DP_calls":0,"no_retry":True})
    try:
        # Expected packets and independent certificates are complete before image load.
        host,golden=host_checks.run()
        hp=write_json(args.out/"HOST_CHECKS.json",host)
        native=NativePlanner(args.target,args.build_binding_sha256,seal)
        for case in fixtures.cases():
            if time.monotonic()-started>75:
                raise TimeoutError("qualification result deadline")
            write_json(args.out/("CALL_%03d_INTENT.json"%(native.calls+1)),
                {"name":case.name,"graph":identity(case.graph),"box":identity(case.box),
                 "output_length":case.output_length,"expected_full_u64_status":str(case.expected_status),
                 "alias":case.alias,"unaligned":case.unaligned})
            result=native.invoke(case.graph,case.box,case.output_length,
                                 unaligned=case.unaligned,alias=case.alias)
            returned+=1
            ref.need(result["status"]==case.expected_status,"exact full u64 native status")
            ref.need(result["inputs_unchanged"] and result["canaries_unchanged"],"inputs and guard bytes")
            if case.alias:
                ref.need(result["status"]==ABI_ALIAS and result["output"]==b"\xa5"*512,
                         "qualified foreign-buffer alias refusal before writes")
                detail={"wrapper_alias_refusal":True}
            else:
                status,output=golden[case.name]
                ref.need(result["status"]==status and result["output"]==output,
                         "every native output byte equals checked u64 authoring interpretation")
                detail=ref.verify_result(case.graph,case.box,result["status"],result["output"])
            row={"name":case.name,"call":native.calls,"status":result["status"],
                "output":identity(result["output"]),"pass":True,"detail":detail}
            write_json(args.out/("CALL_%03d_RESULT.json"%native.calls),row)
            records.append(row)
        ref.need(native.calls==returned==len(records)==104,"fixed native call budget")
        ref.need(verify_seal(HERE)==seal,"source bytes unchanged after qualification")
        ref.need(identity((args.target/"difference_plan.so").read_bytes())==native.binding["image"],
                 "new image bytes unchanged after qualification")
        ref.need(time.monotonic()-started<=75,"result acceptance deadline")
        counts={"core_valid_frames":sum(x["status"]==512 for x in records),
                "core_admission_refusals":sum(x["status"] in (c.INVALID_EXTENT,c.INVALID_HEADER,
                     c.INVALID_DOMAIN,c.INVALID_PADDING) for x in records),
                "wrapper_alias_refusals":sum(x["status"]==ABI_ALIAS for x in records)}
        ref.need(counts=={"core_valid_frames":62,"core_admission_refusals":40,
                         "wrapper_alias_refusals":2},"frozen matrix scope")
        report={"schema":"wsp-hia-q32-difference-native-qualification-v1",
            "status":"PASS_SYNTHETIC_Q32_ONLY","source_seal":seal,
            "build_binding":identity((args.target/"BUILD_BINDING.json").read_bytes()),
            "host_checks":hp,"native_calls_attempted":native.calls,
            "native_calls_returned":returned,"counts":counts,"records":records,
            "old_kernel_calls":0,"model_calls":0,"DP_calls":0,"weight_edits":0,
            "original_15625_exhaustive_cases_rerun":False,
            "f64_forward_or_quality_authority":False,"production_registration":False,
            "acceptance_wall_seconds":time.monotonic()-started}
        rp=write_json(args.out/"RESULTS.json",report)
        write_json(args.out/"COMPLETE.json",{"status":report["status"],"result":rp,"native_calls":104})
        print(json.dumps({"status":report["status"],"result":rp,"native_calls":104},sort_keys=True))
    except BaseException as error:
        write_json(args.out/"FAILURE.json",{"status":"FAIL_OR_UNRESOLVED",
            "error_type":type(error).__name__,"error":str(error)[:4096],
            "native_calls_attempted":0 if native is None else native.calls,
            "native_calls_returned":returned,"no_retry":True})
        raise

if __name__=="__main__":
    main()
