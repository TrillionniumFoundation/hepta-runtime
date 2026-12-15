# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Reuse the original single-child owner; source and exact request bind this run."""
from pathlib import Path
import argparse,hashlib,json,sys

OWNER={"bytes":9379,"sha256":"69522006cce383b8ad88edc73dbee67543fa7bec4848dad928324ad84fb750da"}
ROOT=Path("/home/qian-qi/wsp_axis1_native_lpm_20261215_5177_v1")
KEY="wsp-axis1-native192-lpm-20261215-5177-v1"
def need(ok,why):
    if not ok:raise ValueError(why)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--binding",required=True);p.add_argument("--binding-sha256",required=True)
    p.add_argument("--binding-bytes",type=int,required=True)
    p.add_argument("--source-seal-sha256",required=True)
    p.add_argument("--source-seal-bytes",type=int,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    need(here==ROOT/"source_v1","fixed source path")
    raw=(here/"cloud120_owner.py").read_bytes();need(ident(raw)==OWNER,"same original owner bytes")
    sys.path.insert(0,str(here))
    import cloud120_owner as owner
    bp={"bytes":a.binding_bytes,"sha256":a.binding_sha256}
    sp={"bytes":a.source_seal_bytes,"sha256":a.source_seal_sha256}
    owner.check_file(a.binding,bp,1<<20)
    owner.check_file(here/"SOURCE_SEAL.json",sp,1<<20)
    binding=json.loads(Path(a.binding).read_bytes())
    seal=json.loads((here/"SOURCE_SEAL.json").read_bytes())
    need(set(p.name for p in here.iterdir())==set(seal["files"])|{"SOURCE_SEAL.json"},
         "whole frozen source")
    for n,pin in seal["files"].items():
        need(Path(n).name==n,"source basename")
        owner.check_file(here/n,pin,1<<20)
    need(binding["schema"]=="axis1-native192-bound-attempt-v1"
         and binding["request_id"]==KEY and binding["source_directory"]==str(here)
         and binding["source_seal"]==sp and binding["protocol"]==seal["files"]["PROTOCOL_FROZEN.json"]
         and binding["output_directory"]==str(ROOT/"run/evidence")
         and binding["cpu_id"]==0,"single bound scientific attempt")
    runtime=json.loads((here/"RUNTIME_AND_ABI.json").read_bytes())
    py=runtime["python"];owner.check_file(py["path"],py,64<<20)
    need(Path(sys.executable).resolve()==Path(py["path"]).resolve(),"bound Python owner")
    script={"path":str(here/"run_lpm.py"),**seal["files"]["run_lpm.py"]}
    argv=[py["path"],"-I","-B",script["path"],"--binding",a.binding,
          "--binding-sha256",a.binding_sha256,"--binding-bytes",str(a.binding_bytes),
          "--source-seal-sha256",a.source_seal_sha256,"--source-seal-bytes",str(a.source_seal_bytes)]
    cfg={"request_id":KEY,"argv":argv,"cwd":str(ROOT/"run"),"cpu_id":0,
         "python":py,"script":script,"owner_dir":str(ROOT/"run/owner"),
         "source_seal_sha256":sp["sha256"],"actual_binding_sha256":bp["sha256"]}
    receipt=owner.run(cfg)
    accepted=False;error=None;complete_pin=None;result_pin=None
    try:
        if receipt["accepted"]:
            cp=ROOT/"run/evidence/COMPLETE.json"
            need(cp.stat().st_size<=1<<20,"bounded COMPLETE")
            raw=cp.read_bytes();complete_pin=ident(raw);cc=json.loads(raw)
            result_pin=cc["result"]
            owner.check_file(ROOT/"run/evidence/RESULTS.json",result_pin,1<<20)
            rr=json.loads((ROOT/"run/evidence/RESULTS.json").read_bytes())
            owner.check_file(ROOT/"run/evidence/MANIFEST.json",cc["manifest"],1<<20)
            need(rr["status"]==cc["status"]=="COMPLETE_FIXED_192_NATIVE_MEASUREMENT"
                 and rr["source_seal"]==sp and rr["actual_binding"]==bp
                 and rr["counts"]==cc["counts"]
                 and rr["counts"]["native_call_intents"]==rr["counts"]["native_call_returns"]==192
                 and rr["counts"]["native_output_states"]==90396,
                 "complete source/counter links; certificate may still be UNRESOLVED")
            accepted=True
    except BaseException as exc:error=type(exc).__name__+": "+str(exc)
    check={"status":"MEASUREMENT_COMPLETE" if accepted else "FAILED_OR_INDETERMINATE",
        "owner_accepted":receipt["accepted"],"child_reaped":receipt["child_reaped"],
        "child_exit_code":receipt["child_exit_code"],"COMPLETE":complete_pin,
        "RESULTS":result_pin,"error":error,"scientific_acceptance_is_not_adoption":True}
    owner.emit_new(ROOT/"run/owner/SCIENCE_READBACK.json",check)
    print(json.dumps(check),flush=True)
    return 0 if accepted else 1
if __name__=="__main__":raise SystemExit(main())
