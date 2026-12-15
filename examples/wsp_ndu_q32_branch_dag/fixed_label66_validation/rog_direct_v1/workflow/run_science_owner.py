# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Original120s direct-child owner after exact external three-call ABI authority."""
import argparse,hashlib,json,os,sys
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1")
PYTHON={"path":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12","bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
BINDING={"bytes":2111,"sha256":"7695a191c0b6068d050b1f3d203ccf29da5b390bda8f945a70f2af943efcdbea"}
QUALIFIER={"bytes":7173,"sha256":"2dd99c028553fe740cff8cfa35185cecbef73b87c5aae6507dcdf07f4f329b61"}
OWNER={"bytes":9379,"sha256":"69522006cce383b8ad88edc73dbee67543fa7bec4848dad928324ad84fb750da"}
SEAL="3ef9a575cd2cdf0f032d6b7f33d362c6b1b791422616f03116f74c71b928341d"
RUNNER={"bytes":22529,"sha256":"18fbd3c17eeaa7079a9860fc992f0a50ac1924bacae590347cc72831e98eff54"}
PINS={"python":{"path":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12","bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"},"runner":{"bytes":22529,"sha256":"18fbd3c17eeaa7079a9860fc992f0a50ac1924bacae590347cc72831e98eff54"},"source_seal_sha256":"3ef9a575cd2cdf0f032d6b7f33d362c6b1b791422616f03116f74c71b928341d","image_sha256":"318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5","api_sha256":"3d3a8cf1992a6e72c2b4dcdc9cab31d19a21783e70cde97806c04038436c99e5","contract_sha256":"80da37b56fadfbdd66109e80a90929eb6df9ab0e32ea067eea2ab040c70ff31d"}
def need(ok,why):
    if not ok:raise ValueError(why)
def identity(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--qualification-acceptance-sha256",required=True)
    a=p.parse_args()
    need(len(a.qualification_acceptance_sha256)==64 and
         set(a.qualification_acceptance_sha256)<=set("0123456789abcdef"),"acceptance hash")
    need(identity((ROOT/"tools/cloud120_owner.py").read_bytes())==OWNER,"original owner")
    need("cloud120_owner" not in sys.modules,"owner module ownership")
    sys.path.insert(0,str(ROOT/"tools"))
    import cloud120_owner as owner
    owner.check_file(PYTHON["path"],PYTHON,64<<20)
    owner.check_file(ROOT/"tools/qualify_abi3.py",QUALIFIER,65536)
    bp=ROOT/"control/ACTUAL_BINDING.json"
    owner.check_file(bp,BINDING,65536)
    qpath=ROOT/"run/rog_abi3_attempt_v1/RESULT.json"
    ar=ROOT/"control/QUALIFICATION_ACCEPTANCE.json"
    owner.check_file(ar,{"bytes":ar.lstat().st_size,
        "sha256":a.qualification_acceptance_sha256},65536)
    accept=json.loads(ar.read_bytes()); hs=accept["authoritative_H_status"]
    need(accept["schema"]=="fixed66-rog-abi3-external-acceptance-v1"
         and accept["qualification_request_key"]=="wsp-fixed66-rog-abi3-20261215-5177-v1"
         and accept["scientific_calls_at_acceptance"]==0
         and hs["state"]=="succeeded" and type(hs["exit_code"]) is int
         and hs["exit_code"]==0 and hs["timed_out"] is False and hs["cancelled"] is False
         and hs["output_complete"] is True and hs["output_durable"] is True,
         "actual H child exit/reap authority")
    need(accept["job_id"]==hs["job_id"] and isinstance(hs["job_id"],str)
         and hs["job_id"],"same authoritative qualification job")
    owner.check_file(qpath,accept["RESULT"],131072)
    qr=json.loads(qpath.read_bytes())
    need(qr["status"]=="PASS_ROG_ABI_3" and qr["pins"]==PINS
         and qr["native_call_intents"]==qr["native_returns"]==3
         and 0<=qr["elapsed_seconds"]<=8 and len(qr["returns"])==3,
         "three fixed calls on exact image/source")
    need([x["status_u64"] for x in qr["returns"]]==["72","4294967293","17179869184"],
         "full uint64 expected return sequence")
    need(all(qr[k]==0 for k in ("reference_DP","private_data","model","solver","build",
                               "original78_reruns")),"qualification-only scope")
    config={"request_id":"wsp-fixed66-rog-science-20261215-5177-v1",
      "argv":[PYTHON["path"],"-I","-B",str(ROOT/"source_v4/run_native.py"),
        "--binding",str(bp),"--binding-sha256",BINDING["sha256"],
        "--source-seal-sha256",SEAL],
      "cwd":str(ROOT/"run"),"cpu_id":0,"python":PYTHON,
      "script":{"path":str(ROOT/"source_v4/run_native.py"),**RUNNER},
      "owner_dir":str(ROOT/"run/science_owner_v1"),
      "source_seal_sha256":SEAL,"actual_binding_sha256":BINDING["sha256"]}
    result=owner.run(config)
    print(json.dumps({"status":result["status"],"accepted":result["accepted"],
        "child_reaped":result["child_reaped"],"child_exit_code":result["child_exit_code"],
        "child_interval_seconds":result["child_interval_seconds"],
        "provider":"rog_direct_not_colab"}),flush=True)
    return 0 if result["accepted"] else 1
if __name__=="__main__":raise SystemExit(main())
