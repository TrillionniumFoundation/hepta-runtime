# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only execution correction; existing workspace/failure remain untouched."""
import hashlib
import sys
from pathlib import Path
_COMMON=CARRIER["controls"]["control_common.py"]["content"].encode("utf-8")
if len(_COMMON)!=10812 or hashlib.sha256(_COMMON).hexdigest()!="76eda13af228b2754118881bc415d56273646dc2807bc2ae4c179fa582ffbd59":
    raise RuntimeError("AMENDED_COMMON_PIN")
exec(compile(_COMMON,"control_common.py","exec"),globals())
import shutil
OLD=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2")
NEW=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3")
ORIGINAL_STAGE={"path":str(OLD/"STAGE_RESULT.json"),"bytes":7620,
 "sha256":"5550f11950d23f63a7291ee7e88a63050b2872da4f1768e63e703284127dff50"}
FAILED={"path":str(OLD/"qualification_attempt_v1/RESULTS.json"),"bytes":2713,
 "sha256":"5f81b4cb6e00444f59e10764aff2d37b3ba2af9f448661144f2bed560ace6356"}
LOG_PINS={"stdout":{"bytes":356507,
 "sha256":"c4f4da16766ba82a2edbbebfef9e888f5412d5e7b5353cc24206123b6d773717"},
 "stderr":{"bytes":802170,
 "sha256":"0b6587a4a285a422d598aebd692c8373fedb240382dfce050448624c3fef0b21"}}
CAPACITY={"path":"/home/qq/wsp_f64_crate_capacity_20261215_5177_v1/RESULTS.json",
 "bytes":1810,"sha256":"96d2a8d75ba48d0ba401f4522a5589a7667db9c7fc429413508f4c7e92339e5d"}
PYTHON={"bytes":7477160,
 "sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}

def main():
    initialize_owner(0,20,30,268435456,536870912)
    signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError("STAGE_WALL30")))
    signal.alarm(30)
    identity(Path(sys.executable).resolve(),33554432,PYTHON)
    need(NEW.parent.resolve()==NEW.parent and OLD.resolve()==OLD and
         not NEW.exists() and not NEW.is_symlink(),"CREATE_ONLY_EXECUTION_ROOT")
    stage=bounded_json(ORIGINAL_STAGE)
    need(stage["status"]=="SOURCE_INSTALLED_NOT_COMPILED" and
         stage["all_descendants_reaped"] is True and
         stage["workspace"]==str(OLD/"workspace") and stage["source_count"]==11040 and
         stage["source_bytes"]==250180870 and
         stage["source_snapshot"]=={"path":str(OLD/"SOURCE_SNAPSHOT.json"),"bytes":2092897,
            "sha256":"fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560"},
         "EXACT_OLD_STAGE")
    identity(stage["source_snapshot"]["path"],4194304,stage["source_snapshot"])
    for row in stage["control_files"]:
        identity(row["path"],1048576,row)
    for row in stage["toolchain"].values():
        identity(row["path"],536870912,row)
    failure=bounded_json(FAILED)
    need(failure["status"]=="FAILED_OR_PARTIAL" and failure["tests_executed"]==0 and
         failure["native_calls"]==failure["model_calls"]==0 and
         failure["all_descendants_reaped"] is True and
         failure["source_snapshot"]==stage["source_snapshot"],"EXACT_V2_FAILURE")
    builds=[r for r in failure["runs"] if r["label"]=="BUILD_TEST"]
    fmts=[r for r in failure["runs"] if r["label"]=="FMT_CHECK"]
    need(len(builds)==1 and builds[0]["returncode"]==101 and len(fmts)==1 and
         fmts[0]["returncode"]==0 and len(failure["runs"])==2,
         "V2_FMT_PASS_BUILD_FAILURE_ZERO_TESTS")
    previous_logs=[]
    for stream,wanted in LOG_PINS.items():
        role=builds[0][stream]
        need(role["path"]==str(OLD/("qualification_attempt_v1/logs/BUILD_TEST."+stream)) and
             {k:role[k] for k in ("bytes","sha256")}==wanted,"EXACT_ORIGINAL_LOG_ROLE")
        identity(role["path"],16777216,wanted)
        previous_logs.append(role)
    capacity=bounded_json(CAPACITY,262144)
    need(capacity["schema"]=="wsp-f64-crate-capacity-observation.v1" and
         capacity["status"]=="READONLY_CAPACITY_METADATA_COMPLETE" and
         capacity["host"]=="ai395" and
         all(capacity["admission_hint"].get(k) is True for k in
             ("filesystem_free_ge_8GiB","memory_ge_8GiB","new_root_absent")) and
         capacity["proposed_TMPDIR"]==str(NEW/"qualification_attempt_v1/tmp"),
         "ROOT_BOUND_CAPACITY")
    need(memory_available()>=8589934592 and shutil.disk_usage(NEW.parent).free>=8589934592,
         "CURRENT_STAGE_CAPACITY")
    need(set(CARRIER)=={"schema","controls"} and
         CARRIER["schema"]=="wsp-f64-tmpdir-execution-source.v1" and
         set(CARRIER["controls"])=={"CONFIG.json","control_common.py","qualify_owner.py"},
         "EXACT_THREE_CONTROLS")
    for name,row in CARRIER["controls"].items():
        value=row["content"].encode("utf-8")
        need(pin(value)=={k:row[k] for k in ("bytes","sha256")},"CONTROL_BYTES")
    need(CARRIER["controls"]["CONFIG.json"]["sha256"]==
         "a850916bc596977c3e5f9d765248ed02f56250ba76e4fa3909b30124623f126d",
         "UNCHANGED_ORIGINAL_CONFIG")
    os.umask(0o077)
    NEW.mkdir(mode=0o700);syncdir(NEW.parent)
    result={"schema":"wsp-f64-tmpdir-execution-stage.v1","status":"FAILED_OR_PARTIAL",
            "execution_root":str(NEW),"old_root":str(OLD),"Rust":0,"native":0,"models":0}
    code=1
    try:
        carrier_copy=save(NEW,"STAGE_CARRIER.original.json",CARRIER_RAW)
        stage_source_copy=save(NEW,"STAGE_SOURCE.original.py",STAGE_RAW)
        cp=[]
        for name,row in sorted(CARRIER["controls"].items()):
            cp.append(save(NEW,"controls/"+name,row["content"].encode("utf-8")))
        originals=[]
        for label,role in [("ORIGINAL_STAGE.json",ORIGINAL_STAGE),("V2_FAILURE.json",FAILED),
                           ("CAPACITY.json",CAPACITY)]:
            _,value=identity(role["path"],4194304,role,True)
            originals.append(save(NEW,"originals/"+label,value))
        for role in previous_logs:
            _,value=identity(role["path"],16777216,role,True)
            originals.append(save(NEW,"originals/"+Path(role["path"]).name,value))
        result.update(status="READY_NOT_COMPILED",control_files=cp,original_stage=ORIGINAL_STAGE,
            carrier=carrier_copy,stage_source=stage_source_copy,
            source_snapshot=stage["source_snapshot"],workspace=stage["workspace"],
            previous_result=FAILED,previous_logs=previous_logs,capacity_observation=CAPACITY,
            original_copies=originals,unchanged_source_full_hash_before_compile_required=True,
            tmpdir=str(NEW/"qualification_attempt_v1/tmp"),
            source_reformatted=False,source_reduced=False,old_target_reused=False,
            previous_failure_deleted=False,source_package_unchanged=True,child_file_bytes_max=536870912,
            previous_child_file_bytes_max=67108864,reference_native34_test_elf_bytes=177952944,
            prerequisite="Root readback of this stage, preserved v2 failure and successful capacity observation")
        code=0
    except BaseException as e:
        result["failure"]={"type":type(e).__name__,"message":str(e)[:4000]}
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(10)
        result_pin=save(NEW,"STAGE_RESULT.json",canonical(result))
        if code==0:
            owner=CARRIER["controls"]["qualify_owner.py"]
            bootstrap='import hashlib,sys; p=sys.argv.pop(1); r=open(p,"rb").read(); assert len(r)==%d and hashlib.sha256(r).hexdigest()=="%s"; sys.argv[0]=p; exec(compile(r,p,"exec"),{"__name__":"__main__","__file__":p})' % (owner["bytes"],owner["sha256"])
            request={"host":"ai395","executable":"/usr/bin/python3.14",
             "args":["-I","-B","-u","-c",bootstrap,str(NEW/"controls/qualify_owner.py"),
                     "--stage-sha256",ORIGINAL_STAGE["sha256"],
                     "--execution-stage-sha256",result_pin["sha256"]],
             "cwd":str(NEW),"idempotency_key":"wsp-f64-real-crate-new25-20261215-5177-v3",
             "timeout_seconds":2460,"nice":10,"cpu_quota_percent":100,
             "memory_max_bytes":8589934592}
            save(NEW,"UNEXECUTED_QUALIFY_REQUEST.json",canonical(request))
        print(canonical({"status":result["status"],"stage_result":result_pin,
                         "native":0,"Rust_tests":0,"model":0}).decode(),end="")
        signal.alarm(0)
    return code
raise SystemExit(main())
