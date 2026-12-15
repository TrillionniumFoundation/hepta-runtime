# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Frozen66 thin transport entry; runtime controls only, no numerical implementation."""
import hashlib, json, os, platform, resource, signal, sys, time
from pathlib import Path
import private_bundle as bundle
import original_shards
import cloud120_owner
PYTHON={"path":"/usr/bin/python3.13","bytes":6536120,
        "sha256":"dc9c6efba6e3583b8a2570140928b5278d8d39858dfcfe3792ca39daba7e045f"}
SEAL="d6ae6dc72dc4480c00b2dc2d50c6e7460b592cd3823267215bb73ed1a277b19c"
PROTOCOL="36d02fd628e6c4e6abe8e73d5b5e29e11cf68798055c073a176314dcdac2dce1"
SOURCE_FILES=["BINDING_TEMPLATE.json","ENVIRONMENT_AMENDMENT.json","INPUT_SELECTION.json","ORIGINAL_INPUT_MANIFEST.json","PROTOCOL_FROZEN.json","README.zh-CN.md","REQUEST_TEMPLATE.json","SOURCE_SEAL.json","api.py","authority.py","certificates.py","cohort.py","common.py","contract.py","encode.py","inputs.py","native_calls.py","program.py","run_native.py","view.py","world.py"]
def encoded(obj):return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()+b"\n"
def alarm(_sig,_frame):raise TimeoutError("transport_parent_alarm")
def main(cfg):
    started=time.monotonic();os.umask(0o077)
    bundle.need(set(cfg)=={"schema","request_id","task_root","bundle","rows",
        "binding_template_relative","source_relative","source_seal_sha256","protocol_sha256"},
        "cloud_transport_schema")
    bundle.need(cfg["schema"]=="hepta-fixed66-private-transport-v1"
        and cfg["request_id"]=="wsp-q32-fixed-label66-20261215-5177-v1"
        and cfg["source_seal_sha256"]==SEAL and cfg["protocol_sha256"]==PROTOCOL,
        "fixed_science_and_single_intent")
    root=Path(cfg["task_root"]);work=Path.cwd().resolve()
    bundle.need(str(root)=="/content/wsp_q32_fixed_label66_20261215_5177_v1",
                "fixed_task_root")
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,1<<30))
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32<<20,)*2)
    bundle.need(0 in os.sched_getaffinity(0),"fixed_cpu_unavailable")
    os.sched_setaffinity(0,{0})
    signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,270)
    writer=original_shards.Shards(work);owner=None;output=None;owner_attempted=False
    report={"schema":"hepta-fixed66-transport-receipt-v1","status":"PREPARATION_FAILED",
        "request_id":cfg["request_id"],"scientific_child_started":False,
        "inputs_decoded_by_transport_as_graphs":0,"additional_model_solver_native_DP":0,
        "scope":"byte staging, one frozen child owner, original output archive only"}
    exit_code=2
    try:
        bundle.need(sys.version_info[:3]==(3,13,18) and sys.platform=="linux"
            and platform.machine()=="x86_64" and sys.byteorder=="little",
            "observed_integer_runtime_gate")
        cloud120_owner.check_file(PYTHON["path"],PYTHON,64<<20)
        bundle.need(os.statvfs("/content").f_bavail*os.statvfs("/content").f_frsize>=256<<20,
                    "minimum_free_storage")
        inputroot=Path(os.environ["HEPTA_PRIVATE_INPUT_ROOT"])
        bundle.need(inputroot.is_absolute() and inputroot.resolve()==inputroot,"verified_input_root")
        rows=cfg["rows"];bundle.check_rows(rows)
        src=bundle.clean(cfg["source_relative"])
        bundle.need(src=="source_v2" and cfg["binding_template_relative"]=="transport/BINDING_TEMPLATE.json"
            and set(cfg["bundle"])=={"name","bytes","sha256"}
            and cfg["bundle"]["name"]=="fixed66-private-inputs.tar","fixed_transport_paths")
        public={"CANDIDATES_FROZEN.json","COMPLETE.json","FRESH_SCHEDULES.json",
                "NUMERIC_PROFILE.json","RESULTS.json","RUN_STARTED.json"}
        public.update(f"worlds/{kind}_{i:02d}.json" for kind in ("iid","ood") for i in range(16))
        wanted={src+"/"+n for n in SOURCE_FILES}|{"public/"+n for n in public}|{
            "private/PRIVATE_ORIGINALS.zip","native/q32_branch_dag.so",
            "label/WITNESS_CERTIFICATE.json","label/SELECTED_LABEL_PLAN.json",
            "authority/RESULT.json","authority/COMPLETE.json","transport/BINDING_TEMPLATE.json"}
        bundle.need(len(wanted)==66 and set(rows)==wanted,"exact66_transport_roles")
        bundle.need(rows[src+"/SOURCE_SEAL.json"]["sha256"]==SEAL
            and rows[src+"/PROTOCOL_FROZEN.json"]["sha256"]==PROTOCOL,"fixed_source_control_rows")
        input_result=bundle.extract(inputroot/cfg["bundle"]["name"],
            {"bytes":cfg["bundle"]["bytes"],"sha256":cfg["bundle"]["sha256"]},rows,root)
        # Only task control JSON is parsed; graph/NPZ/ZIP values stay opaque here.
        stage_owner=json.loads((inputroot/"OWNER.json").read_bytes())
        c=stage_owner["context"]
        bundle.need(c["task_id"]==cfg["request_id"],"actual_runtime_task")
        actual={"schema":"hepta-fixed66-actual-executor-v1",
            "job":{k:c[k] for k in ("job_id","endpoint","kernel_id","session_id",
                 "profile_hash","account_identity_sha256","provision_key","code_sha256")},
            "python":PYTHON,"implementation":sys.implementation.name,
            "version":list(sys.version_info[:3]),"uname":list(os.uname()),
            "affinity":sorted(os.sched_getaffinity(0)),"source_seal_sha256":SEAL}
        actual_raw=encoded(actual)
        control=root/"transport_control";control.mkdir(mode=0o700,exist_ok=False)
        bundle.new(control/"ACTUAL_EXECUTOR.json",actual_raw)
        br=bundle.clean(cfg["binding_template_relative"])
        b=json.loads(bundle.read(root/br,rows[br],65536))
        bundle.need(b["source_seal_sha256"]==SEAL and b["protocol_sha256"]==PROTOCOL
            and b["cpu_id"]==0 and b["python_executable"]==PYTHON["path"]
            and b["python_executable_sha256"]==PYTHON["sha256"]
            and b["out_dir"]==str(root/"q32_fixed_label66_attempt_v1"),"binding_fixed_fields")
        eo=b["execution_owner"]
        bundle.need(eo=={"provider":"colab","context_label":"__CURRENT_JOB__",
            "runtime_identity":{"kind":"root_observed_runtime_manifest","sha256":"__CURRENT_RUNTIME_SHA256__"}},
            "only_two_declared_runtime_placeholders")
        eo["context_label"]="colab:"+c["job_id"]
        eo["runtime_identity"]["sha256"]=bundle.sha(actual_raw)
        binding_raw=encoded(b);binding_path=control/"ACTUAL_BINDING.json"
        bundle.new(binding_path,binding_raw)
        bundle.need(time.monotonic()-started<=30,"transport_preparation_deadline")
        script=root/src/"run_native.py"
        owner_config={"request_id":cfg["request_id"],"argv":[PYTHON["path"],"-I","-B",str(script),
            "--binding",str(binding_path),"--binding-sha256",bundle.sha(binding_raw),
            "--source-seal-sha256",SEAL],"cwd":str(root),"cpu_id":0,
            "python":PYTHON,"script":{"path":str(script),**rows[src+"/run_native.py"]},
            "owner_dir":str(root/"owner"),"source_seal_sha256":SEAL,
            "actual_binding_sha256":bundle.sha(binding_raw)}
        bundle.new(control/"OWNER_CONFIG.json",encoded(owner_config))
        report.update(input_bundle=input_result,actual_executor_sha256=bundle.sha(actual_raw),
            actual_binding_sha256=bundle.sha(binding_raw),source_seal_sha256=SEAL)
        owner_attempted=True
        owner=cloud120_owner.run(owner_config)
        report.update(scientific_child_started=owner["child_started"],
            child_reaped=owner["child_reaped"],child_exit_code=owner["child_exit_code"],
            child_owner_accepted=owner["accepted"])
        bundle.need(owner["child_reaped"] or not owner["child_started"],"child_reap_unconfirmed")
        output=root/"q32_fixed_label66_attempt_v1"
        complete=output/"evidence/COMPLETE.json"
        report["scientific_COMPLETE_present"]=complete.is_file() and not complete.is_symlink()
        report["status"]="CHILD_FINISHED_AWAITING_ARCHIVE" if owner["child_started"] else "OWNER_PREPARATION_FAILED"
    except BaseException as exc:
        report.update(error_type=type(exc).__name__,error=str(exc)[:512])
        if owner_attempted and owner is None:
            report["scientific_child_started"]=None
            report["status"]="CHILD_STATUS_UNKNOWN"
        elif owner is not None and owner["child_started"] and not owner["child_reaped"]:
            report["status"]="CHILD_REAP_UNCONFIRMED"
        else:report["status"]="PREPARATION_OR_CHILD_FAILED"
    # A missing owner return is never interpreted as zero science.
    can_archive=(not owner_attempted) or (owner is not None and
                (owner["child_reaped"] or not owner["child_started"]))
    try:
        if can_archive and root.exists():
            archive=original_shards.archive({"science":root/"q32_fixed_label66_attempt_v1",
                "owner":root/"owner","transport_control":root/"transport_control"},writer)
        else:archive={"tar_complete":False,"reason":"child_finality_not_established"}
        writer.close();shards=writer.receipt()
        bundle.need(not archive.get("tar_complete") or shards["writer_accounting_matches"],
                    "actual_output_byte_accounting")
        report["output_originals"]=archive;report["shards"]=shards
        transport_acceptance=time.monotonic()-started
        report["transport_acceptance_elapsed_seconds"]=transport_acceptance
        accepted=(owner is not None and owner["accepted"] and
                  report.get("scientific_COMPLETE_present") is True and
                  archive.get("tar_complete") is True and
                  shards["writer_accounting_matches"] and transport_acceptance<=250)
        report["accepted"]=accepted
        report["status"]="CHILD_ACCEPTED_ORIGINALS_PRESERVED" if accepted else report["status"]
        manifest={"schema":"hepta-fixed66-original-artifact-shards-v1",
            "request_id":cfg["request_id"],"archive":archive,"shards":shards,
            "all_outputs_private":True,"scientific_values_recomputed_by_transport":False}
        manifest_raw=encoded(manifest);bundle.need(len(manifest_raw)<=1<<20,"transport_manifest_cap")
        bundle.new(work/"SHARD_MANIFEST.json",manifest_raw)
        report["artifact_manifest"]={"bytes":len(manifest_raw),"sha256":bundle.sha(manifest_raw)}
        report["runtime_release_confirmed_by_entry"]=False
        report["release_owner"]="formal HeptaCompute collect then original manage release"
        report["finalization_is_separate_from_scientific90_and_owner120"]=True
        raw=encoded(report);bundle.need(len(raw)<=1<<20,"transport_receipt_cap")
        bundle.new(work/"TRANSPORT_RECEIPT.json",raw)
        exit_code=0 if accepted else 2
    except BaseException as exc:
        report.update(status="OUTPUT_PRESERVATION_INCOMPLETE",accepted=False,
            output_error_type=type(exc).__name__,output_error=str(exc)[:512])
        try:writer.close()
        except BaseException:pass
        try:
            raw=encoded(report);bundle.need(len(raw)<=1<<20,"failure_receipt_cap")
            bundle.new(work/"TRANSPORT_RECEIPT.json",raw)
        except BaseException:pass
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps({"status":report["status"],"accepted":report.get("accepted",False),
        "scientific_child_started":report.get("scientific_child_started"),
        "child_reaped":report.get("child_reaped"),"original_outputs_private":True,
        "elapsed_seconds":time.monotonic()-started}),flush=True)
    return exit_code
