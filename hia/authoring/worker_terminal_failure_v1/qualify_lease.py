#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual kernel -> terminal HIA -> native original journal finite integration.

Every journal and systemd unit belongs to this newly created experiment. The
prepared installed-subject bytes are real archived bytes. Operator authority,
leases and business child programs are disposable qualification fixtures.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import protocol as p
import support
import qualify_kernel as kernel
from lease_consumer import ProspectiveLeaseConsumer,OWNER_SCHEMA,PROOF_FILE

SUBJECT_PIN="b317fd820bfe2deacc8f73797c737cf6d9630c16704157ad4bce294210d99be6"
SOURCE_PIN="699fc626434ab5420a938e6565a05e8c71f2add1697e2c970908b331b48eb46d"
IMAGE_PIN="b8c912b75456ed0858f71c770cca7b4f1355d7f5236c7175080552602290d1c3"
MODULES=("hia_loaded_source","hia_native_admission_io","hia_json_preflight_native",
    "hia_installed_release_ledger_protocol","hia_installed_release_ledger_native",
    "hia_installed_release_journal","hia_installed_release_helper_ops")

def require(value,message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def pinned(path):
    return {"path":str(path),"sha256":sha(path.read_bytes())}

def replace_original(path,raw):
    before=path.stat()
    with path.open("r+b",buffering=0) as handle:
        handle.write(raw);handle.truncate();os.fsync(handle.fileno())
    after=path.stat()
    require((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),
        "controlled write replaced the original inode")

def snapshot(journal):
    return {path.name:path.read_bytes() for path in sorted(journal.iterdir())}

def held_refusal(consumer,journal,label,rows):
    before=snapshot(journal)
    require(not (consumer.directory/PROOF_FILE).exists(),"negative control already has a proof")
    try:
        consumer.consume()
    except (ValueError,RuntimeError,OSError) as exc:
        error=type(exc).__name__+": "+str(exc)
    else:
        raise ValueError("negative original lease control was admitted: "+label)
    require(snapshot(journal)==before,"refusal changed the complete original journal: "+label)
    require(not (consumer.directory/PROOF_FILE).exists(),"refusal published a releasable proof")
    rows.append({"case":label,"status":"REFUSED","error":error,
        "complete_original_journal_unchanged":True,"proof_published":False})
    return error

def setup_selection(case_root,hepta,subject,image,authority,manifest):
    source=case_root/"capture"
    (source/"hepta").mkdir(parents=True,mode=0o700)
    (source/"tools").mkdir(mode=0o700)
    source_paths=["hepta/"+name+".py" for name in MODULES]
    source_paths+=["tools/hia_installed_release_ledger_helper.py"]
    for path in source_paths:
        raw=(hepta/path).read_bytes()
        require(sha(raw)==manifest["files"][path]["sha256"],
            "complete restored capture closure differs: "+path)
        p.publish(source/path,raw)
    subject_path=case_root/"subject.json";p.publish(subject_path,subject)
    image_path=case_root/"ledger.image.bin";p.publish(image_path,image)
    source_path=case_root/"installed_release_ledger.hepta"
    raw=(hepta/"examples/hia_bootstrap/installed_release_ledger.hepta").read_bytes()
    require(sha(raw)==SOURCE_PIN,"original complete ledger HIA source differs")
    p.publish(source_path,raw)
    config={"schema":"hepta.hia.installed-release-ledger-helper-config.v1",
        "subject":pinned(subject_path),"policy_image":pinned(image_path),
        "policy_source":pinned(source_path),
        "helper":pinned(source/"tools/hia_installed_release_ledger_helper.py"),
        "authority_sha256":authority,"journal_root":str(case_root/"journal"),
        "modules":{"hepta."+name:pinned(source/("hepta/"+name+".py")) for name in MODULES}}
    raw=p.canonical(config)
    config_path=case_root/"config.json";p.publish(config_path,raw)
    return {"config_path":str(config_path),"config_sha256":sha(raw),"config_json":raw.decode()},config

def helper(selection,config,owner=None):
    command=["/usr/bin/python3","-I","-S","-B",config["helper"]["path"],
        "--config",selection["config_path"],"--config-sha256",selection["config_sha256"]]
    if owner is None:
        command.append("--initialize-offline");raw=b""
    else:
        raw=p.canonical({"schema":"hepta.hia.installed-release-ledger-helper-request.v1",
            "operation":"bind_first_owner","subject_sha256":owner["subject_sha256"],
            "lease_sha256":owner["lease_sha256"],"body_sha256":owner["request_digest"],
            "job_sha256":owner["job_sha256"]})
    completed=subprocess.run(command,input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    require(completed.returncode==0 and completed.stderr==b"",
        "original native helper did not bind: "+completed.stderr.decode(errors="replace")[:4096])
    result=p.decode(completed.stdout)
    require(result["native_policy"] is True and result["captured_sources_rechecked"] is True
        and result["process_launch_authorized"] is False
        and result["installed_release_deletion_authorized"] is False,
        "helper source or authority boundary differs")
    return result

PENDING_CHILD=r'''
import os,json,sys,time
value=json.load(sys.stdin)
scope={"__name__":"hia_owned_intent_control","CAPTURE_SOURCE":value["capture"]}
exec(compile(value["source"],"<fixed-runtime:pending-control>","exec",dont_inherit=True,optimize=0),scope)
with scope["captured_sources"](value["query"],value["bindings"],time.monotonic()+15) as (config,subject,image,modules,guard):
    lp=modules["hepta.hia_installed_release_ledger_protocol"]
    policy=modules["hepta.hia_installed_release_ledger_native"].NativeInstalledReleaseLedger(image,config["policy_image"]["sha256"],config["policy_source"]["sha256"])
    Journal=modules["hepta.hia_installed_release_journal"].InstalledReleaseJournal
    class OriginalIntentStop(Journal):
        def _after_io(self,stage):
            if stage=="intent_durable":os._exit(79)
    b=value["bindings"]
    with OriginalIntentStop(config["journal_root"],subject,config["authority_sha256"],policy,create=False) as journal:
        guard()
        journal.apply_observed(lp.UNKNOWN,lease=lp.digest_bytes(b["lease_sha256"]),body=lp.digest_bytes(b["request_digest"]),job=lp.digest_bytes(b["job_sha256"]))
raise SystemExit(98)
'''

def original_pending_intent(consumer,runtime,journal):
    before=(journal/"ledger.bin").read_bytes()
    payload={"query":consumer.query,"bindings":consumer.bindings,
        "source":(runtime/"src/mcp/runtime/hia_release_terminal.py").read_text(),
        "capture":(runtime/"src/mcp/runtime/hia_release_ledger_transport.py").read_text()}
    completed=subprocess.run(["/usr/bin/python3","-I","-S","-B","-c",PENDING_CHILD],
        input=p.canonical(payload),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    require(completed.returncode==79 and completed.stdout==b"" and completed.stderr==b"",
        "actual original writer did not stop at its durable intent")
    raw=p.capture(journal/"intent.json",4096)
    require((journal/"ledger.bin").read_bytes()==before and p.decode(raw)["request_hex"],
        "original pending event changed its previous state")
    return {"original_child_reaped":True,"actual_child_exit":79,
        "intent_sha256":sha(raw),"previous_state_unchanged":True,
        "automatic_recovery":False}

def run_case(case,output,runtime,hepta,terminal_manifest,subject,image,closure,policy):
    case_root=output/case;case_root.mkdir(mode=0o700)
    state=case_root/"state";state.mkdir(mode=0o700)
    jobs=state/"jobs";jobs.mkdir(mode=0o700)
    nonce=uuid.uuid4().hex
    job_id="a205-lease-"+case.replace("_","-")+"-"+nonce[:16]
    directory=jobs/job_id;directory.mkdir(mode=0o700)
    unit="hepta-runtime-job-"+job_id+".service"
    description="Hepta Runtime job "+job_id+" "+nonce
    authority=sha(p.canonical({"uid":os.geteuid(),"directory":str(case_root)}))
    selection,config=setup_selection(case_root,hepta,subject,image,authority,closure)
    subject_value=p.decode(subject)
    body=sha(p.canonical({"case":case,"job_id":job_id,"nonce":nonce,
        "subject_sha256":SUBJECT_PIN,"ledger_config_sha256":selection["config_sha256"],
        "terminal_source_sha256":policy.pin,"terminal_image_sha256":policy.row["image_sha256"]}))
    owner_key="hia-agent-"+sha(job_id.encode())
    lease=sha(p.canonical({"schema":"hepta.hia.worker-release-lease.v1","owner_key":owner_key,
        "job_id":job_id,"subject_sha256":SUBJECT_PIN,"authority_sha256":authority})[:-1])
    owner={"schema":OWNER_SCHEMA,"job_id":job_id,"owner_key":owner_key,
        "request_digest":body,"subject_sha256":SUBJECT_PIN,
        "collection_sha256":subject_value["collection"]["sha256"],
        "inventory_sha256":subject_value["worker"]["inventory_sha256"],
        "lease_sha256":lease,"job_sha256":sha(b"hepta.hia.worker-release-job.v1\0"+job_id.encode()),
        "authority_sha256":authority,"ledger_config_sha256":selection["config_sha256"]}
    request={key:value for key,value in owner.items() if key not in ("schema","owner_key")}
    request.update(schema="hepta.runtime.experimental-terminal-request.v1",case=case,unit=unit,
        description=description,launch_nonce=nonce,profile=1,observer_pid=os.getpid(),
        observer_start_ticks=p.ticks(os.getpid()),policy_source_sha256=policy.pin,
        image_sha256=policy.row["image_sha256"])
    p.publish(directory/"owner.json",p.canonical(owner))
    p.publish(directory/"request.json",p.canonical(request))
    initialized=helper(selection,config)
    bound=helper(selection,config,owner)
    require(initialized["status"]=="INITIALIZED" and bound["status"]=="BOUND",
        "prospective helper did not establish the original bound lease")
    journal=Path(config["journal_root"])
    report={"case":case,"status":"RUNNING","unit":unit,"origin":None,
        "helper_initialization":initialized,"helper_binding":bound,"controls":[],
        "actual_prepared_subject_bytes":True,"installed_production_lease_consumed":False}
    consumer=None;pin=None;launched=False
    try:
        consumer=ProspectiveLeaseConsumer(runtime,directory,selection,policy)
        original=snapshot(journal)
        command=kernel.owned_properties(unit,description)+["/usr/bin/python3","-I","-S","-B",
            str(Path(__file__).with_name("qualify_kernel.py")),"--supervise",str(directory),
            "--runtime",str(runtime),"--manifest",str(terminal_manifest)]
        launched_result=subprocess.run(command,env=p.env(),stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,timeout=10)
        require(launched_result.returncode==0,
            "new owned unit launch was not acknowledged: "+launched_result.stderr.decode(errors="replace"))
        launched=True
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if (directory/"origin.json").exists() and pin is None:
                origin_raw=p.capture(directory/"origin.json")
                report["origin"]=p.decode(origin_raw)
                pin=p.CgroupPin(report["origin"])
                consumer.attach_original_pin(pin)
                report["original_live_pin"]=pin.initial
                p.publish(directory/"pin.ready.json",p.canonical({
                    "origin_sha256":sha(origin_raw),"device":pin.identities[0][0],
                    "inode":pin.identities[0][1],"observer_pid":os.getpid(),
                    "observer_start_ticks":p.ticks(os.getpid())}))
            props=p.show(unit)
            if props["MainPID"]=="0" and props["SubState"] in ("exited","failed","dead"):
                break
            time.sleep(0.05)
        require((directory/"retain.receipt.bin").exists(),"new supervisor did not publish its native retention decision")
        report["retention"]=p.result(p.capture(directory/"retain.receipt.bin"))
        report["unit_after"]=p.show(unit)
        if case=="failed":
            # An actual durable unknown-launch marker must not acquire the
            # release effect, even when the independently observed kernel is quiet.
            terminal_path=directory/"exit.json";witness_path=directory/"exit.witness.json"
            terminal_raw=p.capture(terminal_path);witness_raw=p.capture(witness_path)
            altered=p.decode(terminal_raw);altered["launch_confirmed"]=False
            altered_raw=p.canonical(altered)
            witness=p.decode(witness_raw);witness["exit_sha256"]=sha(altered_raw)
            try:
                replace_original(terminal_path,altered_raw)
                replace_original(witness_path,p.canonical(witness))
                held_refusal(consumer,journal,"unknown-launch-marker",report["controls"])
            finally:
                replace_original(terminal_path,terminal_raw);replace_original(witness_path,witness_raw)
            request_path=directory/"request.json";request_raw=p.capture(request_path)
            altered=p.decode(request_raw);altered["request_digest"]="ab"*32
            try:
                replace_original(request_path,p.canonical(altered))
                held_refusal(consumer,journal,"changed-complete-original-request",report["controls"])
            finally:
                replace_original(request_path,request_raw)
            config_path=Path(selection["config_path"]);config_raw=config_path.read_bytes()
            try:
                replace_original(config_path,config_raw+b" ")
                held_refusal(consumer,journal,"changed-pinned-ledger-config",report["controls"])
            finally:
                replace_original(config_path,config_raw)
        if case in ("failed","cancelled","timed_out"):
            released=consumer.consume()
            require(released["changed"] and released["retained_lease"]["state"]==3,
                "actual HIA ledger did not release its own original bound lease")
            expected={"failed":1,"cancelled":2,"timed_out":3}[case]
            require(released["terminal_decision"]["outcome"]==expected,
                "original domain failure classification changed")
            first=snapshot(journal)
            repeated=consumer.consume()
            require(not repeated["changed"] and repeated["proof_sha256"]==released["proof_sha256"]
                and repeated["state_sha256"]==released["state_sha256"]
                and snapshot(journal)==first,"same-owner readback repeated the native release effect")
            report["release"]=released;report["same_owner_readback"]=repeated
            report["local_original_lease_released"]=True
        else:
            if case=="lost_pin":
                pin.close()
            if case=="pending_intent":
                report["pending_intent_control"]=original_pending_intent(consumer,runtime,journal)
            held_refusal(consumer,journal,case,report["controls"])
            require((journal/"ledger.bin").read_bytes()==original["ledger.bin"],
                "negative kernel integration replaced original lease state")
            report["local_original_lease_released"]=False
            report["original_bound_state_unchanged"]=True
            if case=="pending_intent":
                require((journal/"intent.json").exists(),"original durable pending intent was recovered or erased")
                report["original_pending_intent_retained"]=True
        report["journal_final"]={name:{"bytes":len(raw),"sha256":sha(raw)}
            for name,raw in snapshot(journal).items()}
        report["status"]="PASS"
    except BaseException as exc:
        report["status"]="FAIL";report["error"]=type(exc).__name__+": "+str(exc)
        if launched:
            diagnostic=subprocess.run(["/usr/bin/journalctl","--user","-u",unit,"--no-pager","-n","25"],
                env=p.env(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=5)
            report["owned_unit_journal_tail"]=diagnostic.stdout[-10000:]
        raise
    finally:
        if consumer is not None:
            consumer.close()
        if launched:
            try:
                report["cleanup"]=kernel.cleanup_owned(unit,description,report["origin"])
            except BaseException as exc:
                report["status"]="FAIL";report["cleanup_error"]=type(exc).__name__+": "+str(exc)
                if pin is not None:pin.close()
                p.publish(case_root/"CASE.json",p.canonical(report))
                raise
        if pin is not None:pin.close()
        p.publish(case_root/"CASE.json",p.canonical(report))
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","subject","ledger-image","terminal-manifest","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    os.umask(0o077)
    runtime=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    subject=args.subject.read_bytes();image=args.ledger_image.read_bytes()
    require(sha(subject)==SUBJECT_PIN and sha(image)==IMAGE_PIN,"explicit original subject or current native image differs")
    closure_path=hepta/"docs/HIA_INSTALLED_RELEASE_SOURCE_RESTORATION_A205.json"
    closure_raw=closure_path.read_bytes();closure=p.decode(closure_raw)
    require(closure["development_native_image"]["sha256"]==IMAGE_PIN
        and closure["current_cold_qualification"] is False
        and closure["installed_lease_released"] is False,"restored source qualification scope differs")
    args.output.mkdir(parents=True,mode=0o700,exist_ok=False)
    sources={path.name:sha(path.read_bytes()) for path in Path(__file__).parent.glob("*.py")}
    policy=support.Native(runtime,args.terminal_manifest.resolve(strict=True))
    report={"schema":"hepta.runtime.experimental-terminal-ledger-integration.v1",
        "status":"RUNNING","cases":[],"source_sha256":sources,
        "ledger_source_sha256":SOURCE_PIN,"ledger_image_sha256":IMAGE_PIN,
        "prepared_subject_sha256":SUBJECT_PIN,"prepared_subject_bytes":len(subject),
        "restored_closure_manifest_sha256":sha(closure_raw),
        "actual_prepared_subject_bytes":True,"synthetic_local_operator_authority_and_lease":True,
        "actual_kernel_observation":True,"native_terminal_policy":True,"native_ledger_policy":True,
        "python_disposition_policy":False,"foreign_execution_and_io_substrate":True,
        "default_route_enabled":False,"installed_production_lease_consumed":False,
        "worker_business_executed":False,"cold_qualified":False,
        "cross_boot_qualified":False,"observer_restart_qualified":False,
        "successful_consumer_changed":False,"automatic_journal_recovery":False,
        "installed_release_deletion_executed":False,"whole_stack_closure":False}
    started=time.monotonic()
    try:
        for case in ("failed","cancelled","timed_out","live_descendant","incomplete_cleanup","lost_pin","pending_intent"):
            row=run_case(case,args.output,runtime,hepta,args.terminal_manifest,subject,image,closure,policy)
            report["cases"].append({"case":case,"status":row["status"],
                "local_original_lease_released":row["local_original_lease_released"],
                "negative_controls":len(row["controls"]),"report_sha256":sha(p.capture(args.output/case/"CASE.json",1<<20))})
        require(sources=={path.name:sha(path.read_bytes()) for path in Path(__file__).parent.glob("*.py")},
            "executing source changed during actual qualification")
        require(closure_path.read_bytes()==closure_raw,"restored source manifest changed")
        report["status"]="PASS"
    finally:
        report["native_terminal_observer_calls"]=policy.calls
        report["elapsed_seconds"]=time.monotonic()-started
        try:
            policy.close()
        except BaseException:
            report["status"]="FAIL"
            raise
        finally:
            if report["status"]=="RUNNING":report["status"]="FAIL"
            p.publish(args.output/"REPORT.json",p.canonical(report))
            print(json.dumps(report,sort_keys=True),flush=True)
    return 0 if report["status"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
