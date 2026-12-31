#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual finite HIA-program fs-verity execution and same-key recovery.

This consumes an admitted original MCP/HIA-linker delivery and a separately
root-installed operator selection. It does not build replacement ELF bytes,
grant public tool authority, or qualify the native Worker release ledger.
Run in the original 600-second stage within its original 1500-second owner.
"""
from __future__ import annotations
import argparse, contextlib, importlib.util, json, os, stat, sys, time, traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
resource=load(ROOT/"src/mcp/runtime/hia_reviewed_program.py","_business_resource")
host=load(ROOT/"src/mcp/runtime/hia_reviewed_program_host.py","_business_host")
def require(value,message):host.require(value,message)
def save(path,value):
    raw=value if type(value)is bytes else host.canonical(value)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:host.create_file(fd,path.name,raw)
    finally:os.close(fd)
    return {"path":str(path),**host.pin(raw)}
def snapshot_job(path,deadline):
    require(path.is_absolute() and path.resolve(strict=True)==path,"original job path differs")
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd);require(info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700,
            "original private job owner differs")
        names=sorted(os.listdir(fd));require(0<len(names)<=64,"bounded original job inventory required")
        result={}
        for name in names:
            host.guard(deadline);s=os.stat(name,dir_fd=fd,follow_symlinks=False)
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid()
                and not s.st_mode&0o077 and s.st_size<=8<<20,"original job member differs")
            raw=host.read_private(fd,name,8<<20,deadline)
            require(host.stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))==host.stamp(s),
                    "original job member changed during capture")
            result[name]={"raw":raw,"pin":host.pin(raw),"physical":host.stamp(s)}
        require(sorted(os.listdir(fd))==names and host.stamp(os.fstat(fd))==host.stamp(info)
            ==host.stamp(path.lstat()),"original job member set or directory changed")
        return result
    finally:os.close(fd)
def read_json(snapshot,name):
    require(name in snapshot,"missing original owner evidence: "+name)
    return host.decode(snapshot[name]["raw"])
def terminal(result,intent,expected):
    require(result.get("job_id")==intent["job_id"] and result.get("state")=="failed"
        and type(result.get("exit_code"))is int and result["exit_code"]==expected
        and result.get("terminal_publication_confirmed")is True
        and result.get("output_complete")is True and result.get("output_durable")is True
        and result.get("timed_out")is False and result.get("cancelled")is False
        and result.get("status_authoritative")is not False
        and result.get("process_launch_authorized")is False,
        "original process terminal is not the expected finite scalar observation")
    for stream in ("stdout","stderr"):
        require(result.get("log_errors",{}).get(stream)is None
            and result.get("log_truncated",{}).get(stream)is False
            and result.get("log_synced",{}).get(stream)is True
            and result.get("log_bytes",{}).get(stream)=={"seen":0,"stored":0},
            "original complete empty output is not retained")
def assess_job(config,intent,status,snapshot):
    """Require actual kernel EXEC/FSV receipt and exact original durable owner."""
    descriptor=resource.decode(config["programs"][intent["program"]]["descriptor_json"])
    terminal(status,intent,descriptor["expected_exit"])
    request=read_json(snapshot,"request.json")
    require(all(request.get(k)==v for k,v in intent["request"].items()),"actual request differs from intent")
    nonce=request.get("launch_nonce")
    require(type(nonce)is str and len(nonce)==32 and request.get("terminal_publication_protocol")==1,
            "actual process request lacks original launch binding")
    started=read_json(snapshot,"started.json");owner=read_json(snapshot,"owner-intent.json")
    require(started==owner and started["job_id"]==intent["job_id"] and started["launch_nonce"]==nonce
        and started["supervisor_uid"]==os.geteuid() and started.get("supervisor_identity")
        and started.get("invocation_id"),"actual supervisor incarnation is not retained")
    ended=read_json(snapshot,"exit.json");witness=read_json(snapshot,"exit.witness.json")
    require(witness=={"terminal_publication_protocol":1,"job_id":intent["job_id"],
        "launch_nonce":nonce,"exit_sha256":snapshot["exit.json"]["pin"]["sha256"]}
        and ended["job_id"]==intent["job_id"] and ended["launch_nonce"]==nonce
        and all(status.get(k)==v for k,v in ended.items()),"terminal witness or exact owner result differs")
    for stream in ("stdout","stderr"):require(snapshot[stream+".log"]["raw"]==b"","actual native stream differs")
    capture=read_json(snapshot,"reviewed-program-entry.json")
    require(capture["schema"]==resource.CAPTURE_SCHEMA and capture["entry"]==intent["program"]
        and capture["subject_sha256"]==intent["request"]["hia_reviewed_program"]["subject_sha256"]
        and capture["entry_sha256"]==descriptor["image"]["sha256"]
        and capture["image_bytes"]==descriptor["image"]["bytes"]
        and capture["native_program_started"]is False and capture["legacy_worker_envelope_qualified"]is False,
        "original resource capture differs")
    stopped=read_json(snapshot,"worker-connected-verity.json")
    released=read_json(snapshot,"worker-connected-verity-release.json")
    require(stopped["schema"]==released["schema"]=="hepta.hia.worker-connected-fsverity-custody.v1"
        and stopped["entry_capture_schema"]==released["entry_capture_schema"]==resource.CAPTURE_SCHEMA
        and stopped["job_id"]==released["job_id"]==intent["job_id"]
        and stopped["request_digest"]==released["request_digest"]==intent["request_digest"]
        and stopped["selection"]==released["selection"]==intent["request"]["hia_worker_verity_protocol"]
        and stopped["installation_sha256"]==config["installation"]["sha256"]
        and stopped["reference_entry_sha256"]==descriptor["image"]["sha256"]
        and stopped["kernel_exec_stop"]==4 and stopped["ptrace_seized"]is True
        and stopped["read_only_nosuid_nodev_mount"]is True
        and stopped["kernel_fs_verity"]==stopped["fs_verity"]
        and stopped["first_business_instruction_released"]is False,
        "actual immutable kernel EXEC-stop custody differs")
    for label in ("mapped_image","connected_image","sealed_reference"):
        require(all(stopped[label][k]==descriptor["image"][k]for k in ("bytes","sha256")),
                "actual image is not the original HIA linker byte sequence")
    require(stopped["mapped_image"]==stopped["connected_image"]
        and stopped["sealed_reference"]["seals"]==15
        and released["ptrace_detach_returned"]is True
        and released["first_business_instruction_released"]is True
        and released["released_after_deadline"]is False,
        "exact connected inode or original release boundary differs")
    release_fields={"release_submitted_monotonic","ptrace_detach_returned",
        "release_returned_monotonic","released_after_deadline"}
    restored={k:v for k,v in released.items()if k not in release_fields}
    restored["first_business_instruction_released"]=False
    require(restored==stopped,"original verified STOP receipt changed beyond the actual release")
    child=read_json(snapshot,"child.json")
    require(child["pid"]==stopped["child"]["pid"] and child.get("identity",{}).get("kind")=="proc_start_ticks",
            "original native child birth is missing")
    try:
        now=host.process_identity(child["pid"])
    except (FileNotFoundError,ProcessLookupError):original_absent=True
    else:original_absent=now["boot_id"]+":"+now["start_ticks"]!=child["identity"]["value"]
    require(original_absent,"original native child is still present; no cleanup claim")
    cgroup=read_json(snapshot,"reviewed-program-cgroup.json")
    require(cgroup["schema"]=="hepta.hia.reviewed-program-cgroup-origin.v1"
        and cgroup["legacy_worker_subject_used"]is False
        and cgroup["native_worker_ledger_release_authorized"]is False,
        "execution consumer cannot become the native Worker release ledger")
    return {"entry":intent["program"],"expected_scalar":descriptor["expected_exit"],
        "original_process_state":status["state"],"original_process_exit":status["exit_code"],
        "job_id":intent["job_id"],"launch_nonce":nonce,"child":child,
        "exact_hia_final_image":descriptor["image"],"kernel_exec_stop":True,
        "same_connected_inode":True,"original_child_absent_after_confirmed_terminal":True,
        "native_worker_ledger_release_qualified":False}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--operator",type=Path,required=True);p.add_argument("--operator-sha256",required=True)
    p.add_argument("--delivery",type=Path,required=True);p.add_argument("--delivery-sha256",required=True)
    p.add_argument("--output",type=Path,required=True);a=p.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"explicit -I -B required")
    deadline=time.monotonic()+600;out=a.output;out.mkdir(mode=0o700)
    report={"schema":"hepta.hia.reviewed-program-connected-fsverity-integration.v1","status":"STARTED",
        "phase_seconds":600,"cases":[],"refusals":[],"closure_errors":[],
        "producer_tool_replay_qualified":False,"execution_consumer_recovery_qualified":False,
        "whole_business_worker_qualified":False,"native_worker_ledger_release_qualified":False,
        "cross_boot_recovery_qualified":False,"default_memfd_qualified":False}
    try:
        with contextlib.ExitStack()as held:
            raw=held.enter_context(host.capture(str(a.operator),
                {"bytes":a.operator.lstat().st_size,"sha256":a.operator_sha256},deadline,root_owned=True))
            config=host.validate_operator(host.decode(raw),resource)
            require(config["runtime_root"]==str(ROOT),"actual normal Runtime source root differs")
            delivered=held.enter_context(host.capture(str(a.delivery),
                {"bytes":a.delivery.lstat().st_size,"sha256":a.delivery_sha256},deadline))
            delivery=host.decode(delivered)
            require(delivery["schema"]=="hepta.hia.reviewed-program-admission.v1"
                and delivery["status"]=="PASS_REVIEWED_PROGRAM_DELIVERY"
                and delivery["source_pair"]==config["source_pair"]
                and delivery["runtime_binary"]["sha256"]==config["runtime_binary_sha256"]
                and delivery["producer_tool_replay_qualified"]is True,
                "actual producer admission and pair differ")
            for name,selection in config["programs"].items():
                require(selection["descriptor_json"]==delivery["programs"][name]["descriptor_json"],
                    "consumer did not select the admitted original final bytes")
            for name,pin in config["source_pins"].items():held.enter_context(host.capture(str(ROOT/name),pin,deadline))
            report["source_pair"]=config["source_pair"];report["producer_report"]=delivery["producer_report"]
            report["producer_tool_replay_qualified"]=True
            ns=Path(config["namespace"]["path"]);require(not ns.exists(),"fresh original execution namespace required")
            cli=str(ROOT/"deploy/worker-connected-verity/reviewed_program.py")
            base=[config["python"]["path"],"-I","-B",cli]
            def call(label,args,expected_code=0):
                host.guard(deadline)
                receipt,stdout,stderr=host.command(base+args,b"",deadline,25,cwd=str(ROOT))
                save(out/(label+".owner.json"),receipt);save(out/(label+".stdout"),stdout);save(out/(label+".stderr"),stderr)
                require(receipt["returncode"]==expected_code and receipt.get("observed_echild")is True,
                        "actual consumer CLI owner failed: "+label)
                if expected_code==0:
                    require(stderr==b"","actual consumer CLI stderr: "+label);return host.decode(stdout)
                return {"returncode":receipt["returncode"],"stderr":host.pin(stderr)}
            for name,_count,expected in resource.CASES:
                status=call(name+"-start",["start","--operator",str(a.operator),"--operator-sha256",
                    a.operator_sha256,"--program",name])
                key=config["programs"][name]["key"];jid=host.job_id(config["namespace"]["owner"],key)
                with host.namespace(str(ns),create=False,deadline=deadline)as fd:
                    intent=host.decode(host.read_private(fd,"intent-"+jid+".json",1<<20,deadline))
                host.validate_intent(intent,config,key,a.operator_sha256)
                job=Path(intent["request"]["job_dir"]);snapshot=snapshot_job(job,deadline)
                result=assess_job(config,intent,status,snapshot)
                case=out/name;case.mkdir(mode=0o700)
                for filename,row in snapshot.items():save(case/filename,row["raw"])
                before_jobs=sorted((ns/"jobs").iterdir())
                for iteration in range(2):
                    observed=call(name+"-recover-"+str(iteration),["recover","--namespace",str(ns),
                        "--owner",config["namespace"]["owner"],"--key",key,
                        "--operator-sha256",a.operator_sha256])
                    terminal(observed,intent,expected)
                    require(observed["launch_nonce"]==result["launch_nonce"],"recovery changed original launch")
                    require(snapshot_job(job,deadline)==snapshot
                        and sorted((ns/"jobs").iterdir())==before_jobs,"recovery changed original job or created a replacement")
                result["fresh_cli_recoveries"]=2;result["recovery_new_jobs"]=0;report["cases"].append(result)
            original_jobs=sorted((ns/"jobs").iterdir())
            for label,owner,key,digest in (
                ("unknown-key",config["namespace"]["owner"],"unassigned-key",a.operator_sha256),
                ("wrong-owner","other-owner",config["programs"]["probe_zero"]["key"],a.operator_sha256),
                ("wrong-authority",config["namespace"]["owner"],config["programs"]["probe_zero"]["key"],"0"*64)):
                result=call(label,["recover","--namespace",str(ns),"--owner",owner,"--key",key,
                    "--operator-sha256",digest],expected_code=1)
                require(sorted((ns/"jobs").iterdir())==original_jobs,"refusal dispatched a replacement")
                report["refusals"].append({"case":label,**result,"new_jobs":0})
            require(len(original_jobs)==3 and len(report["cases"])==3,"actual finite execution count differs")
            report["execution_consumer_recovery_qualified"]=True
            report["status"]="PASS_ACTUAL_REVIEWED_HIA_PROGRAM_CONNECTED_FSVERITY"
    except BaseException as e:
        report["status"]="FAIL";report["error"]=repr(e);report["traceback"]=traceback.format_exc()
    finally:
        report["record"]=save(out/"REPORT.json",report)
        print(json.dumps(report,sort_keys=True,allow_nan=False))
    return 0 if report["status"].startswith("PASS_")else 1
if __name__=="__main__":raise SystemExit(main())
