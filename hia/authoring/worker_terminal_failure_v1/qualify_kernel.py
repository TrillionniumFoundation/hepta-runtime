#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the experimental HIA profile against owned, disposable systemd units.

No existing job, installed release, journal lease, or default consumer is changed.
The foreign harness gathers observations and performs the native-selected effect.
"""
from __future__ import annotations
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import protocol as p
import support

TERMINAL_SCHEMA="hepta.runtime.experimental-terminal-failure.v1"
WITNESS_SCHEMA="hepta.runtime.experimental-terminal-failure-witness.v1"

def require(ok,message):
    if not ok:
        raise ValueError(message)

def owned_properties(unit,description):
    return ["/usr/bin/systemd-run","--user","--quiet","--unit="+unit,
        "--description="+description,"--property=RemainAfterExit=yes","--property=Restart=no",
        "--property=KillMode=control-group","--property=ProtectControlGroups=yes",
        "--property=NoNewPrivileges=yes","--property=Delegate=no","--property=Nice=10",
        "--property=TimeoutStopSec=5s"]

def supervise(directory,runtime,manifest):
    os.umask(0o077)
    request_raw=p.capture(directory/"request.json")
    owner_raw=p.capture(directory/"owner.json")
    request=p.decode(request_raw)
    policy=support.Native(runtime,manifest)
    child=None
    try:
        # The profile and immutable HIA source were selected before this unit existed.
        require(policy.pin==request["policy_source_sha256"],"pre-spawn native profile differs")
        origin=p.origin(request,owner_raw,request_raw)
        origin_raw=p.canonical(origin)
        p.publish(directory/"origin.json",origin_raw)
        deadline=time.monotonic()+15
        while not (directory/"pin.ready.json").exists():
            if time.monotonic()>=deadline:
                raise TimeoutError("original observer did not retain live cgroup custody before spawn")
            time.sleep(0.01)
        ready=p.decode(p.capture(directory/"pin.ready.json"))
        require(ready=={"origin_sha256":p.sha(origin_raw).hex(),
            "device":origin["device"],"inode":origin["inode"],
            "observer_pid":request["observer_pid"],"observer_start_ticks":request["observer_start_ticks"]},
            "original observer custody acknowledgement differs")
        binding=p.binding(owner_raw,request_raw,origin_raw,observed=True)
        case=request["case"]
        child_source="import sys; print('owned terminal stdout',flush=True); print('owned terminal stderr',file=sys.stderr,flush=True); raise SystemExit(7)"
        if case in ("cancelled","timed_out"):
            child_source="import time; print('owned live child',flush=True); time.sleep(60)"
        elif case=="live_descendant":
            child_source=("import subprocess; subprocess.Popen(['/usr/bin/python3','-I','-S','-B','-c',"
                "'import time; time.sleep(60)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,"
                "stderr=subprocess.DEVNULL,start_new_session=True); print('leader exited; descendant retained',flush=True); raise SystemExit(7)")
        elif case=="incomplete_cleanup":
            child_source=("import subprocess; subprocess.Popen(['/usr/bin/python3','-I','-S','-B','-c',"
                "'import time; time.sleep(60)']); print('leader left an inherited stream',flush=True); raise SystemExit(7)")
        child=subprocess.Popen(["/usr/bin/python3","-I","-S","-B","-c",child_source],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        p.publish(directory/"child.json",p.canonical({"pid":child.pid,"start_ticks":p.ticks(child.pid)}))
        incomplete=False
        if case in ("cancelled","timed_out","incomplete_cleanup"):
            try:
                stdout,stderr=child.communicate(timeout=0.2)
                if case in ("cancelled","timed_out"):
                    raise ValueError("controlled live child ended before the requested stop")
            except subprocess.TimeoutExpired:
                # The original leader remains unreaped at the final group signal.
                os.killpg(child.pid,signal.SIGKILL if case=="incomplete_cleanup" else signal.SIGTERM)
                stdout,stderr=child.communicate(timeout=3)
                incomplete=case=="incomplete_cleanup"
        else:
            stdout,stderr=child.communicate(timeout=5)
        child_code=child.returncode
        require(type(child_code) is int,"original child was not reaped")
        try:
            os.waitpid(child.pid,os.WNOHANG)
        except ChildProcessError as exc:
            child_wait_errno=exc.errno
        else:
            raise ValueError("original child lacks the kernel ECHILD reap postcondition")
        require(child_wait_errno==errno.ECHILD,"original child reap observation differs")
        for name,raw in (("stdout",stdout),("stderr",stderr)):
            p.publish(directory/(name+".log"),raw)
        logs={name:{"seen":len(raw),"stored":len(raw),"synced":True,"truncated":False,
                   "errors":[],"sha256":p.sha(raw).hex()}
              for name,raw in (("stdout",stdout),("stderr",stderr))}
        terminal={"schema":TERMINAL_SCHEMA,"terminal_publication_protocol":1,
            "bindings_hex":binding.hex(),"status_authoritative":not incomplete,
            "launch_confirmed":True,"child_reaped":True,"child_wait_errno":child_wait_errno,
            "cleanup_errors":["original stream deadline expired"] if incomplete else [],
            "effect_unknown":incomplete,"timed_out":case=="timed_out","cancelled":case=="cancelled",
            "exit_code":124 if case=="timed_out" else child_code,"child_exit_code":child_code,
            "output_complete":not incomplete,"output_durable":not incomplete,"logs":logs}
        raw=p.canonical(terminal)
        p.publish(directory/"exit.json",raw)
        p.publish(directory/"exit.witness.json",p.canonical({"schema":WITNESS_SCHEMA,
            "terminal_publication_protocol":1,"bindings_hex":binding.hex(),"exit_sha256":p.sha(raw).hex()}))
        wire,facts=p.packet(directory,1,policy.pin)
        returned,receipt=policy.once(wire)
        require(returned==256,"native retention ABI did not return a disposition")
        decision=p.result(receipt)
        p.publish(directory/"retain.request.bin",wire)
        p.publish(directory/"retain.receipt.bin",receipt)
        p.publish(directory/"retain.observation.json",p.canonical(facts))
        p.publish(directory/"retain.native.json",p.canonical({"decision":decision,"native_calls":policy.calls,
            "source_sha256":policy.pin,"image_sha256":policy.row["image_sha256"]}))
        # Only this native-selected action changes this new profile's supervisor
        # disposition. The original domain exit/cancel/timeout bytes are retained.
        if decision["status"]==0 and decision["action"]==1 and decision["authority_flags"]==[0,0]:
            return 0
        return 125
    finally:
        policy.close()
        if child is not None and child.returncode is None:
            # No child identity was reaped; this signal remains tied to this Popen.
            try:
                os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass

def cleanup_owned(unit,description,origin):
    before=p.show(unit)
    expected=None if origin is None else origin["invocation_id"]
    require(before["Description"]==description and (expected is None or before["InvocationID"]==expected),
        "owned test unit identity changed; cleanup refused")
    stopped=subprocess.run(["/usr/bin/systemctl","--user","stop",unit],env=p.env(),
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
    # The failed fixture may retain a failed unit after stop; only this exact
    # invocation/name is reset. No production unit or wildcard is involved.
    reset=subprocess.run(["/usr/bin/systemctl","--user","reset-failed",unit],env=p.env(),
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
    after=p.show(unit)
    require(stopped.returncode==0 and after["MainPID"]=="0" and after["LoadState"]=="not-found",
        "owned test unit cleanup was not confirmed")
    return {"stop_exit":stopped.returncode,"reset_exit":reset.returncode,"before":before,"after":after}

def run_case(case,output,runtime,manifest,policy):
    directory=output/case
    directory.mkdir(mode=0o700)
    nonce=uuid.uuid4().hex
    job_id="a205-terminal-"+case.replace("_","-")+"-"+nonce[:16]
    unit="hepta-runtime-job-"+job_id+".service"
    description="Hepta Runtime job "+job_id+" "+nonce
    request_digest=p.sha(p.canonical({"case":case,"job_id":job_id,"nonce":nonce})).hex()
    owner={"schema":"hepta.runtime.experimental-terminal-owner.v1","job_id":job_id,
        "owner_key":"hia-agent-"+p.sha(job_id.encode()).hex(),"request_digest":request_digest,
        "subject_sha256":p.sha(b"explicit disposable terminal-profile subject").hex(),
        "lease_sha256":p.sha(("unconsumed-fixture-lease:"+job_id).encode()).hex(),
        "job_sha256":p.sha(b"hepta.hia.worker-release-job.v1\0"+job_id.encode()).hex(),
        "authority_sha256":p.sha(p.canonical({"uid":os.geteuid(),"directory":str(directory)})).hex()}
    request={**{key:owner[key] for key in ("job_id","request_digest","subject_sha256",
        "lease_sha256","job_sha256","authority_sha256")},
        "schema":"hepta.runtime.experimental-terminal-request.v1","case":case,"unit":unit,
        "description":description,"launch_nonce":nonce,"profile":1,
        "observer_pid":os.getpid(),"observer_start_ticks":p.ticks(os.getpid()),
        "policy_source_sha256":policy.pin,"image_sha256":policy.row["image_sha256"]}
    p.publish(directory/"owner.json",p.canonical(owner))
    p.publish(directory/"request.json",p.canonical(request))
    command=owned_properties(unit,description)+["/usr/bin/python3","-I","-S","-B",
        str(Path(__file__).resolve()),"--supervise",str(directory),"--runtime",str(runtime),
        "--manifest",str(manifest)]
    report={"case":case,"unit":unit,"origin":None,"status":"RUNNING","installed_release_lease_consumed":False}
    launched=False
    pin=None
    try:
        launch=subprocess.run(command,env=p.env(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            text=True,timeout=10)
        require(launch.returncode==0,"owned test unit launch was not acknowledged: "+launch.stderr)
        launched=True
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if (directory/"origin.json").exists():
                origin_raw=p.capture(directory/"origin.json")
                report["origin"]=p.decode(origin_raw)
                if pin is None:
                    pin=p.CgroupPin(report["origin"])
                    report["pin_before_spawn"]=pin.initial
                    p.publish(directory/"pin.ready.json",p.canonical({
                        "origin_sha256":p.sha(origin_raw).hex(),
                        "device":pin.identities[0][0],"inode":pin.identities[0][1],
                        "observer_pid":os.getpid(),"observer_start_ticks":p.ticks(os.getpid())}))
            props=p.show(unit)
            if props["MainPID"]=="0" and props["SubState"] in ("exited","failed","dead"):
                break
            time.sleep(0.05)
        require((directory/"retain.receipt.bin").exists(),"owned supervisor did not publish native disposition")
        retain=p.capture(directory/"retain.receipt.bin")
        retain_decision=p.result(retain)
        report["retention"]=retain_decision
        report["unit_after"]=p.show(unit)
        if case=="incomplete_cleanup":
            require(retain_decision["status"]==3 and retain_decision["action"]==0,
                "incomplete original cleanup obtained retention")
            require(report["unit_after"]["ActiveState"]=="failed","refused supervisor was mislabeled successful")
            report["expected_refusal"]="incomplete original cleanup"
        elif case=="lost_pin":
            require(retain_decision["status"]==0 and retain_decision["action"]==1,
                "lost-pin fixture did not retain its terminal unit")
            pin.close()
            try:
                p.packet(directory,2,policy.pin,retain,pin)
            except ValueError as exc:
                require("original live cgroup pin is required" in str(exc),"lost original pin refusal differs")
                report["expected_refusal"]="actual original descriptor custody was closed"
            else:
                raise ValueError("lost original descriptor was silently reacquired")
        else:
            require(retain_decision["status"]==0 and retain_decision["action"]==1,
                "complete non-success terminal did not retain its original unit")
            wire,facts=p.packet(directory,2,policy.pin,retain,pin)
            returned,receipt=policy.once(wire)
            require(returned==256,"native terminal observer did not return a disposition")
            decision=p.result(receipt)
            report["observation"]=decision
            report["kernel"]=facts
            p.publish(directory/"observe.request.bin",wire)
            p.publish(directory/"observe.receipt.bin",receipt)
            p.publish(directory/"observe.observation.json",p.canonical(facts))
            if case=="live_descendant":
                require(decision["status"]==8 and decision["action"]==0,
                    "live original descendants obtained terminal eligibility")
                report["expected_refusal"]="actual kernel cgroup remains populated"
            else:
                expected={"failed":1,"cancelled":2,"timed_out":3}[case]
                require(decision["status"]==0 and decision["action"]==2 and decision["outcome"]==expected
                    and decision["authority_flags"]==[0,0],"native terminal classification differs")
        report["status"]="PASS"
    except BaseException as exc:
        report["status"]="FAIL"
        report["error"]=type(exc).__name__+": "+str(exc)
        if launched:
            journal=subprocess.run(["/usr/bin/journalctl","--user","-u",unit,"--no-pager","-n","30"],
                env=p.env(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=5)
            report["owned_unit_journal_tail"]=journal.stdout[-10000:]
        raise
    finally:
        if launched:
            try:
                report["cleanup"]=cleanup_owned(unit,description,report["origin"])
            except BaseException as exc:
                report["status"]="FAIL"
                report["cleanup_error"]=type(exc).__name__+": "+str(exc)
                if pin is not None:
                    pin.close()
                p.publish(directory/"CASE.json",p.canonical(report))
                raise
        if pin is not None:
            pin.close()
        p.publish(directory/"CASE.json",p.canonical(report))
    return report

def controls(policy,directory):
    original=p.capture(directory/"observe.request.bin")
    retained=p.capture(directory/"retain.request.bin")
    rows=[]
    def reject(label,wire,expected=None,*,capacity=320,workspace=64):
        returned,raw=policy.once(wire,capacity,workspace)
        value=None if returned!=256 else p.result(raw)
        require((returned==0xfffffffd and expected=="abi") or
            (returned==256 and value["status"]!=0 and value["action"]==0 and value["outcome"]==0
             and value["authority_flags"]==[0,0] and (expected is None or value["status"]==expected)),
            "native negative control admitted: "+label)
        rows.append({"case":label,"input_sha256":p.sha(wire).hex(),"return_word":returned,
            "status":None if value is None else value["status"]})
    def changed(wire,offset,value):
        raw=bytearray(wire)
        struct.pack_into("<Q",raw,offset,value)
        return bytes(raw)
    for size in (0,1,255,len(original)-1,len(original)+1):
        wire=original[:size] if size<=len(original) else original+b"\0"
        reject("extent-"+str(size),wire,"abi")
    reject("short-output",original,"abi",capacity=255)
    reject("short-workspace",original,"abi",workspace=63)
    reject("long-workspace",original,"abi",workspace=65)
    for offset in (0,8,16,24,32,240,248):
        reject("closed-header-"+str(offset),changed(original,offset,99),1)
    for offset in (40,48,56):
        reject("unknown-terminal-"+str(offset),changed(original,offset,0),3)
        reject("retain-unknown-terminal-"+str(offset),changed(retained,offset,0),3)
    for value in (0,4,77):
        reject("unconfirmed-kernel-reap-"+str(value),changed(original,216,value),3)
        reject("retain-unconfirmed-kernel-reap-"+str(value),changed(retained,216,value),3)
    for offset in (80,88):
        reject("incomplete-terminal-"+str(offset),changed(original,offset,1),3)
    for offset,value in ((64,0),(72,0),(128,999),(136,999),(144,999),(152,0),
                         (160,999),(168,999),(176,999),(184,0),(192,1),(200,1),(208,1)):
        reject("incomplete-log-"+str(offset),changed(original,offset,value),4)
    for offset in (704,2304):
        for index in range(448):
            raw=bytearray(original)
            raw[offset+index]^=1
            reject("complete-binding-"+str(offset)+"-"+str(index),bytes(raw),2)
    for start in (1152,1408):
        for offset in (0,16,24,32,40,56,160,192,224):
            raw=bytearray(original)
            raw[start+offset]^=1
            reject("kernel-incarnation-"+str(start+offset),bytes(raw),6)
    for offset,value in ((72,0),(80,1),(88,2),(96,0),(104,0),(112,1),(120,0),(128,0),(136,0),(144,1)):
        raw=changed(changed(original,1152+offset,value),1408+offset,value)
        reject("unit-policy-"+str(offset),raw,7)
    live=bytearray(original)
    live[1152:1664]=retained[1152:1664]
    live[2880:3008]=retained[2880:3008]
    for start in (1152,1408):
        for offset,value in ((64,0),(80,2),(152,1)):
            struct.pack_into("<Q",live,start+offset,value)
    reject("live-populated-fact",bytes(live),8)
    for offset in range(0,64,8):
        raw=changed(changed(original,2880+offset,77),2944+offset,77)
        reject("original-descriptor-custody-"+str(offset),raw,12)
    for offset in (1696,1728,1792,1824,1888,1920,1952):
        raw=bytearray(original)
        raw[offset]^=1
        reject("evidence-binding-"+str(offset),bytes(raw),9)
    for index in range(256):
        raw=bytearray(original)
        raw[2048+index]^=1
        reject("retention-receipt-"+str(index),bytes(raw),10)
    for index in range(64):
        raw=bytearray(original)
        raw[1984+index]=1
        reject("reserved-tail-"+str(index),bytes(raw),1)
    for offset in (2752,2784,2816,2848):
        raw=bytearray(original)
        raw[offset]^=1
        reject("complete-stream-hash-"+str(offset),bytes(raw),4)
    for offset,value in ((96,2),(104,2),(112,1<<63),(120,1<<63)):
        reject("invalid-outcome-"+str(offset),changed(original,offset,value),5)
    reject("successful-domain-is-separate",changed(changed(original,112,0),120,0),5)
    reject("ambiguous-timeout-cancel",changed(changed(original,96,1),104,1),5)
    reject("timeout-wrong-exit",changed(original,96,1),5)
    reject("changed-original-child-exit",changed(original,120,8),5)
    before=struct.unpack_from("<Q",original,224)[0]
    reject("missing-observation-time",changed(original,224,0),11)
    reject("backward-observation-time",changed(original,232,before-1),11)
    reject("expired-observation-time",changed(original,232,before+15000000001),11)
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",type=Path,required=True)
    parser.add_argument("--manifest",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--supervise",type=Path)
    args=parser.parse_args()
    runtime=args.runtime.resolve(strict=True)
    manifest=args.manifest.resolve(strict=True)
    require(sys.platform=="linux" and os.uname().machine=="x86_64","experimental kernel profile requires Linux x86-64")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"isolated unoptimized process required")
    if args.supervise is not None:
        raise SystemExit(supervise(args.supervise.resolve(strict=True),runtime,manifest))
    require(args.output is not None,"qualification output required")
    output=args.output.absolute()
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    os.umask(0o077)
    policy=support.Native(runtime,manifest)
    report={"schema":"hepta.runtime.worker-terminal-failure.kernel-development.v1","status":"RUNNING",
        "source_sha256":policy.pin,"image_sha256":policy.row["image_sha256"],"cases":[],
        "cold_qualified":False,"default_route_enabled":False,"successful_consumer_changed":False,
        "installed_release_lease_consumed":False,"cross_reboot_qualified":False,
        "business_effect_success_claimed":False,"hostile_operator_containment_claimed":False,
        "all_kernel_teardown_complete_claimed":False,"observer_restart_recovery_qualified":False,
        "kernel":os.uname().release,
        "scope":"explicit prospective profile, actual same-boot owned systemd units, native HIA policy; no production admission"}
    try:
        for case in ("failed","cancelled","timed_out","live_descendant","incomplete_cleanup","lost_pin"):
            report["cases"].append(run_case(case,output,runtime,manifest,policy))
            print(json.dumps({"case":case,"status":"PASS"}),flush=True)
        report["negative_controls"]=controls(policy,output/"failed")
        report["native_calls_in_observer"]=policy.calls
        report["status"]="PASS"
        print(json.dumps({"status":"PASS","native_calls":policy.calls,
            "negative_controls":len(report["negative_controls"]),"cases":len(report["cases"]),
            "cold_qualified":False,"installed_release_lease_consumed":False}),flush=True)
    except BaseException as exc:
        report["status"]="FAIL"
        report["error"]=type(exc).__name__+": "+str(exc)
        raise
    finally:
        policy.close()
        p.publish(output/"REPORT.json",p.canonical(report))

if __name__=="__main__":
    main()
