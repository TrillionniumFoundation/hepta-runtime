#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bound the one release-MCP probe and retain complete waited-child cost on failure."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def publish(path, record):
    raw=(json.dumps(record,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(descriptor,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())

def main():
    parser=argparse.ArgumentParser()
    for name in ("runtime","runtime-sha256","compiler","compiler-sha256",
                 "runtime-source","owned-root","output-directory"):
        parser.add_argument("--"+name,required=True)
    args=parser.parse_args()
    os.umask(0o077)
    folder=Path(__file__).resolve().parent
    output=Path(args.output_directory).resolve()
    if not output.is_dir() or output.is_symlink():
        raise RuntimeError("public receipt directory must already exist as an owned directory")
    child_output=output/"MCP_RESULT.json"
    receipt_path=output/"EXECUTION.json"
    if child_output.exists() or receipt_path.exists():
        raise RuntimeError("one-attempt result exists; never overwrite or rerun")
    protocol_raw=(folder/"PROTOCOL.json").read_bytes()
    record={"schema":"hepta.fixed-complete-checkpoint-release-mcp.execution.v1",
        "protocol_sha256":sha(protocol_raw),"probe_started":False,"probe_waited":False,
        "timed_out":False,"forced_kill":False,"all_pass":False,
        "automatic_retry":False,"promotion":False,"raw_model_data_in_artifact":False}
    started=time.monotonic()
    own_cpu=time.process_time()
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    child=None
    try:
        protocol=json.loads(protocol_raw)
        if protocol["status"]!="SEALED_BEFORE_SINGLE_EXECUTION" or protocol["retries"]!=0:
            raise RuntimeError("single execution protocol was not sealed")
        budget=protocol["whole_probe_budget"]
        if budget!={"wall_seconds":600,"termination_cleanup_seconds":90,
                    "forced_kill_means_unknown":True,"automatic_retry":False}:
            raise RuntimeError("whole-probe fixed budget differs")
        for name,expected in protocol["qualification_source_sha256"].items():
            path=folder/name
            if name not in ("probe.py","loader.py","run.py") or sha(path.read_bytes())!=expected:
                raise RuntimeError("fixed qualification implementation differs")
        helper=Path(args.runtime_source)/protocol["helper_path"]
        if sha(helper.read_bytes())!=protocol["helper_sha256"]:
            raise RuntimeError("fixed MCP ownership helper differs")
        for key in ("runtime","compiler"):
            path=Path(getattr(args,key))
            if sha(path.read_bytes())!=getattr(args,key+"_sha256"):
                raise RuntimeError("fixed executable bytes differ")
        command=[sys.executable,str(folder/"probe.py")]
        for key in ("runtime","runtime_sha256","compiler","compiler_sha256","runtime_source","owned_root"):
            command.extend(["--"+key.replace("_","-"),getattr(args,key)])
        command.extend(["--output",str(child_output)])
        child=subprocess.Popen(command,start_new_session=True)
        record["probe_started"]=True
        record["probe_pid"]=child.pid
        try:
            code=child.wait(timeout=600)
        except subprocess.TimeoutExpired:
            record["timed_out"]=True
            child.terminate()
            try:
                code=child.wait(timeout=90)
            except subprocess.TimeoutExpired:
                record["forced_kill"]=True
                # The fresh probe session contains its owned MCP parents. Workers
                # have server-owned parent-death signals. Failure remains UNKNOWN.
                os.killpg(child.pid,signal.SIGKILL)
                code=child.wait(timeout=10)
        record["probe_waited"]=True
        record["probe_exit_code"]=code
        if child_output.is_file() and not child_output.is_symlink():
            raw=child_output.read_bytes()
            if len(raw)>128*1024:
                raise RuntimeError("bounded MCP receipt exceeded cap")
            result=json.loads(raw)
            record["mcp_result_sha256"]=sha(raw)
            record["mcp_result_all_pass"]=result.get("all_pass") is True
            record["observed_completed_compilers"]=result.get("observed_completed_compilers")
            record["partial_compute_counts_unknown"]=result.get("partial_compute_counts_unknown",True)
            record["all_original_mcp_owners_reaped"]=result.get("gates",{}).get(
                "all_original_mcp_owners_reaped",False)
            record["all_pass"]=(code==0 and result.get("all_pass") is True
                and not record["timed_out"] and not record["forced_kill"]
                and record["all_original_mcp_owners_reaped"])
        else:
            record["partial_compute_counts_unknown"]=record["probe_started"]
    except BaseException as error:
        record["all_pass"]=False
        record["failure_type"]=type(error).__name__
        record["failure_message_sha256"]=sha(str(error).encode())
    finally:
        if child is not None and child.poll() is None:
            record["forced_kill"]=True;record["all_pass"]=False
            try:
                os.killpg(child.pid,signal.SIGKILL)
                record["probe_exit_code"]=child.wait(timeout=10)
                record["probe_waited"]=True
            except BaseException as error:
                record["cleanup_failure_type"]=type(error).__name__
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        record["whole_probe_wall_seconds"]=time.monotonic()-started
        record["outer_body_cpu_seconds"]=time.process_time()-own_cpu
        record["waited_children_user_cpu_seconds"]=after.ru_utime-before.ru_utime
        record["waited_children_system_cpu_seconds"]=after.ru_stime-before.ru_stime
        record["waited_children_cpu_seconds"]=(after.ru_utime-before.ru_utime)+(after.ru_stime-before.ru_stime)
        record["cpu_scope"]="Probe startup/imports and descendants actually waited by their owners; no claim for unobserved or unreaped descendants"
        record["descendant_cost_complete"]=(record["probe_waited"] and not record["forced_kill"]
            and record.get("all_original_mcp_owners_reaped",False))
        record["unreaped_descendant_cost_unknown"]=not record["descendant_cost_complete"]
        publish(receipt_path,record)
        print(json.dumps(record,sort_keys=True))
    if not record["all_pass"]:
        raise SystemExit(1)

if __name__=="__main__":
    main()
