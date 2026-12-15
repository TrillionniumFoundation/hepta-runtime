"""Local subprocess supervision only; HeptaCompute owns dispatch and its job identity."""
import os
from pathlib import Path
import signal
import resource
import subprocess
import sys
import time
from common import (Refusal, canonical, fresh_dir, identity, minimal_env, sha,
                    write_json, write_raw, file_manifest, fsync_dir)

class UnreconciledWorker(RuntimeError):
    pass

def safe_to_continue(receipt):
    return receipt.get("process_started") is True and receipt.get("reaped") is True

def observed_by_acceptance_deadline(observed_at, deadline):
    # Observation time, not merely wait(timeout=...) configuration, governs acceptance.
    return observed_at is not None and observed_at <= deadline

def child_CPU():
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime+usage.ru_stime

def bounded_wait(process, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(process.args, 0)
    return process.wait(timeout=remaining)

def kill_and_reap(process, overall_deadline):
    if process.poll() is not None:
        return True
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        bounded_wait(process, overall_deadline)
    except subprocess.TimeoutExpired:
        return False
    return process.poll() is not None

def run_worker(root, parent, arm, packet, source_seal_sha256, protocol_sha256,
               environment, counters, ledger):
    slot = fresh_dir(Path(parent)/arm)
    packet_identity = write_raw(slot/"INPUT.packet.zip", packet, 0o400)
    request = {"schema":"fair-margin-worker-request-v1","arm":arm,
               "packet_sha256":packet_identity["sha256"],
               "source_seal_sha256":source_seal_sha256,"protocol_sha256":protocol_sha256,
               "environment":environment}
    request_identity = write_json(slot/"REQUEST.json",request)
    command = [sys.executable,"-B",str(Path(root)/"worker.py"),
               "--request",str(slot/"REQUEST.json"),"--request-sha256",request_identity["sha256"],
               "--packet",str(slot/"INPUT.packet.zip"),"--out",str(slot/"out"),
               "--source-seal-sha256",source_seal_sha256]
    write_json(slot/"EXEC_INTENT.json",{"command":command,"request":request_identity,
               "max_LP_calls":int(arm=="direct_lp"),
               "max_projected_steps":16384 if arm=="projected_supergradient" else 0,
               "acceptance_wall_seconds":85,"kill_reap_reserve_seconds":5,
               "worker_outer_wall_seconds":90,"no_retry":True})
    counters["worker_launch_attempts"] += 1
    ledger.emit("worker_launch_intent",arm=arm)
    proc = None
    started = time.monotonic()
    children_CPU_before = child_CPU()
    deadline = started + 90
    acceptance_deadline = started + 85
    reaped, timed_out = False, False
    return_observed_at = None
    launch_error = None
    stdout = open(slot/"stdout.log","xb")
    stderr = open(slot/"stderr.log","xb")
    try:
        proc = subprocess.Popen(command,cwd=slot,env=minimal_env(),stdin=subprocess.DEVNULL,
                                stdout=stdout,stderr=stderr,start_new_session=True,close_fds=True)
        counters["worker_processes_started"] += 1
        ledger.emit("worker_process_started",arm=arm,pid=proc.pid)
        try:
            bounded_wait(proc,acceptance_deadline)
            return_observed_at = time.monotonic()
            reaped = True
            if not observed_by_acceptance_deadline(return_observed_at, acceptance_deadline):
                # The process is reaped, but a late wait observation is not a timely result.
                timed_out = True
        except subprocess.TimeoutExpired:
            timed_out = True
            reaped = kill_and_reap(proc,deadline)
    except BaseException as error:
        launch_error = type(error).__name__
        if proc is not None:
            reaped = kill_and_reap(proc,deadline)
        raise
    finally:
        if proc is not None and proc.poll() is None and time.monotonic()<deadline:
            reaped = kill_and_reap(proc,deadline)
        for stream in (stdout,stderr):
            stream.flush(); os.fsync(stream.fileno()); stream.close()
        fsync_dir(slot)
        waited_CPU = child_CPU()-children_CPU_before if reaped else None
        receipt = {
            "schema":"fair-margin-worker-supervisor-v1","arm":arm,"request":request_identity,
            "packet":packet_identity,"process_started":proc is not None,
            "pid":None if proc is None else proc.pid,"return_code":None if proc is None else proc.poll(),
            "timed_out":timed_out,"reaped":reaped,
            "wait_return_observed_at_monotonic":return_observed_at,
            "acceptance_deadline_monotonic":acceptance_deadline,
            "wait_return_observed_within_acceptance_deadline":observed_by_acceptance_deadline(return_observed_at,acceptance_deadline),
            "accepted_as_timely_process_return":proc is not None and reaped and not timed_out
                and observed_by_acceptance_deadline(return_observed_at,acceptance_deadline)
                and time.monotonic() <= deadline and proc.returncode==0
                and waited_CPU is not None and waited_CPU <= 60.0,
            "wall_seconds":time.monotonic()-started,"launch_exception":launch_error,
            "reaped_child_CPU_seconds":waited_CPU,
            "child_CPU_scope":"RUSAGE_CHILDREN delta, including startup and finalization; parent spawns only this one sequential worker.",
            "possible_LP_calls_upper":int(arm=="direct_lp"),
            "possible_projected_steps_upper":16384 if arm=="projected_supergradient" else 0,
            "no_metric_or_parameter_output_decoded_by_supervisor":True,
            "transport_framework_added":False
        }
        write_json(slot/"SUPERVISOR.json",receipt)
    if not safe_to_continue(receipt):
        raise UnreconciledWorker("worker not reaped; stop pair, never launch the next worker")
    # Opaque byte sealing only. Results are interpreted after both workers terminate.
    receipt["opaque_files"] = file_manifest(slot)
    sealed = write_json(slot/"OUTPUT_SEAL.json",receipt["opaque_files"])
    ledger.emit("worker_terminal",arm=arm,return_code=proc.returncode,output_seal=sealed)
    return {"slot":str(slot),"supervisor":receipt,"output_seal":sealed}
