"""One worker, fixed numerical-call deadline, and no late-result acceptance."""
from pathlib import Path
import json
import os
import selectors
import subprocess
import sys
import time
from common import bound, parse, sha, write

def receive_line(process,selector,buffer,deadline):
    while True:
        now=time.monotonic()
        if now>=deadline:
            raise TimeoutError("worker message deadline")
        if b"\n" in buffer:
            line,remaining=buffer.split(b"\n",1)
            if not line or len(line)>8192:
                raise ValueError("worker message extent")
            return parse(line),remaining,now
        ready=selector.select(max(0,deadline-now))
        if not ready:
            raise TimeoutError("worker message deadline")
        data=os.read(process.stdout.fileno(),4096)
        if not data:
            raise RuntimeError("worker closed before complete receipt")
        buffer+=data
        if len(buffer)>16384:
            raise ValueError("worker message overflow")

def kill_wait(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=10)
    return process.returncode

def result_in_window(released,received,finished,limit):
    return released<=received<=finished<=released+limit

def run_once(protocol_path,protocol_sha,protocol,input_path,input_sha,output_path,evidence,private,progress):
    worker=Path(__file__).resolve().parent/"lp_worker.py"
    stderr_path=private/"LP_WORKER.stderr.log"
    output_path=Path(output_path)
    if output_path.exists():
        raise ValueError("numerical output already exists")
    command=[sys.executable,"-B",str(worker),"--protocol",str(protocol_path),
        "--protocol-sha256",protocol_sha,"--input",str(input_path),
        "--input-sha256",input_sha,"--output",str(output_path)]
    started=time.monotonic(); released=None; received=None; exited=None; disposition=None
    observed_ready=None; observed_result=None; returncode=None
    with stderr_path.open("xb") as err:
        if progress["numeric_worker_launch_attempts"]!=0 or progress["numeric_workers_started"]!=0:
            raise ValueError("single worker launch budget")
        progress["numeric_worker_launch_attempts"]+=1
        process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,
            cwd=str(worker.parent),close_fds=True)
        progress["numeric_workers_started"]+=1
        selector=selectors.DefaultSelector()
        selector.register(process.stdout,selectors.EVENT_READ)
        try:
            observed_ready,buffer,_=receive_line(process,selector,b"",started+30.0)
            if (observed_ready.get("event")!="READY" or observed_ready.get("input_sha256")!=input_sha
                    or observed_ready.get("law")!="independent" or observed_ready.get("rows")!=1004
                    or observed_ready.get("width")!=49
                    or observed_ready.get("backend_identity")!=protocol["backend_identity"]):
                raise ValueError("numerical worker READY binding")
            write(evidence/"BEFORE_SOLVE_independent.json",dict(problem="independent",
                max_calls=1,rows=1004,width=49,solver_options=protocol["solver_options"],
                input_sha256=input_sha,ready=observed_ready,
                numerical_result_window_seconds=30.0,no_retry=True))
            progress["solver_call_upper_bound"]=1
            released=time.monotonic()
            process.stdin.write((json.dumps(dict(event="GO",input_sha256=input_sha),
                sort_keys=True)+"\n").encode())
            process.stdin.flush()
            observed_result,buffer,received=receive_line(process,selector,buffer,released+30.0)
            if (observed_result.get("event")!="RESULT" or observed_result.get("solver_calls")!=1
                    or not 0<observed_result.get("bytes",0)<=1000000 or buffer):
                raise ValueError("numerical RESULT schema")
            remaining=released+30.0-time.monotonic()
            if remaining<=0:
                raise TimeoutError("result exit deadline")
            returncode=process.wait(timeout=remaining)
            finished=time.monotonic();exited=finished
            if returncode!=0 or not result_in_window(released,received,finished,30.0):
                raise TimeoutError("numerical result did not complete inside window")
            raw=bound(output_path,observed_result["sha256"])
            if len(raw)!=observed_result["bytes"]:
                raise ValueError("numerical result extent")
            result=parse(raw)
            if (result["schema"]!="wsp35-one-numerical-result-v1"
                    or result["protocol_sha256"]!=protocol_sha
                    or result["input_sha256"]!=input_sha
                    or result["exact_G_sha256"]!=observed_ready["exact_G_sha256"]
                    or result["backend_identity"]!=protocol["backend_identity"]
                    or result["solver"]["solver_calls"]!=1):
                raise ValueError("numerical result identity")
            beta=None if result["beta_hex"] is None else [float.fromhex(v) for v in result["beta_hex"]]
            marginals=None if result["marginals_hex"] is None else [float.fromhex(v) for v in result["marginals_hex"]]
            progress["solver_returns"]=1
            disposition="accepted_inside_numerical_window"
            triple=(beta,marginals,result["solver"])
        except (TimeoutError,subprocess.TimeoutExpired) as error:
            returncode=kill_wait(process)
            if released is None:
                raise RuntimeError("worker initialization timed out before any LP release") from error
            disposition="numerical_window_timeout_no_result_accepted"
            triple=(None,None,dict(solver_calls_confirmed=0,solver_calls_upper_bound=1,
                status="external_numerical_window_timeout",message=str(error),
                numerical_result_accepted=False,no_retry=True,numeric_status_is_not_certificate=True))
        finally:
            if process.poll() is None:
                returncode=kill_wait(process)
            selector.close()
            for stream in (process.stdin,process.stdout):
                try:
                    stream.close()
                except OSError:
                    pass
            finished=time.monotonic()
            receipt=dict(schema="wsp35-one-worker-supervisor-v1",worker_pid=process.pid,
                worker_launch_attempts=progress["numeric_worker_launch_attempts"],
                worker_processes_started=progress["numeric_workers_started"],GO_sent=released is not None,
                confirmed_solver_returns=int(disposition=="accepted_inside_numerical_window"),
                solver_call_upper_bound=int(released is not None),
                disposition=disposition or "failed_before_acceptance",returncode=process.returncode,
                initialization_wall_seconds=None if released is None else released-started,
                numerical_window_seconds=30.0,
                observed_numerical_and_collection_wall_seconds=None if released is None else finished-released,
                result_received_wall_seconds=None if received is None or released is None else received-released,
                worker_exit_wall_seconds=None if exited is None or released is None else exited-released,
                deadline_overrun_seconds=0.0 if released is None else max(0.0,finished-released-30.0),
                whole_worker_wall_seconds=finished-started,
                no_retry=True,late_result_accepted=False,READY=observed_ready,RESULT=observed_result)
            write(evidence/"LP_SUPERVISOR.json",receipt)
    return triple,receipt
