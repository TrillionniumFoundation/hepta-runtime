"""One bounded source-pinned HISTORICAL_OPTION_CYCLE64 owner; no train/predict role."""
from __future__ import annotations
import argparse,base64,ctypes,fcntl,json,os,re,resource,selectors,shlex,signal,stat,subprocess,sys,time
from pathlib import Path
from capture_support import *

GUARD_ROOT=Path("/home/alex/.local/share/heptatrader/laya-guard/releases/d0cd7ea3c18b9eaef9c28559a812785830c042f0fa829b7b29db67895890d9e1")
WRAPPER=Path("/home/alex/.config/heptatrader-laya-resident/279493d0ea9c4b0a2244c20c85b8743daaf4a82c77284b93db3ee34716f1a9e0.json")
WRAPPER_SHA="b6760d5a84266efc7e70e174a4b87139763fc59d824f6b42839cfb172b5334e0"
UNIT_INPUTS={
 "/home/alex/.config/systemd/user/heptatrader-laya-trainer.service":"616f9fc8cdf8571b411ab8aa4a2f7a778a41de795ad86b3354661099a1edcdfb",
 "/home/alex/.config/systemd/user/heptatrader-laya-trainer.service.d/90-resident-guard.conf":"03575861dbd4faf91acd686273398af06de70c8ff705d84f79ebbcd1d158e012",
 "/home/alex/.config/systemd/user/heptatrader-laya-trainer.service.d/95-price-bootstrap-producer-7cd27ee2919f.conf":"c681aa6e9b1b0a98e8729467ba7dc79484b7295771c459c0dde7c97e23baa132"}
GUARD_FILES={
 "common.py":"d936d9778ebc9597803ae9900926f625ec4f644c0ce0a0736eec615863e44eb9",
 "resident_comgr_cache.py":"1c0fae029b16b34bc80e344fe5d194654dcfc6a256b76bed7654e0aa1835f372",
 "resident_live_source.py":"ab2b6760b5bcc2614724161c84908e79c637f3c2ff88322d5886dab4946924c8",
 "resident_resource_guard.py":"2eb29494f25e7c94c7d9b109e36479e01044c5d5e846aee252634f97ebea1cc7",
 "value_priority_admission.py":"edabc16fa2c048b2a42cb67d4b2672503eb1eadde02fb10d7afad9e269a58cb7"}

class CommandObservationError(RuntimeError):
    def __init__(self,reason,receipt):
        super().__init__(reason);self.command_receipt=receipt

def command_read(argv,timeout=5,cap=65536):
    buffers={"stdout":bytearray(),"stderr":bytearray()};child=None;sel=selectors.DefaultSelector()
    failure=None;cleanup_errors=[];rc=None;started=time.monotonic()
    try:
        child=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        for key,stream in (("stdout",child.stdout),("stderr",child.stderr)):
            os.set_blocking(stream.fileno(),False);sel.register(stream,selectors.EVENT_READ,key)
        deadline=started+timeout
        while sel.get_map():
            need(time.monotonic()<deadline,"READ_ONLY_COMMAND_TIMEOUT")
            for key,_ in sel.select(min(.1,max(0,deadline-time.monotonic()))):
                b=os.read(key.fd,65536)
                if not b:sel.unregister(key.fileobj);continue
                buffers[key.data].extend(b)
                need(sum(map(len,buffers.values()))<=cap,"READ_ONLY_COMMAND_OUTPUT_CAP")
        rc=child.wait(timeout=max(.01,deadline-time.monotonic()))
    except BaseException as exc:
        failure={"type":type(exc).__name__,"text":str(exc)[:2048]}
    finally:
        if child is not None:
            try:
                if child.poll() is None:child.kill()
                rc=child.wait(timeout=5)
            except BaseException as exc:cleanup_errors.append(repr(exc))
            for stream in (child.stdout,child.stderr):
                try:stream.close()
                except BaseException as exc:cleanup_errors.append(repr(exc))
        sel.close()
    receipt={"argv":argv,"exit_code":rc,"elapsed_seconds":time.monotonic()-started,
        "pid":None if child is None else child.pid,"failure":failure,"cleanup_errors":cleanup_errors,
        "automatic_retry":False,"captured_bytes":sum(map(len,buffers.values())),
        "cap_bytes":cap,"cap_overshoot_received_chunk_max_bytes":65536,"raw":{}}
    for name,value in buffers.items():
        raw=bytes(value);receipt["raw"][name]={"bytes":len(raw),"sha256":sha(raw),"base64":base64.b64encode(raw).decode()}
        try:receipt[name]=raw.decode("utf-8")
        except UnicodeDecodeError:
            receipt[name]=None
            if failure is None:failure={"type":"UnicodeDecodeError","text":name}
    receipt["failure"]=failure
    if failure is not None or cleanup_errors:raise CommandObservationError("READ_ONLY_COMMAND_FAILED",receipt)
    return receipt

def properties(unit,keys):
    r=command_read(["/usr/bin/systemctl","--user","show",unit,"--property="+",".join(keys)])
    fields=dict(line.split("=",1) for line in r["stdout"].splitlines() if "=" in line)
    if r["exit_code"]!=0 or not set(keys)<=set(fields):
        raise CommandObservationError("SYSTEMD_READ_OR_FIELDS_FAILED",r)
    return fields,r

def seconds(s):
    if s.isdecimal():return int(s)/1000000
    parts=re.findall(r"([0-9]+(?:\.[0-9]+)?)(us|ms|min|s|h)",s)
    need(parts and "".join(n+u for n,u in parts)==s.replace(" ",""),"SYSTEMD_DURATION")
    return sum(float(n)*{"us":1e-6,"ms":.001,"min":60,"s":1,"h":3600}[u] for n,u in parts)

def check_unit():
    keys=("MainPID","ControlGroup","KillMode","RuntimeMaxUSec","TimeoutStopUSec","MemoryMax","TasksMax","Restart","SendSIGKILL")
    f,r=properties(UNIT,keys)
    groups=[line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
    need(int(f["MainPID"])==os.getpid() and groups==[f["ControlGroup"]]
       and f["ControlGroup"].endswith("/"+UNIT) and f["KillMode"]=="control-group"
       and f["Restart"]=="no" and f["SendSIGKILL"]=="yes"
       and 0<seconds(f["RuntimeMaxUSec"])<=UNIT_SECONDS
       and 0<seconds(f["TimeoutStopUSec"])<=STOP_SECONDS
       and 0<int(f["MemoryMax"])<=MEMORY_BYTES and 0<int(f["TasksMax"])<=TASK_LIMIT,"BOUNDED_OWNING_UNIT")
    return f,r

def verify_guard(evidence):
    pins=[]
    for path,h in UNIT_INPUTS.items():pins.append(pinned(path,h,65536,False)[1])
    w,wp=json_pin(WRAPPER,WRAPPER_SHA,65536)
    need(w["guard_files_sha256"]==GUARD_FILES and w["trade_authority"] is False and w["max_heavy_workers"]==1,"EXACT_GUARD_CONFIG")
    for name,h in GUARD_FILES.items():pins.append(pinned(GUARD_ROOT/"historical_training"/name,h,256*1024,False)[1])
    original,op=json_pin(w["original_config"],w["original_config_sha256"],64*1024)
    need(original["python"]==PYTHON and Path(original["runtime_directory"])==RUNTIME,"CURRENT_GUARD_RUNTIME")
    f,actual=properties("heptatrader-laya-trainer.service",("FragmentPath","DropInPaths","ExecStart","WorkingDirectory"))
    evidence.json("EFFECTIVE_TRAINER_UNIT.json",actual)
    need(f["FragmentPath"]==next(iter(UNIT_INPUTS)) and Path(f["WorkingDirectory"])==RUNTIME,"LOADED_TRAINER_UNIT")
    need(shlex.split(f["DropInPaths"])==list(UNIT_INPUTS)[1:],"LOADED_DROPIN_SET")
    match=re.search(r"argv\[\]=(.*?);",f["ExecStart"])
    need(match is not None and shlex.split(match.group(1))==[PYTHON,"-B","-m","historical_training.resident_resource_guard","--config",str(WRAPPER),"--role","trainer"],"LOADED_GUARD_COMMAND")
    sys.path[:0]=[str(GUARD_ROOT),str(RUNTIME/"learn"),str(RUNTIME/"scripts")]
    from historical_training import resident_resource_guard as guard
    need(Path(guard.__file__).resolve()==GUARD_ROOT/"historical_training/resident_resource_guard.py","EXACT_LOADED_GUARD_MODULE")
    need(guard.verify_config(w)==original,"ORIGINAL_GUARD_VERIFICATION")
    from laya_cell.resident import bootstrap_still_off
    bootstrap_still_off()
    return guard,w,original,{"wrapper":wp,"original_config":op,"source_pins":pins,"effective_unit_read":actual}

class CaptureGate:
    """New historical capture profile. Original memory/PSI/hold and priority remain."""
    def __init__(self,guard,wrapper,original,evidence):
        self.guard=guard;self.c=wrapper;self.original=original;self.evidence=evidence
        self.role="wsp-fixed32-option-cycle64";self.root=Path(wrapper["state_root"]);self.draining=False
        self.lease=guard.Lease(self.root/"heavy-worker.lock");self.sequence=0
    def check(self,persist=False):
        from laya_cell.resident_queue import inspect
        now=int(time.time()*1000)
        memory_text=Path("/proc/meminfo").read_text();psi_text=Path("/proc/pressure/memory").read_text()
        held=os.path.lexists(self.c["manual_hold_path"])
        r=self.guard.assess_resources(self.guard.parse_meminfo(memory_text),
            self.guard.parse_full_psi(psi_text),now,held,role="owner-advisory")
        # The role above selects the unchanged conservative 8GiB/PSI resource
        # class. It is not an owner consumption or a train/predict identity.
        r["actual_work_profile"]=PROFILE;r["historical_inputs_only"]=True
        r["current_live_quote_admission_claimed"]=False
        if self.c.get("value_priority") is not None:
            from historical_training.value_priority_admission import decision
            blocked,reason,proof=decision(self.c["value_priority"],"evaluator",now)
            r["original_value_priority"]=proof
            if blocked:r["admit_new_worker"]=False;r["reasons"].append(reason)
        q=inspect(self.original);r["original_queue"]=q
        if q["viable_pending_evaluations"]:
            r["admit_new_worker"]=False;r["reasons"].append("VIABLE_ORIGINAL_EVALUATION_HAS_PRIORITY")
        disk=os.statvfs(OUT);r["disk_available_bytes"]=disk.f_bavail*disk.f_frsize
        if r["disk_available_bytes"]<256*1024**2:
            r["admit_new_worker"]=False;r["reasons"].append("CAPTURE_DISK_RESERVE")
        if persist or not r["admit_new_worker"]:
            self.sequence+=1
            self.evidence.json("ADMISSION_%03d.json"%self.sequence,
                {"assessment":r,"original_meminfo":memory_text,"original_memory_PSI":psi_text})
        return r
    def acquire(self):
        need(self.check(True)["admit_new_worker"],"CAPTURE_RESOURCE_OR_PRIORITY_HOLD")
        need(self.lease.acquire(),"ORIGINAL_HEAVY_LEASE_BUSY")
        try:need(self.check(True)["admit_new_worker"],"POST_LEASE_ADMISSION_DENIED")
        except BaseException:self.lease.release();raise
    def record_exit(self,code,subject):
        # Reuse original fatal-native hold semantics, with truthful capture role.
        return self.guard.Gate.record_native_exit(self,code,subject)

def hold_owned_failure(gate,evidence,subject,reason,detail):
    record=evidence.json("OWNED_PROCESS_HOLD.json",{"profile":PROFILE,"subject":subject,"reason":reason,"detail":detail})
    marker={"schema":"heptatrader.operator-diagnostic-hold.v1","owner":"wsp-laya-fixed32-option-cycle64",
       "reason":reason,"created_ms":int(time.time()*1000),
       "scope":"NEW_HEAVY_GPU_WORK_ONLY_ORIGINAL_CPU_CLOSEOUT_CONTINUES",
       "evidence":{"receipt_path":str(evidence.root/record["name"]),"receipt_sha256":record["sha256"]},
       "release_conditions":"Verify this exact bounded unit and all recorded owned children are gone; root reviews the complete failure. No automatic release."}
    from historical_training.common import write_once
    path=Path(gate.c["manual_hold_path"])
    if not os.path.lexists(path):
        try:write_once(path,marker)
        except Exception:
            if not os.path.lexists(path):raise
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)

def pump(process,evidence,gate,cancelled):
    sel=selectors.DefaultSelector();fds={};read=stored=0;last=None;errors=[];started=time.monotonic();next_check=started
    for name,pipe in (("stdout",process.stdout),("stderr",process.stderr)):
        os.set_blocking(pipe.fileno(),False);sel.register(pipe,selectors.EVENT_READ,name)
        fds[name]=os.open(evidence.root/("worker."+name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
    try:
        while process.poll() is None or sel.get_map():
            need(not cancelled[0],"CAPTURE_CANCELLED")
            need(time.monotonic()-started<WORKER_SECONDS,"WORKER_WALL_DEADLINE")
            if time.monotonic()>=next_check:
                # Admission before and after taking the shared lease is fresh.
                # Once this worker has loaded its own model, the original
                # NEW-worker 8GiB floor is not repurposed into a running-worker
                # cancellation rule. The bounded owning cgroup remains active.
                output_usage(OUT);next_check=time.monotonic()+2
            for key,_ in sel.select(.1):
                chunk=os.read(key.fd,65536)
                if not chunk:sel.unregister(key.fileobj);continue
                last={"stream":key.data,"read_offset":read,"stored_offset":stored,"bytes":len(chunk),
                      "sha256":sha(chunk),"data_base64":base64.b64encode(chunk).decode()}
                read+=len(chunk);need(read<=MAX_LOG,"COMBINED_LOG_CAP")
                pos=0
                while pos<len(chunk):
                    n=os.write(fds[key.data],chunk[pos:])
                    need(type(n)is int and n>0,"LOG_SHORT_WRITE")
                    pos+=n;stored+=n
                last=None
        need(process.wait(timeout=.2)==0,"WORKER_NONZERO_EXIT")
    except BaseException as exc:
        errors.append({"exception_type":type(exc).__name__,"exception":str(exc)[:4096]})
    finally:
        sel.close()
        for name,fd in fds.items():
            try:os.fsync(fd)
            except BaseException as exc:errors.append({"stream":name,"fsync_error":repr(exc)})
            try:os.close(fd)
            except BaseException as exc:errors.append({"stream":name,"close_error":repr(exc)})
        process.stdout.close();process.stderr.close()
    pins=[]
    for name in fds:
        try:pins.append(pinned(evidence.root/("worker."+name),None,MAX_LOG,False)[1])
        except BaseException as exc:errors.append({"stream":name,"readback_error":repr(exc)})
    return {"bytes_read":read,"bytes_stored":stored,"unpersisted_bytes":read-stored,
       "last_received_unfinished_chunk":last,"errors":errors,"files":pins,"elapsed_seconds":time.monotonic()-started}

def record_cleanup_exits(gate,cleanup,subject):
    """Fence original terminal fatal codes before any fallible evidence write."""
    gate.record_exit(cleanup["leader_exit_code"],subject)
    for pid,code in cleanup["descendant_exit_codes"].items():
        gate.record_exit(code,{**subject,"descendant_pid":pid})

def controller(request_sha):
    controller_cpu_start=time.process_time();controller_children_start=resource.getrusage(resource.RUSAGE_CHILDREN)
    r,binding,rpin,bpin=check_request(STAGE/"REQUEST.json",request_sha)
    launch,launch_pin=json_pin(OUT/"LAUNCH_INTENT.json",None,65536)
    need(launch.get("profile")==PROFILE and launch.get("unit")==UNIT
         and launch.get("request",{}).get("sha256")==request_sha
         and launch.get("automatic_retry") is False,"ORIGINAL_LAUNCH_INTENT_REQUIRED")
    need(os.geteuid()==1000 and sys.executable==PYTHON,"FIXED_CONTROLLER_OPERATOR_PYTHON")
    evidence=Evidence(OUT/"owner")
    evidence.json("STARTED.json",{"profile":PROFILE,"request":rpin,"binding":bpin,"unit":UNIT,
        "forward_limit":64,"worker_started":False,"training_steps":0})
    gate=None;process=None;dispatch_entered=False;safe=True;release_permitted=True;cleanup=None;capture=None;cancelled=[False];start=time.monotonic()
    def stop(*_):cancelled[0]=True
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    try:
        unit,unit_carrier=check_unit();evidence.json("OWNING_UNIT.json",unit_carrier)
        guard,wrapper,original,proof=verify_guard(evidence);evidence.json("GUARD_SOURCES.json",proof)
        gate=CaptureGate(guard,wrapper,original,evidence)
        from laya_cell.resident_owner_consume import enable_subreaper,stop_and_reap,retain_until_unit_teardown
        enable_subreaper();gate.acquire()
        need(not cancelled[0],"CANCELLED_BEFORE_WORKER")
        job,_=json_pin(STAGE/"inputs/TRAINING_JOB.original.json",JOB_SHA,65536,33745)
        from laya_cell import resident_hip_runtime as hip
        hip.check_guard_selection(job,original)
        env={"PATH":"/usr/bin:/bin","HOME":"/home/alex","PYTHONPATH":str(STAGE)+":"+str(RUNTIME/"learn")+":"+str(RUNTIME/"scripts"),
            "PYTHONDONTWRITEBYTECODE":"1","OPENBLAS_NUM_THREADS":"1","OMP_NUM_THREADS":"2",
            "HF_HUB_OFFLINE":"1","TRANSFORMERS_OFFLINE":"1","USE_TF":"0","TOKENIZERS_PARALLELISM":"false"}
        env=hip.worker_environment(job,env)
        fd=gate.lease.fd;need(type(fd)is int and fd>=3,"SHARED_LEASE_REQUIRED")
        task={"schema":"wsp.laya.capture.worker-task.v1","unit":UNIT,"control_group":unit["ControlGroup"],
            "controller_pid":os.getpid(),"request_sha256":request_sha,"heavy_lease_fd":fd,
            "heavy_lease_stat":list(stamp(os.fstat(fd))),"work_profile":PROFILE,"forward_limit":64,
            "effect_authority":False,"broker_orders_sent":0}
        tp=evidence.json("WORKER_TASK.json",task)
        argv=[PYTHON,"-B","-u",str(STAGE/"capture_worker.py"),"--request-sha256",request_sha,"--task-sha256",tp["sha256"]]
        evidence.json("WORKER_DISPATCH_INTENT.json",{"argv":argv,"task":tp,"automatic_retry":False,
            "maximum_scientific_forwards":64,"training_steps":0})
        dispatch_entered=True
        process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,pass_fds=(fd,),start_new_session=True)
        safe=False
        capture=pump(process,evidence,gate,cancelled)
        cleanup=stop_and_reap(process);safe=cleanup["tree_reaped"]
        try:record_cleanup_exits(gate,cleanup,task)
        except BaseException:
            # Fence before fallible log/cleanup evidence writes. Failure to
            # persist the original fatal hold must retain the shared lease.
            release_permitted=False
            raise
        evidence.json("PROCESS_CAPTURE.json",capture);evidence.json("PROCESS_CLEANUP.json",cleanup)
        if not safe:
            try:hold_owned_failure(gate,evidence,task,"CAPTURE_WORKER_TREE_UNREAPED",cleanup)
            finally:retain_until_unit_teardown()
        need(not capture["errors"] and not cleanup["unexpected_descendants"] and process.returncode==0,"WORKER_OR_CAPTURE_FAILURE")
        comp,comp_pin=json_pin(OUT/"worker/COMPLETE.json",None,65536)
        result,result_pin=json_pin(OUT/"worker/RESULTS.json",comp["results"]["sha256"],512*1024)
        need(comp["status"]=="COMPLETE" and comp["model_forwards"]==64
            and result["model_forwards_started"]==result["model_forwards_returned"]==64
            and result["training_steps"]==0,"WORKER_TERMINAL_BINDING")
        # All complete raw tensor/row records remain in capture; no summary-only export.
        manifest,m_pin=json_pin(OUT/"worker/capture/MANIFEST.json",result["kernel_manifest"]["sha256"],1024**2)
        need(len([x for x in manifest["records"] if x["name"].endswith("_receipt.json")])==64,"ALL_64_ROW_RECEIPTS")
        for pin in manifest["records"]:
            need(re.fullmatch("[A-Za-z0-9_.-]+",pin["name"]),"CAPTURE_RECORD_PATH")
            pinned(OUT/"worker/capture"/pin["name"],pin["sha256"],1024**2,False,pin["bytes"])
        snapshot,snapshot_pin=json_pin(OUT/"worker/head_snapshot/MANIFEST.json",
            result["head_snapshot_manifest"]["sha256"],65536)
        need(snapshot["raw_bytes"]==2384908 and len(snapshot["tensors"])==9,"COMPLETE_HEAD_SNAPSHOT")
        snapshot_total=0
        for tensor in snapshot["tensors"]:
            hasher=__import__("hashlib").sha256();offset=0
            for part in tensor["parts"]:
                need(re.fullmatch("[A-Za-z0-9_.-]+",part["name"]) and part["offset"]==offset,"SNAPSHOT_PART_LAYOUT")
                raw,_=pinned(OUT/"worker/head_snapshot"/part["name"],part["sha256"],1024**2,True,part["bytes"])
                hasher.update(raw);offset+=len(raw)
            need(offset==tensor["bytes"] and hasher.hexdigest()==tensor["sha256"],"SNAPSHOT_WHOLE_TENSOR")
            snapshot_total+=offset
        need(snapshot_total==2384908,"SNAPSHOT_WHOLE_INVENTORY")
        usage=output_usage(OUT);unchanged()
        final={"profile":PROFILE,"status":"CAPTURE_COMPLETE_NO_REPAIR","worker_complete":comp_pin,
          "worker_results":result_pin,"capture_manifest":m_pin,"raw_row_receipts":64,
          "head_snapshot_manifest":snapshot_pin,"head_snapshot_raw_bytes":snapshot_total,
          "model_forwards_started":64,"model_forwards_returned":64,"training_steps":0,
          "new_weight_candidates":0,"parameter_edits":0,"canonical_owner_activation":False,
          "broker_orders_sent":0,"cleanup":cleanup,"output_usage":usage,"wall_seconds":time.monotonic()-start,
          "controller_CPU_seconds":time.process_time()-controller_cpu_start,
          "reaped_children_CPU_seconds":(resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime-controller_children_start.ru_utime-controller_children_start.ru_stime),
          "CPU_scope":"controller entry through final input/output checks; worker CPU nested; excludes final receipt serialization and outer launcher",
          "old_ACT_labels_reused":False}
        fp=evidence.json("RESULTS.json",final)
        evidence.json("COMPLETE.json",{"profile":PROFILE,"status":"COMPLETE","results":fp})
        print(json.dumps({"status":"CAPTURE_COMPLETE","results":fp},sort_keys=True),flush=True)
    except BaseException as exc:
        failure={"profile":PROFILE,"status":"INCOMPLETE_NO_AUTOMATIC_RETRY",
            "exception_type":type(exc).__name__,"exception":str(exc)[:4096],
            "worker_dispatch_entered":dispatch_entered,"worker_handle_returned":process is not None,
            "model_forwards_started":None if dispatch_entered else 0,
            "model_forwards_upper_bound":64 if dispatch_entered else 0,"training_steps":0,
            "capture":capture,"cleanup":cleanup,"command_receipt":getattr(exc,"command_receipt",None),
            "lease_release_permitted":release_permitted,"partial_records":evidence.records[:]}
        try:evidence.json("FAILURE.json",failure)
        except BaseException:pass
        raise
    finally:
        if dispatch_entered and process is None:
            # Popen raised without returning a handle: do not invent zero work
            # or release a lease while an original child disposition is unknown.
            release_permitted=False
            from laya_cell.resident_owner_consume import retain_until_unit_teardown
            try:hold_owned_failure(gate,evidence,{"request_sha256":request_sha},
                "CAPTURE_POPEN_DISPOSITION_UNKNOWN",{"worker_handle_returned":False})
            finally:retain_until_unit_teardown()
        if process is not None and not safe:
            try:
                from laya_cell.resident_owner_consume import stop_and_reap,retain_until_unit_teardown
                cleanup=stop_and_reap(process);safe=cleanup["tree_reaped"]
                # Also cover exceptions in pump setup or earlier evidence I/O.
                # This is the same original child, never another dispatch.
                try:record_cleanup_exits(gate,cleanup,task)
                except BaseException as fence_error:
                    release_permitted=False
                    try:evidence.json("FINAL_NATIVE_FENCE_FAILURE.json",{
                        "exception_type":type(fence_error).__name__,"exception":str(fence_error)[:4096],
                        "cleanup":cleanup,"lease_release_permitted":False})
                    except BaseException:pass
                try:evidence.json("FINAL_CLEANUP.json",cleanup)
                except BaseException:pass
            finally:
                if not safe:
                    try:hold_owned_failure(gate,evidence,{"request_sha256":request_sha},"CAPTURE_CLEANUP_INCOMPLETE",cleanup)
                    finally:retain_until_unit_teardown()
        if gate is not None and not release_permitted:
            from laya_cell.resident_owner_consume import retain_until_unit_teardown
            retain_until_unit_teardown()
        if gate is not None and safe and release_permitted:gate.lease.release() # no unrelated cache sweep

def outer(request_sha):
    outer_wall_start=time.monotonic();outer_cpu_start=time.process_time()
    r,binding,rpin,bpin=check_request(STAGE/"REQUEST.json",request_sha)
    need(os.geteuid()==1000 and sys.executable==PYTHON,"FIXED_OPERATOR_PYTHON")
    launch=Evidence(OUT)
    intent=launch.json("LAUNCH_INTENT.json",{"profile":PROFILE,"request":rpin,"binding":bpin,
       "unit":UNIT,"automatic_retry":False,"scientific_forwards_limit":64})
    command=["/usr/bin/systemd-run","--user","--quiet","--wait","--pipe","--collect","--unit="+UNIT,
       "--property=Type=exec","--property=Restart=no","--property=KillMode=control-group",
       "--property=SendSIGKILL=yes","--property=RuntimeMaxSec="+str(UNIT_SECONDS),
       "--property=TimeoutStopSec="+str(STOP_SECONDS),"--property=MemoryMax="+str(MEMORY_BYTES),
       "--property=TasksMax="+str(TASK_LIMIT),"--property=CPUQuota=150%","--property=CPUWeight=10",
       "--property=Nice=15","--property=NoNewPrivileges=yes","--property=RestrictSUIDSGID=yes",
       "--property=LockPersonality=yes","--property=UMask=0077",
       "--setenv=PYTHONDONTWRITEBYTECODE=1",
       PYTHON,"-B","-u",str(STAGE/"capture_owner.py"),"--request-sha256",request_sha,"--inside-unit",UNIT]
    launch.json("UNIT_COMMAND.json",{"argv":command,"intent":intent})
    # No retry of an uncertain unit start. Original stdout/stderr are inherited by
    # the root-owned durable H process; child emits only fixed small status lines.
    p=None
    try:
        p=subprocess.Popen(command)
        rc=p.wait(timeout=UNIT_SECONDS+STOP_SECONDS+10)
    except BaseException as exc:
        launch.json("UNIT_DISPOSITION_UNKNOWN.json",{"exception_type":type(exc).__name__,"exception":str(exc),
             "systemd_run_pid":None if p is None else p.pid,"unit":UNIT,"automatic_retry":False,"model_forwards_started":None,
             "action":"Root inspects this exact existing unit; no new unit or forward."})
        # Kill only the local systemd-run client, never retry or restart the unit.
        if p is not None:
            if p.poll() is None:p.kill()
            p.wait(timeout=5)
        raise
    launch.json("UNIT_RETURN.json",{"exit_code":rc,"unit":UNIT,"automatic_retry":False,
        "outer_wall_seconds":time.monotonic()-outer_wall_start,"outer_self_CPU_seconds":time.process_time()-outer_cpu_start,
        "scope":"outer owner through systemd-run return; unit controller and worker accounted separately"})
    need(rc==0 and (OUT/"owner/COMPLETE.json").is_file(),"UNIT_DID_NOT_COMPLETE")
    return 0

def main():
    p=argparse.ArgumentParser();p.add_argument("--request-sha256",required=True);p.add_argument("--inside-unit")
    a=p.parse_args();os.umask(0o077)
    need(a.inside_unit in (None,UNIT),"EXACT_UNIT")
    if a.inside_unit:controller(a.request_sha256)
    else:outer(a.request_sha256)

if __name__=="__main__":main()
