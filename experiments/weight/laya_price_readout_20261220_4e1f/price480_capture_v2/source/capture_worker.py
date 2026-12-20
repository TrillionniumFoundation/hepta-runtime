"""Independent price480 capture worker; starts only inside the reviewed owner unit."""
from __future__ import annotations
import argparse,ctypes,fcntl,hashlib,json,os,resource,signal,sys,time
from pathlib import Path
from capture_support import *

def torch_runtime(torch):
    import numpy
    import numpy._core._multiarray_umath as core
    root=Path(torch.__file__).resolve().parent
    names=[Path(torch.__file__).resolve(),Path(torch._C.__file__).resolve(),
      root/"lib/libc10.so",root/"lib/libc10_hip.so",root/"lib/libtorch_cpu.so",root/"lib/libtorch_hip.so",
      Path(numpy.__file__).resolve(),Path(core.__file__).resolve(),Path(sys.executable).resolve()]
    files=[];total=0
    for path in names:
        planned=path.lstat().st_size
        need(0<=planned<=2*1024**3 and total+planned<=5*1024**3,"NUMERIC_CORE_TOTAL_CAP")
        total+=planned
        _,p=pinned(path,None,planned,False,planned);files.append(p)
    props=torch.cuda.get_device_properties(0)
    free,total_mem=torch.cuda.mem_get_info(0)
    need(free>=3*1024**3,"FRESH_GPU_FREE_MEMORY_BELOW_3GIB")
    return {"schema":"wsp.laya.capture.observed-runtime.v1","python":sys.version,
        "executable":sys.executable,"torch":torch.__version__,"hip":torch.version.hip,
        "numpy":numpy.__version__,"gpu_arch":str(props.gcnArchName),"gpu_name":props.name,
        "gpu_free_bytes":free,"gpu_total_bytes":total_mem,"critical_files":files,
        "critical_file_total_read_bytes":sum(p["bytes"] for p in files),
        "full_image_identity_claimed":False,"historical_training_word_identity_claimed":False,
        "threads":torch.get_num_threads(),"interop_threads":torch.get_num_interop_threads(),
        "float32_matmul_precision":torch.get_float32_matmul_precision(),
        "cudnn_benchmark":torch.backends.cudnn.benchmark,
        "cudnn_deterministic":torch.backends.cudnn.deterministic,
        "cpu_affinity":sorted(os.sched_getaffinity(0)),
        "environment":{k:os.environ.get(k) for k in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS",
            "HF_HUB_OFFLINE","TRANSFORMERS_OFFLINE","USE_TF","PYTHONDONTWRITEBYTECODE",
            "DEBUG_HIP_DYNAMIC_QUEUES","GPU_MAX_HW_QUEUES")},
        "model_forwards":0}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--request-sha256",required=True)
    p.add_argument("--task-sha256",required=True)
    a=p.parse_args()
    need(os.geteuid()==1000 and sys.executable==PYTHON,"FIXED_WORKER_OPERATOR_PYTHON")
    r,binding,rpin,bpin=check_request(STAGE/"REQUEST.json",a.request_sha256)
    task,tpin=json_pin(OUT/"owner/WORKER_TASK.json",a.task_sha256,65536)
    need(task["schema"]=="wsp.laya.capture.worker-task.v1" and task["unit"]==UNIT
        and task["request_sha256"]==a.request_sha256 and type(task["controller_pid"])is int
        and task["controller_pid"]==os.getppid(),"WORKER_PARENT_TASK")
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==task["controller_pid"],"PARENT_DEATH_GUARD")
    groups=[line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
    need(groups==[task["control_group"]] and task["control_group"].endswith("/"+UNIT),"WORKER_CGROUP")
    fd=task["heavy_lease_fd"]
    need(type(fd)is int and fd>=3 and list(stamp(os.fstat(fd)))==task["heavy_lease_stat"],"INHERITED_HEAVY_LEASE")
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);os.set_inheritable(fd,False)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_CPU,(600,601))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,32*1024**2))
    # GPU virtual mappings are not constrained with RLIMIT_AS. The independently
    # verified user unit has a 6GiB memory.max and the original host/GPU admission.
    evidence=Evidence(OUT/"worker")
    start=time.monotonic();capture_entered=False;returned=False
    evidence.json("STARTED.json",{"profile":PROFILE,"request":rpin,"task":tpin,
        "capture_entered":False,"forward_limit":480,"training_steps":0,"parameter_edits":0})
    try:
        sys.path[:0]=[str(RUNTIME/"learn"),str(RUNTIME/"scripts")]
        data=raw_inputs()
        evidence.json("INPUT_PREFLIGHT.json",{k:data[k] for k in ("pins","historical_original_receipts",
            "historical_original_issues","historical_original_read_bytes","historical_original_read_bytes_claimed")})
        need(not data["historical_original_issues"],"MISSING_OR_CHANGED_HISTORICAL_RECEIPTS")
        rows,row_receipt=prepare_rows(data,binding)
        evidence.json("ROWS.json",row_receipt)
        job=data["job"]
        from laya_cell import resident_hip_runtime as hip
        context=hip.check_config(job)
        need(context is not None and os.environ.get(hip.ENV_PIN)==context["manifest_sha256"]
            and os.environ.get("LD_LIBRARY_PATH","").split(os.pathsep)[0]==context["library_dir"]
            and not os.environ.get("LD_PRELOAD"),"CAPTURE_HIP_EXEC_ENV")
        # Explicit new capture target; no call pretends to be train/predict.
        context={**context,"target":"wsp-price480-capture","activated":False,
                 "queue_flags":{k:os.environ.get(k) for k in hip.QUEUE_FLAGS}}
        need(context["queue_flags"]=={"DEBUG_HIP_DYNAMIC_QUEUES":None,"GPU_MAX_HW_QUEUES":None},"ORIGINAL_QUEUE_FLAGS")
        readonly=[str(STAGE),str(RUNTIME),str(Path(PYTHON).parent.parent),job["base_directory"],
            job["parent_directory"],job["dataset"],job["closed_action_source"],str(OUT/"owner/WORKER_TASK.json")]
        readonly.extend(p["path"] for p in data["closed"]["original_file_pins"])
        readonly.extend(context["readonly"])
        from sandbox import enter
        sandbox_receipt=enter({"output_dir":str(evidence.root),"period_path":job["period_path"],
            "legacy_capture":str(STAGE/"inputs/TRAINING_JOB.original.json"),
            "oms_path":str(STAGE/"inputs/TRAINING_JOB.original.json"),
            "export_dir":str(STAGE/"inputs/TRAINING_JOB.original.json"),"read_only_paths":readonly})
        evidence.json("SANDBOX.json",sandbox_receipt)
        need(not any(x in sys.modules for x in ("torch","laya","transformers")),"MODEL_IMPORTED_BEFORE_SANDBOX")
        hip.activate(context)
        import torch
        need(torch.__version__=="2.13.0+rocm7.14.0" and torch.version.hip=="7.14.60850","ORIGINAL_NUMERICAL_VERSION")
        torch.set_num_threads(2)
        from laya_cell.model import require_pocket4_gpu
        device=require_pocket4_gpu()
        before_proof=hip.prove(context,"AFTER_TORCH_BEFORE_MODEL")
        runtime=torch_runtime(torch)
        previous_runtime=data["previous"]["inputs/CAPTURE72_RUNTIME_BEFORE.original.json"]["runtime"]
        stable_fields=("python","executable","torch","hip","numpy","gpu_arch","gpu_name","threads",
          "interop_threads","float32_matmul_precision","cudnn_benchmark","cudnn_deterministic","cpu_affinity","environment")
        need({x:runtime[x] for x in stable_fields}=={x:previous_runtime[x] for x in stable_fields},"PREVIOUS_NUMERICAL_PROFILE_CHANGED")
        def images(profile):
            return [{key:pin[key] for key in ("path","bytes","sha256")} for pin in profile["critical_files"]]
        need(images(runtime)==images(previous_runtime),"PREVIOUS_NUMERICAL_IMAGE_CHANGED")
        evidence.json("RUNTIME_BEFORE.json",{"runtime":runtime,"hip":before_proof,
          "previous_profile_stable_fields_matched":list(stable_fields),"previous_critical_image_hashes_matched":True,
          "cross_run_bitwise_output_identity_claimed":False})
        torch.cuda.reset_peak_memory_stats()
        from laya_cell.model import load_verified_laya,worker_resource_usage
        from laya_cell.resident_model import ResidentDecisionCell
        from safetensors.torch import load
        model,tokenizer,base_id=load_verified_laya(Path(job["base_directory"]),data["base_manifest"])
        need(base_id==binding["base_id"],"LOADED_BASE_ID")
        cell=ResidentDecisionCell(model,base_id)
        need(cell.profile==data["candidate"]["profile"],"ORIGINAL_MODEL_PROFILE")
        cell.restore_parent(load(data["parent"]),allow_scorer_only=True)
        cell.restore_trainable(load(data["latest"]));cell.eval()
        norm_before=cell.norm_report();need(norm_before["within_profile"],"PARENT_ANCHORED_NORM")
        from snapshot_heads import capture as snapshot_capture,verify_unchanged as snapshot_verify
        snapshot,snapshot_pin=snapshot_capture(cell,evidence.root/"head_snapshot",binding["factor_words"],base_id)
        need(snapshot_pin["sha256"]==PREVIOUS_INPUT_PINS["inputs/CAPTURE72_HEAD_MANIFEST.original.json"],"PREVIOUS_NINE_HEAD_WORDS_OR_MANIFEST_CHANGED")
        evidence.json("HEAD_SNAPSHOT_BINDING.json",snapshot_pin)
        from laya_cell.dataset import encode_rows
        entries=[]
        for fixed,row in zip(binding["rows"],rows):
            values=encode_rows(tokenizer,[row])
            need(tuple(values)==("input_ids","attention_mask","marker_pos","marker_mask","qtype"),"ENCODE_KEY_ORDER")
            entries.append({**fixed,"batch":{k:v.to(device) for k,v in values.items()}})
        kernel_binding={k:binding[k] for k in ("candidate_id","adapter_sha256","base_id","job_sha256","factor_words")}
        kernel_binding["ordered_rows"]=[{k:x[k] for k in ("kind","row_id","input_id")} for x in binding["rows"]]
        kernel_binding["immutable_input_manifest_sha256"]=bpin["sha256"]
        evidence.json("CAPTURE_INTENT.json",{"kernel_sha256":KERNEL_SHA,"binding":kernel_binding,
            "parent_norm_anchor_sha256":PARENT_SHA,"norm_before":norm_before,
            "model_forwards_started":0,"forward_limit":480,"training_steps":0})
        from activation_capture_kernel import capture_loaded_cell
        capture_entered=True
        result=capture_loaded_cell(cell,entries,kernel_binding,evidence.root/"capture")
        returned=True;torch.cuda.synchronize()
        norm_after=cell.norm_report()
        need(norm_after==norm_before,"NORM_ANCHOR_OR_PARAMETERS_CHANGED")
        snapshot_recheck=snapshot_verify(cell,snapshot)
        after_proof=hip.prove(context,"BEFORE_PUBLISH")
        for pin in runtime["critical_files"]:
            pinned(pin["path"],pin["sha256"],2*1024**3,False,pin["bytes"])
        unchanged()
        need(result["model_forwards_started"]==result["model_forwards_returned"]==480,"FORWARD_COUNT")
        evidence.json("RUNTIME_AFTER.json",{"hip":after_proof,"critical_files_rehashed":runtime["critical_files"],
            "input_stat_identities_stable":True,"parent_norm_anchor_unchanged":True,
            "norm_after":norm_after,"head_snapshot_recheck":snapshot_recheck,"usage":worker_resource_usage()})
        manifest_raw,manifest_pin=pinned(evidence.root/"capture/MANIFEST.json",None,1024**2)
        complete_raw,complete_pin=pinned(evidence.root/"capture/COMPLETE.json",None,1024**2)
        control={"profile":PROFILE,"status":"CAPTURED_480_NO_REPAIR","kernel_manifest":manifest_pin,
            "kernel_complete":complete_pin,"head_snapshot_manifest":snapshot_pin,"head_snapshot_raw_bytes":2384908,
            "head_snapshot_cap_bytes":3*1024**2,"head_snapshot_recheck":snapshot_recheck,"model_forwards_started":480,"model_forwards_returned":480,
            "training_steps":0,"new_weight_candidates":0,"parameter_edits":0,
            "heldout_quality_claimed":False,"historical_training_word_identity_claimed":False,
            "historical_price_labels_unchanged":True,"parent_prediction_status":"UNAVAILABLE_NOT_COMPUTED",
            "previous_PRICE32_new_forwards":0,"cross_run_bitwise_output_identity_claimed":False,"wall_seconds":time.monotonic()-start,
            "CPU_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
            "records":evidence.records[:]}
        rp=evidence.json("RESULTS.json",control)
        evidence.json("COMPLETE.json",{"profile":PROFILE,"status":"COMPLETE","results":rp,
            "model_forwards":480,"training_steps":0})
        print(json.dumps({"status":"CAPTURE_COMPLETE","results":rp},sort_keys=True),flush=True)
    except BaseException as exc:
        failure={"profile":PROFILE,"status":"INCOMPLETE_NO_RETRY","exception_type":type(exc).__name__,
            "exception":str(exc)[:4096],"capture_entered":capture_entered,"capture_returned":returned,
            "model_forwards_started":None if capture_entered else 0,"model_forwards_upper_bound":480 if capture_entered else 0,
            "training_steps":0,"parameter_edits":0,"records":evidence.records[:]}
        try:evidence.json("FAILURE.json",failure)
        except BaseException:pass
        raise

if __name__=="__main__":main()
