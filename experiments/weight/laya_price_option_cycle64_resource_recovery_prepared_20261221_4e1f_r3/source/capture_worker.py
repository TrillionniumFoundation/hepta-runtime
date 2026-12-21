"""Fixed old32 NOOP then fixed cyclic option order: 64 complete forwards maximum."""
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

def compare_runtime(actual, original):
    fields=("python","executable","torch","hip","numpy","gpu_arch","gpu_name","threads",
        "interop_threads","float32_matmul_precision","cudnn_benchmark","cudnn_deterministic",
        "cpu_affinity","environment")
    differences={k:{"expected":original.get(k),"actual":actual.get(k)}
        for k in fields if actual.get(k)!=original.get(k)}
    project=lambda rows:[{k:x[k] for k in ("path","bytes","sha256")} for x in rows]
    need(not differences,"ORIGINAL_NUMERICAL_PROFILE_CHANGED:"+str(differences))
    need(project(actual["critical_files"])==project(original["critical_files"])
         and actual["critical_file_total_read_bytes"]==original["critical_file_total_read_bytes"]==505154372,
         "ORIGINAL_NINE_CRITICAL_IMAGES_CHANGED")
    return {"matched_fields":list(fields),"critical_images":9,"critical_image_bytes":505154372,
        "full_image_closure_claimed":False,"bit_identity_before_NOOP_claimed":False,
        "original_runtime_sha256":ORIGINAL_RUNTIME_SHA}

def verify_row_binding(data,binding):
    from cycle_layout import INPUT_KEYS,ORDER,INVERSE,FLOAT_SHAPES
    need(binding["option_order"]==list(ORDER) and binding["inverse"]==list(INVERSE),"FROZEN_SINGLE_CYCLE")
    for key in ("candidate_id","adapter_sha256","base_id","job_sha256","factor_words"):
        need(binding[key]==data["original_binding"][key],"ORIGINAL_CAPTURE_BINDING:"+key)
    rows=data["rows"];need(len(rows)==32,"FIXED_32_ROWS")
    need(set(data["job"]["training_row_ids"])=={x["row_id"] for x in rows},"ORIGINAL_TRAINING_ROW_SET")
    need([x["training_row_id"] for x in data["candidate"]["final_price_raw_forward_receipts"]]
        ==[x["row_id"] for x in rows],"ORIGINAL_PRICE_FORWARD_ORDER")
    identities=[]
    for index,fixed in enumerate(binding["ordered_rows"]):
        original=rows[index%32];kind="NOOP" if index<32 else "CYCLE"
        need(fixed["kind"]==kind and fixed["original_index"]==index%32,"EXACT_ARM_SEQUENCE")
        for key in ("row_id","input_id","target_class","layout_proof"):
            need(fixed[key]==original[key],"EXACT_STORED_ROW_BINDING:"+key)
        raw=original["noop_inputs" if index<32 else "cycle_inputs"]
        need(tuple(raw)==INPUT_KEYS and fixed["input_sha256"]=={k:sha(raw[k]) for k in INPUT_KEYS},"FROZEN_INPUT_WORDS")
        need(fixed["reference_sha256"]=={k:sha(original["references"][k]) for k in FLOAT_SHAPES},"FROZEN_REFERENCE_WORDS")
        identities.append({k:fixed[k] for k in ("kind","original_index","row_id","input_id","target_class","layout_proof")})
    return {"ordered_rows":identities,"NOOP":32,"CYCLE":32,"original_PRICE_training_rows":32,
        "old_ACT_rows_opened":0,"new480_rows_opened":0,"new_labels":0,
        "retokenization_calls":0,"old_ACT_truth_reused":False,"ACT_truth":None,
        "label_blindness_claimed":False,"new_holdout":False}

def build_entries(torch,device,rows,binding):
    from cycle_layout import INPUT_KEYS
    entries=[]
    for index,fixed in enumerate(binding["ordered_rows"]):
        original=rows[index%32]
        raw=original["noop_inputs" if index<32 else "cycle_inputs"]
        n=original["layout_proof"]["token_count"]
        shapes={"input_ids":(1,n),"attention_mask":(1,n),"marker_pos":(1,7),"marker_mask":(1,7),"qtype":(1,)}
        values={}
        for key in INPUT_KEYS:
            dtype=torch.bool if key=="marker_mask" else torch.int64
            values[key]=torch.frombuffer(bytearray(raw[key]),dtype=dtype).clone().reshape(shapes[key]).to(device)
        entries.append({**fixed,"batch":values,"references":original["references"]})
    return entries

def main():
    entry_wall=time.monotonic()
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
    resource.setrlimit(resource.RLIMIT_CPU,(180,181))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,32*1024**2))
    # GPU virtual mappings are not constrained with RLIMIT_AS. The independently
    # verified user unit has a 6GiB memory.max and the original host/GPU admission.
    evidence=Evidence(OUT/"worker")
    start=entry_wall;capture_entered=False;returned=False;model_load_entered=False;model_load_returned=False
    evidence.json("STARTED.json",{"profile":PROFILE,"request":rpin,"task":tpin,
        "capture_entered":False,"forward_limit":64,"training_steps":0,"parameter_edits":0})
    try:
        sys.path[:0]=[str(RUNTIME/"learn"),str(RUNTIME/"scripts")]
        data=raw_inputs()
        evidence.json("INPUT_PREFLIGHT.json",{k:data[k] for k in ("pins","old_ACT_rows_opened","new480_rows_opened","tokenization_calls")})
        rows=data["rows"];row_receipt=verify_row_binding(data,binding)
        evidence.json("ROWS.json",row_receipt)
        job=data["job"]
        from laya_cell import resident_hip_runtime as hip
        context=hip.check_config(job)
        need(context is not None and os.environ.get(hip.ENV_PIN)==context["manifest_sha256"]
            and os.environ.get("LD_LIBRARY_PATH","").split(os.pathsep)[0]==context["library_dir"]
            and not os.environ.get("LD_PRELOAD"),"CAPTURE_HIP_EXEC_ENV")
        # Explicit new capture target; no call pretends to be train/predict.
        context={**context,"target":"wsp-fixed32-option-cycle64","activated":False,
                 "queue_flags":{k:os.environ.get(k) for k in hip.QUEUE_FLAGS}}
        need(context["queue_flags"]=={"DEBUG_HIP_DYNAMIC_QUEUES":None,"GPU_MAX_HW_QUEUES":None},"ORIGINAL_QUEUE_FLAGS")
        readonly=[str(STAGE),str(RUNTIME),str(Path(PYTHON).parent.parent),job["base_directory"],
            str(OUT/"owner/WORKER_TASK.json")]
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
        evidence.json("RUNTIME_BEFORE.json",{"runtime":runtime,"hip":before_proof})
        runtime_match=compare_runtime(runtime,data["runtime_reference"])
        evidence.json("RUNTIME_MATCH.json",runtime_match)
        torch.cuda.reset_peak_memory_stats()
        from laya_cell.model import load_verified_laya,worker_resource_usage
        from laya_cell.resident_model import ResidentDecisionCell
        from safetensors.torch import load
        model_load_entered=True
        model,tokenizer,base_id=load_verified_laya(Path(job["base_directory"]),data["base_manifest"])
        need(base_id==binding["base_id"],"LOADED_BASE_ID")
        cell=ResidentDecisionCell(model,base_id)
        need(cell.profile==data["candidate"]["profile"],"ORIGINAL_MODEL_PROFILE")
        cell.restore_parent(load(data["parent"]),allow_scorer_only=True)
        cell.restore_trainable(load(data["latest"]));cell.eval();model_load_returned=True
        evidence.json("CONSTRUCTOR_ACCOUNTING.json",{
            "original_loader_calls":1,"original_tokenizer_constructors":1,"tokenizer_encode_calls":0,
            "original_ResidentDecisionCell_constructors":1,"restored_original_factor_tensors":6,
            "original_explicit_CPU_Generator_seeds":[20261007,20261008,2026100801],
            "static_seeded_factor_initializations":3,"dynamic_native_RNG_counts":None,
            "dynamic_native_RNG_counts_observed":False,"training_steps":0,
            "scope":"Unchanged original constructors restore frozen weights; per-forward RNG is checked separately."})
        norm_before=cell.norm_report();need(norm_before["within_profile"],"PARENT_ANCHORED_NORM")
        from snapshot_heads import capture as snapshot_capture,verify_unchanged as snapshot_verify
        snapshot,snapshot_pin=snapshot_capture(cell,evidence.root/"head_snapshot",binding["factor_words"],base_id)
        evidence.json("HEAD_SNAPSHOT_BINDING.json",snapshot_pin)
        entries=build_entries(torch,device,rows,binding)
        kernel_binding=dict(binding)
        kernel_binding["immutable_input_manifest_sha256"]=r["input_manifest_sha256"]
        evidence.json("CAPTURE_INTENT.json",{"kernel_sha256":KERNEL_SHA,"binding":kernel_binding,
            "parent_norm_anchor_sha256":PARENT_SHA,"norm_before":norm_before,
            "model_forwards_started":0,"forward_limit":64,"training_steps":0})
        from activation_cycle_kernel import capture_loaded_cell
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
        need(result["model_forwards_started"]==result["model_forwards_returned"]==64,"FORWARD_COUNT")
        evidence.json("RUNTIME_AFTER.json",{"hip":after_proof,"critical_files_rehashed":runtime["critical_files"],
            "input_stat_identities_stable":True,"parent_norm_anchor_unchanged":True,
            "norm_after":norm_after,"head_snapshot_recheck":snapshot_recheck,"usage":worker_resource_usage()})
        manifest_raw,manifest_pin=pinned(evidence.root/"capture/MANIFEST.json",None,1024**2)
        complete_raw,complete_pin=pinned(evidence.root/"capture/COMPLETE.json",None,1024**2)
        control={"profile":PROFILE,"status":"CAPTURED_64_ORDER_DIAGNOSTIC_NO_REPAIR","kernel_manifest":manifest_pin,
            "kernel_complete":complete_pin,"head_snapshot_manifest":snapshot_pin,"head_snapshot_raw_bytes":2384908,
            "head_snapshot_cap_bytes":3*1024**2,"head_snapshot_recheck":snapshot_recheck,"model_forwards_started":64,"model_forwards_returned":64,
            "training_steps":0,"new_weight_candidates":0,"parameter_edits":0,
            "heldout_quality_claimed":False,"historical_training_word_identity_claimed":False,
            "old_ACT_labels_reused":False,"ACT_truth":None,"ACT_cost":None,
            "original_PRICE_training_rows":32,"NOOP_gates_passed":result["NOOP_gates_passed"],
            "retokenization_calls":0,"original_tokenizer_constructor_calls":1,
            "runtime_match":runtime_match,"metric_F64_softmax_evaluations":64,
            "wall_scope":"worker main entry through postflight hashes; excludes final terminal serialization","wall_seconds":time.monotonic()-start,
            "CPU_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
            "records":evidence.records[:]}
        rp=evidence.json("RESULTS.json",control)
        evidence.json("COMPLETE.json",{"profile":PROFILE,"status":"COMPLETE","results":rp,
            "model_forwards":64,"training_steps":0})
        print(json.dumps({"status":"CAPTURE_COMPLETE","results":rp},sort_keys=True),flush=True)
    except BaseException as exc:
        failure={"profile":PROFILE,"status":"INCOMPLETE_NO_RETRY","exception_type":type(exc).__name__,
            "exception":str(exc)[:4096],"capture_entered":capture_entered,"capture_returned":returned,
            "model_load_entered":model_load_entered,"model_load_returned":model_load_returned,
            "wall_seconds":time.monotonic()-start,
            "CPU_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
            "model_forwards_started":None if capture_entered else 0,"model_forwards_upper_bound":64 if capture_entered else 0,
            "training_steps":0,"parameter_edits":0,"records":evidence.records[:]}
        try:evidence.json("FAILURE.json",failure)
        except BaseException:pass
        raise

if __name__=="__main__":main()
