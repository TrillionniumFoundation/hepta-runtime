"""One bounded reconstruction of sealed heads, full-container writes and F32 qualification."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
P=json.loads((HERE/"PROTOCOL.json").read_text())
sys.path.insert(0,str(HERE.parent/"shared_cosine_real_source_20261129"))
from common import P as SOURCE, helper, prepare, private_directory, read, save, sha

def execute(command,directory,name,kind):
    limits=P["limits"][kind]
    save(directory/(name+"_CLAIM.json"),{"command_kind":kind,"limits":limits,
        "automatic_retry":False,"source_protocol_sha256":sha(read(HERE/"PROTOCOL.json"))})
    def bound():
        resource.setrlimit(resource.RLIMIT_AS,(limits["address_space"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU,(limits["cpu_soft"],limits["cpu_hard"]))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    start=time.monotonic()
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    with (directory/(name+".stdout")).open("xb") as out,(directory/(name+".stderr")).open("xb") as err:
        try:
            result=subprocess.run(command,stdout=out,stderr=err,timeout=limits["wall"],
                                  preexec_fn=bound,check=False)
            code,timed_out=result.returncode,False
        except subprocess.TimeoutExpired:
            code,timed_out=None,True
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    record={"returncode":code,"timeout":timed_out,"completed":code==0 and not timed_out,
            "wall_seconds":time.monotonic()-start,
            "child_cpu_seconds":after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            "stderr_sha256":sha(read(directory/(name+".stderr"))),"automatic_retry":False}
    save(directory/(name+"_PROCESS.json"),record)
    return record

def writer(binary,operation,original,other,destination,expected,directory,name,summary):
    status=execute([str(binary),operation,str(original),str(other),str(destination),expected],
                   directory,name,"writer")
    record={"process":status,"operation":operation}
    if status["completed"]:
        receipt=json.loads(read(directory/(name+".stdout")))
        record["receipt"]=receipt
        save(directory/(name+".json"),receipt)
    else:
        record["failure"]="writer process did not complete; no automatic retry"
    save(summary/(str(directory.name)+"_"+name+".json"),record)
    if not status["completed"]:
        raise RuntimeError("full checkpoint writer failed at "+name)
    return record["receipt"]

def run(args):
    started=time.monotonic()
    cpu_start=time.process_time()
    for key in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):
        os.environ[key]="1"
    source_dir=HERE.parent/"shared_cosine_real_source_20261129"
    if (sha(read(source_dir/"PROTOCOL.json"))!=P["source_reader_protocol_sha256"]
            or sha(read(source_dir/"common.py"))!=P["source_reader_common_sha256"]):
        raise ValueError("frozen source reader changed")
    for directory in (args.work,args.summary):
        private_directory(directory)
    state={"keep_completed":[],"loader_preflight":False,"native_attempted":[],
           "native_sealed":[],"container_completed":[],"framework_completed":[]}
    records={}
    save(args.summary/"EXECUTION_PROTOCOL.json",{
        "protocol":P,"protocol_sha256":sha(read(HERE/"PROTOCOL.json")),
        "driver_sha256":sha(read(__file__)),"worker_sha256":sha(read(HERE/"validate.py")),
        "source_commit":os.environ["EXPECTED_HEAD_SHA"],
        "compiler_binary_sha256":sha(read(args.compiler)),
        "writer_binary_sha256":sha(read(args.writer)),"automatic_retries":0})
    try:
        prepare(args.inputs)
        qc=helper()
        import numpy as np
        for seed in P["seeds"]:
            directory=args.work/str(seed)
            private_directory(directory)
            qc.source(args.inputs/SOURCE["archives"][str(seed)]["file"],seed,directory)
            with np.load(directory/"basis.npz",allow_pickle=False) as basis:
                head=basis["W0"].astype("<f4").tobytes()
            with (directory/"keep.f32").open("xb") as stream:
                stream.write(head)
            writer(args.writer,"apply",directory/"parent.pt",directory/"keep.f32",
                   directory/"keep.pt",sha(head),directory,"KEEP",args.summary)
            if read(directory/"keep.pt")!=read(directory/"parent.pt"):
                raise ValueError("KEEP writer changed the source container")
            state["keep_completed"].append(seed)
        preflight_out=args.summary/"LOADER_PREFLIGHT.json"
        command=[sys.executable,"-B",str(HERE/"validate.py"),"preflight",
                 "--inputs",str(args.inputs),"--work",str(args.work),"--out",str(preflight_out)]
        status=execute(command,args.work,"loader_preflight","framework")
        save(args.summary/"LOADER_PREFLIGHT_PROCESS.json",status)
        if not status["completed"] or not preflight_out.is_file():
            raise RuntimeError("real-parent weights-only preflight failed before native reconstruction")
        state["loader_preflight"]=True
        heads={}
        for seed in P["seeds"]:
            directory=args.work/str(seed)
            state["native_attempted"].append(seed)
            status=execute([str(args.compiler),str(directory/"parent.pt"),str(directory/"basis.npz"),
                            str(directory/"native")],directory,"native_reconstruction","native")
            record={"seed":seed,"process":status,"same_previously_sealed_candidate_required":True}
            path=directory/"native"/"selected.f32"
            if status["completed"] and path.is_file():
                selected=read(path)
                expected=P["expected"][str(seed)]["head_sha256"]
                record["selected_sha256"]=sha(selected)
                record["same_original_selected_bytes"]=sha(selected)==expected
                if sha(selected)==expected:
                    state["native_sealed"].append(seed)
                    heads[str(seed)]=expected
            records[str(seed)]=record
            save(args.summary/("NATIVE_RECONSTRUCTION_"+str(seed)+".json"),record)
        if len(state["native_sealed"])!=3:
            raise RuntimeError("reconstruction differs from a sealed candidate; no new selection or validation")
        save(args.work/"NATIVE_RECONSTRUCTION_SEAL.json",{"heads":heads,
            "prior_execution_source":P["base_commit"],"new_selection":False})
        containers={}
        for seed in P["seeds"]:
            directory=args.work/str(seed)
            applied=writer(args.writer,"apply",directory/"parent.pt",directory/"native"/"selected.f32",
                directory/"candidate.pt",heads[str(seed)],directory,"APPLY",args.summary)
            restored=writer(args.writer,"restore",directory/"parent.pt",directory/"candidate.pt",
                directory/"restored.pt",applied["candidate_checkpoint_sha256"],directory,"RESTORE",args.summary)
            if read(directory/"restored.pt")!=read(directory/"parent.pt"):
                raise ValueError("actual restored full checkpoint bytes differ")
            containers[str(seed)]={"candidate_checkpoint_sha256":applied["candidate_checkpoint_sha256"],
                "candidate_head_sha256":heads[str(seed)],"restored_sha256":restored["restored_sha256"]}
            state["container_completed"].append(seed)
        container_seal={"schema":"hepta.full-checkpoint.container-seal.v1","parents":containers,
                        "all_candidates_frozen_before_backend_evaluation":True,"selection_changed":False}
        save(args.work/"CONTAINER_SEAL.json",container_seal)
        save(args.summary/"CONTAINER_SEAL.json",container_seal)
        validation={}
        for seed in P["seeds"]:
            output=args.summary/("FRAMEWORK_"+str(seed)+".json")
            directory=args.work/str(seed)
            command=[sys.executable,"-B",str(HERE/"validate.py"),"evaluate","--inputs",str(args.inputs),
                     "--work",str(args.work),"--seed",str(seed),"--out",str(output)]
            status=execute(command,directory,"framework","framework")
            save(args.summary/("FRAMEWORK_PROCESS_"+str(seed)+".json"),status)
            if output.is_file():
                validation[str(seed)]=json.loads(read(output))
            if status["completed"] and output.is_file():
                state["framework_completed"].append(seed)
        complete=len(state["framework_completed"])==3
        result={"schema":"hepta.full-checkpoint.actual-result.v1","state":state,
            "container_passes":len(state["container_completed"]),"framework_parity_passes":len(state["framework_completed"]),
            "f32_joint_quality_passes":sum(v["f32_joint_quality"] for v in validation.values()),
            "f64_joint_quality_passes":sum(v["f64_joint_quality"] for v in validation.values()),
            "new_selection":False,"source_commit":os.environ["EXPECTED_HEAD_SHA"],
            "protocol_sha256":sha(read(HERE/"PROTOCOL.json")),"charged_upper_bounds":P["maximum_work"],
            "known_completed_work":{"native_reconstructions":len(state["native_sealed"]),
                "analytic_gradients":len(state["native_sealed"]),"exact_jvps":16*len(state["native_sealed"]),
                "writer_invocations":9,"framework_checkpoint_loads":3+sum(v["framework_checkpoint_loads"] for v in validation.values()),
                "f32_head_contexts":sum(v["f32_head_contexts"] for v in validation.values()),
                "f64_head_contexts":sum(v["f64_head_contexts"] for v in validation.values())},
            "framework_incomplete_cost_prefixes_unknown":3-len(validation),
            "driver_cpu_seconds":time.process_time()-cpu_start,"wall_seconds":time.monotonic()-started,
            "encoder_forwards":0,"new_optimizer_updates":0,"mcp_transaction_executed":False,
            "full_encoder_or_HIP_parity":False,"new_blind_test":False,"production_promotion":False}
        save(args.summary/"RESULT.json",result)
        print("FULL_CHECKPOINT_RESULT_JSON="+json.dumps(result,sort_keys=True),flush=True)
        return 0 if complete else 2
    except Exception as error:
        failure={"schema":"hepta.full-checkpoint.failure.v1","state":state,
            "error":str(error),"automatic_retry":False,"selection_changed":False,
            "charged_upper_bounds":P["maximum_work"],"incomplete_stage_cost":"UNKNOWN within original charged bounds",
            "wall_seconds":time.monotonic()-started,"new_optimizer_updates":0,
            "encoder_forwards":0,"production_promotion":False}
        save(args.summary/"FAILURE.json",failure)
        print("FULL_CHECKPOINT_FAILURE_JSON="+json.dumps(failure,sort_keys=True),flush=True)
        raise

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("compiler","writer","inputs","work","summary"):
        parser.add_argument("--"+name,type=Path,required=True)
    raise SystemExit(run(parser.parse_args()))
