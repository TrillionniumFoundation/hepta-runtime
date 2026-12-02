"""One three-parent paired trial; a draft protocol cannot start real computation."""
import argparse
import json
import os
from pathlib import Path
import resource
import sys
import time
from contract import ARMS, read, save, sha, strict_json, replay, sync_file, sync_directory
from bindings import HERE, active, modules, protocol
from process import execute
import ledger


def run(args):
    cpu,wall=time.process_time(),time.monotonic()
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    os.umask(0o077)
    p=protocol()
    active(p)
    root=args.output.resolve()
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    sync_directory(root.parent)
    identity=root.stat().st_dev,root.stat().st_ino
    work,summary,inputs=(root/name for name in ("work","summary","inputs"))
    work.mkdir(mode=0o700);summary.mkdir(mode=0o700);sync_directory(root)
    state=dict(input_ready=False,original_loaders=False,native_attempted=[],native_sealed=[],evaluated=[],
               independent_radius_started=0,independent_radius_completed=0)
    native_records,evaluations={},{}
    failure=None
    try:
        binary=read(args.worker,64<<20)
        if sha(binary)!=args.worker_sha256 or args.worker_source_reference!=p["worker_source_reference"]:
            raise ValueError("fixed gauge worker source/executable identity")
        for key in p["single_thread_env"]:
            os.environ[key]="1"
        save(summary/"EXECUTION_PROTOCOL.json",dict(protocol=p,
            protocol_sha256=sha(read(HERE/"PROTOCOL.json")),worker_sha256=sha(binary),
            worker_source_reference=args.worker_source_reference,
            execution_source_commit_claim=args.execution_source_commit,automatic_retries=0))
        common,_=modules(p)
        common.prepare(inputs)
        for path in inputs.rglob("*"):
            if path.is_file():
                sync_file(path)
        sync_directory(inputs/"reference_source");sync_directory(inputs)
        qc=common.helper()
        import numpy as np
        if np.__version__!=p["runtime"]["numpy"]:
            raise ValueError("fixed source reader NumPy differs")
        for seed in p["seeds"]:
            directory=work/str(seed)
            directory.mkdir(mode=0o700)
            common.verified(inputs/common.P["archives"][str(seed)]["file"],common.P["archives"][str(seed)])
            qc.source(inputs/common.P["archives"][str(seed)]["file"],seed,directory)
            sync_file(directory/"parent.pt");sync_file(directory/"basis.npz");sync_directory(directory)
        sync_directory(work)
        state["input_ready"]=True
        command=[sys.executable,"-B",str(HERE/"evaluate.py"),"preflight","--inputs",str(inputs),
                 "--work",str(work),"--out",str(summary/"PREFLIGHT.json")]
        status=execute(command,work,"preflight",p["limits"]["framework"])
        save(summary/"PREFLIGHT_PROCESS.json",status)
        preflight=strict_json(read(summary/"PREFLIGHT.json"))
        if not status["completed"] or preflight["status"]!="ALL_THREE_ORIGINAL_LOADERS_PASS":
            raise ValueError("all three actual original loaders must pass before any native compile")
        state["original_loaders"]=True
        seals={}
        for seed in p["seeds"]:
            directory=work/str(seed)
            output=directory/"native"
            state["native_attempted"].append(seed)
            status=execute([str(args.worker),str(directory/"parent.pt"),str(directory/"basis.npz"),str(output)],
                directory,"native",p["limits"]["native"])
            record=dict(seed=seed,process=status,admitted_to_seal=False)
            try:
                if not status["completed"]:
                    raise ValueError("native child failed or timed out")
                raw=read(output/"RESULT.json")
                observed=strict_json(raw)
                intent_raw=read(output/"INTENT.json")
                intent=strict_json(intent_raw)
                if (observed["completed"] is not True or observed["seed"]!=seed
                        or observed["intent_sha256"]!=sha(intent_raw)
                        or intent["executable_sha256"]!=sha(binary)
                        or intent["implementation"]["source_files"]!=p["worker_source_files"]
                        or intent["upper_bounds"]!=p["worker_upper_bounds"]
                        or observed["source"]!=intent["source"] or observed["held_loaded"] is not False
                        or observed["promotion"] is not False or set(observed["arms"])!=set(ARMS)):
                    raise ValueError("native execution/source/arm contract")
                source=observed["source"]
                pins=common.P["member_sha256"][str(seed)]
                if (source["seed"]!=seed or source["checkpoint_sha256"]!=pins["parent"]
                        or source["basis_sha256"]!=pins["basis"] or source["held_loaded"] is not False):
                    raise ValueError("native source binding differs")
                charged=ledger.verify(read(output/"COST.jsonl"),observed["cost"],p["worker_upper_bounds"])
                with np.load(directory/"basis.npz",allow_pickle=False) as z:
                    parent=z["W0"].astype("<f4").tobytes()
                if source["arrays"]["W0"]!=sha(parent):
                    raise ValueError("original source parent words differ")
                heads,decisions={},{}
                for arm in ARMS:
                    payload=read(output/(arm+".f32"))
                    if len(payload)!=98304:
                        raise ValueError("actual final F32 extent differs")
                    state["independent_radius_started"]+=1
                    admitted=qc.exact_radius(parent,payload)
                    state["independent_radius_completed"]+=1
                    if not admitted:
                        raise ValueError("actual final F32 radius differs")
                    heads[arm]=sha(payload)
                    decisions[arm]=replay(observed["arms"][arm],heads[arm],sha(parent))
                    if decisions[arm]["abstained"] and payload!=parent:
                        raise ValueError("failed projection substituted a non-KEEP head")
                    sync_file(output/(arm+".f32"))
                if (heads["original"]!=p["original_head_sha256"][str(seed)]
                        or observed["arms"]["original"]["status"]!="compiled"):
                    raise ValueError("original compiler changed its frozen head")
                sync_file(output/"RESULT.json");sync_file(output/"INTENT.json")
                sync_file(output/"COST.jsonl");sync_directory(output);sync_directory(directory)
                seals[str(seed)]=dict(result_sha256=sha(raw),selected_sha256=heads,
                    parent_head_sha256=sha(parent),intent_sha256=sha(intent_raw))
                record.update(admitted_to_seal=True,result_sha256=sha(raw),selected_sha256=heads,
                    source=source,arms=observed["arms"],selection_logic=decisions,cost=charged,
                    worker_build_commit_claim=intent["implementation"].get("source_commit_build_claim"))
                state["native_sealed"].append(seed)
            except Exception as error:
                record.update(failure_type=type(error).__name__,
                    failure_message_sha256=sha(str(error).encode()),incomplete_model_cost_prefix_unknown=True)
                path=output/"COST.jsonl"
                if path.is_file():
                    try:
                        record["retained_cost_prefix"]=ledger.prefix(read(path),allow_truncated=True)
                    except Exception as broken:
                        record["cost_prefix_error_type"]=type(broken).__name__
                        record["cost_prefix_sha256"]=sha(read(path))
            native_records[str(seed)]=record
            save(summary/("NATIVE_"+str(seed)+".json"),record)
        if len(seals)!=3:
            raise ValueError("incomplete native cohort; no held member may be decoded")
        seal=dict(schema="hepta.gauge.all-nine-heads-sealed.v1",
            protocol_sha256=sha(read(HERE/"PROTOCOL.json")),worker_sha256=sha(binary),
            parents=seals,held_decoded=False,reselection=False)
        save(work/"ALL_HEADS_SEALED.json",seal);sync_directory(work)
        save(summary/"ALL_HEADS_SEALED.json",seal)
        for seed in p["seeds"]:
            target=summary/("EVALUATION_"+str(seed)+".json")
            command=[sys.executable,"-B",str(HERE/"evaluate.py"),"evaluate","--inputs",str(inputs),
                "--work",str(work),"--seed",str(seed),"--out",str(target)]
            status=execute(command,work/str(seed),"evaluation",p["limits"]["framework"])
            row=dict(process=status)
            try:
                raw=read(target)
                row.update(result_sha256=sha(raw),result=strict_json(raw))
                if status["completed"] and row["result"]["status"]=="ALL_SELECTED_HEADS_EVALUATED":
                    state["evaluated"].append(seed)
            except Exception as error:
                row.update(result_failure_type=type(error).__name__,cost_prefix_unknown=True)
            evaluations[str(seed)]=row
            save(summary/("EVALUATION_PROCESS_"+str(seed)+".json"),status)
    except Exception as error:
        failure=dict(type=type(error).__name__,message_sha256=sha(str(error).encode()))
    finally:
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        result=dict(schema="hepta.gauge.paired-trial-result.v1",state=state,failure=failure,
            native=native_records,evaluations=evaluations,completed=len(state["evaluated"])==3 and failure is None,
            driver_cpu_seconds=time.process_time()-cpu,process_cpu_seconds=time.process_time(),
            waited_children_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            wall_seconds=time.monotonic()-wall,charged_upper_bounds=p["maximum_new_work"],
            known_radius_checks_before_seal=state["independent_radius_completed"],
            uncompleted_stage_counts="UNKNOWN within recorded original bounds; never imputed as zero",
            new_optimizer_updates=0,encoder_forwards=0,historical_held_known=True,
            new_blind_test=False,production_promotion=False,no_post_held_reselection=True)
        if (root.stat().st_dev,root.stat().st_ino)!=identity:
            raise RuntimeError("owned trial directory changed")
        save(summary/"RESULT.json",result)
        print("GAUGE_RESULT="+json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
    return result["completed"]


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--worker",type=Path,required=True)
    parser.add_argument("--worker-sha256",required=True)
    parser.add_argument("--worker-source-reference",required=True)
    parser.add_argument("--execution-source-commit",required=True)
    parser.add_argument("--output",type=Path,required=True)
    raise SystemExit(0 if run(parser.parse_args()) else 1)
