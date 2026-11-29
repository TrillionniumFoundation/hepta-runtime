"""Fixed selected-head DEV/seen-HELD F32/F64 checks, with no reselection."""
import argparse
import io
import json
import os
from pathlib import Path
import time
from contract import ARMS, read, save, sha, strict_json, replay, sync_directory
from bindings import HERE, active, basis, complete_seal, modules, protocol


def run(args):
    cpu, wall = time.process_time(),time.monotonic()
    p=protocol()
    active(p)
    work=dict(framework_loads_started=0,framework_loads_completed=0,
        f32_head_contexts_started=0,f32_head_contexts_completed=0,
        f64_head_contexts_started=0,f64_head_contexts_completed=0,
        f32_head_rows_started=0,f64_head_rows_started=0,exact_radius_checks=0,exact_radius_started=0)
    directory=args.work if args.stage=="preflight" else args.work/str(args.seed)
    ledger=directory/(args.stage+"_CALLS.jsonl")
    with ledger.open("xb") as stream:
        stream.flush();os.fsync(stream.fileno());sync_directory(ledger.parent)
        def event(value):
            stream.write((json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode())
            stream.flush();os.fsync(stream.fileno())
        def call(name, operation, rows=0):
            work[name+"_started"]+=1
            if rows:
                work[name.replace("contexts","rows")+"_started"]+=rows
            event(dict(event="started",operation=name,rows=rows,work=work))
            result=operation()
            work[name+"_completed"]+=1
            event(dict(event="completed",operation=name,work=work))
            return result
        try:
            common,validation=modules(p)
            np,torch=validation.configure()
            qc=common.helper()
            if len(os.sched_getaffinity(0))!=1 or any(os.environ.get(k)!="1" for k in p["single_thread_env"]):
                raise ValueError("fixed one-CPU single-thread numerical environment")
            if args.stage=="preflight":
                parents={}
                for seed in p["seeds"]:
                    directory_seed=args.work/str(seed)
                    raw=read(directory_seed/"parent.pt")
                    if sha(raw)!=common.P["member_sha256"][str(seed)]["parent"]:
                        raise ValueError("original checkpoint changed")
                    loaded=call("framework_loads",lambda:validation.inspect(directory_seed/"parent.pt",np,torch))
                    key=validation.head_key(loaded,raw,torch)
                    data=basis(np,args.work,seed,common.P)
                    parent_bytes=data["W0"].astype("<f4").tobytes()
                    if (len(loaded["tensors"])!=126 or key!="root/'out.1.weight'"
                            or loaded["tensors"][key].numpy().T.astype("<f4").tobytes()!=parent_bytes):
                        raise ValueError("actual weights-only state differs from cached parent")
                    parents[str(seed)]=dict(parent_head_sha256=sha(parent_bytes),loaded_tensor_count=126,
                        inventory_sha256=sha(json.dumps(loaded["inventory"],sort_keys=True).encode()))
                result=dict(status="ALL_THREE_ORIGINAL_LOADERS_PASS",parents=parents,work=work)
            else:
                seal=complete_seal(args.work,p)
                seed=args.seed
                data=basis(np,args.work,seed,common.P)
                native=args.work/str(seed)/"native"
                report=strict_json(read(native/"RESULT.json"))
                parent_bytes=data["W0"].astype("<f4").tobytes()
                payloads={"KEEP":parent_bytes,**{a:read(native/(a+".f32")) for a in ARMS}}
                decisions={}
                for arm in ARMS:
                    work["exact_radius_started"]+=1
                    admitted=qc.exact_radius(parent_bytes,payloads[arm])
                    work["exact_radius_checks"]+=1
                    if not admitted:
                        raise ValueError("independent final F32 radius")
                    decisions[arm]=replay(report["arms"][arm],sha(payloads[arm]),sha(parent_bytes))
                    actual_norm=float(np.linalg.norm(np.frombuffer(payloads[arm],dtype="<f4").astype(np.float64)
                        -np.frombuffer(parent_bytes,dtype="<f4").astype(np.float64)))
                    if abs(actual_norm-decisions[arm]["selected_norm"])>1e-10:
                        raise ValueError("independent represented selected norm differs")
                    decisions[arm]["independent_norm"]=actual_norm
                    if report["arms"][arm]["status"]=="abstained" and payloads[arm]!=parent_bytes:
                        raise ValueError("abstained head is not actual KEEP bytes")
                # Only the complete nine-head seal above permits extraction/decoding of held.
                archive_pin=common.P["archives"][str(seed)]
                archive_raw=common.verified(args.inputs/archive_pin["file"],archive_pin)
                import tarfile
                with tarfile.open(fileobj=io.BytesIO(archive_raw),mode="r:") as archive:
                    members=[m for m in archive.getmembers() if m.name=="held.npz"]
                    if len(members)!=1 or not members[0].isfile() or members[0].size>4<<20:
                        raise ValueError("original held member extent")
                    held_raw=archive.extractfile(members[0]).read()
                if sha(held_raw)!=common.P["member_sha256"][str(seed)]["held"]:
                    raise ValueError("original held bytes changed")
                with np.load(io.BytesIO(held_raw),allow_pickle=False) as z:
                    held={k:z[k] for k in ("W0","text","held","held_y")}
                if (held["W0"].astype("<f4").tobytes()!=parent_bytes
                        or not np.array_equal(held["text"],data["text"])):
                    raise ValueError("held/cache/text profile changed")
                splits={}
                parity=True
                for split,x,labels,expected_n in (("dev",data["dev"],data["dev_y"],1147),
                                                   ("held",held["held"],held["held_y"],1311)):
                    if (x.shape!=(expected_n,96) or data["text"].shape!=(72,96)
                            or labels.shape!=(expected_n,) or labels.dtype.kind not in "iu"
                            or not np.isfinite(x).all() or not np.isfinite(data["text"]).all()
                            or np.any(labels<0) or np.any(labels>=72)):
                        raise ValueError("fixed complete feature/label dimensions")
                    rows={}
                    for name,payload in payloads.items():
                        weight=np.frombuffer(payload,dtype="<f4").copy().reshape(96,256)
                        weight32=torch.from_numpy(weight.T.copy())
                        a=call("f32_head_contexts",lambda:validation.score32(x,data["text"],weight32,np,torch),len(x))
                        b=call("f64_head_contexts",lambda:qc.score(x.astype(np.float64),
                            data["text"].astype(np.float64),weight.astype(np.float64)),len(x))
                        ma,mb=qc.measure(a,labels),qc.measure(b,labels)
                        score_error=float(np.max(np.abs(a-b)))
                        nll_error=max(abs(ma[g]["nll"]-mb[g]["nll"]) for g in ("new","old","all"))
                        disagreement=int(np.sum(a.argmax(1)!=b.argmax(1)))
                        ok=(score_error<=p["tolerance"]["f32_score_max_abs"]
                            and nll_error<=p["tolerance"]["f32_mean_nll_max_abs"] and disagreement==0)
                        if name in ("KEEP","original"):
                            old_name="parent" if name=="KEEP" else "candidate"
                            expected=validation.P["expected"][str(seed)][split+"_"+old_name]
                            prior_error=max(abs(mb[g][m]-expected[g][m]) for g in expected for m in expected[g])
                            ok=ok and prior_error<=p["tolerance"]["native_selected_metric_max_abs"]
                        else:
                            prior_error=None
                        if split=="dev":
                            expected=(report["arms"]["original"]["selection"]["parent"] if name=="KEEP"
                                      else decisions[name]["selected_metrics"])
                            dev_error=max(abs(mb[g][m]-expected[g][m]) for g in expected for m in expected[g])
                            if dev_error>p["tolerance"]["native_selected_metric_max_abs"]:
                                raise ValueError("actual selected DEV metrics differ from native record")
                        else:
                            dev_error=None
                        parity=bool(parity and ok)
                        rows[name]=dict(head_sha256=sha(payload),f32=ma,f64=mb,parity_pass=bool(ok),
                            f32_f64_max_score_abs=score_error,nll_error=nll_error,argmax_disagreements=disagreement,
                            original_reference_error=prior_error,selected_native_dev_metric_error=dev_error)
                    for name in ARMS:
                        rows[name]["f32_quality"]=qc.gates(rows[name]["f32"],rows["KEEP"]["f32"])[1]
                        rows[name]["f64_quality"]=qc.gates(rows[name]["f64"],rows["KEEP"]["f64"])[1]
                    splits[split]=rows
                raw_results=strict_json(common.verified(args.inputs/"reference_source/RESULTS_V2.json",
                    common.P["reference_source_pins"]["RESULTS_V2.json"]))
                raw_selection=strict_json(common.verified(args.inputs/"reference_source/SELECTION_V2.json",
                    common.P["reference_source_pins"]["SELECTION_V2.json"]))
                bp=raw_results["rows"][f"{seed}/bp_full_function"]
                choice=raw_selection["parents"][str(seed)]["methods"]["bp_full_function"]
                chosen=choice["candidates"][choice["index"]]
                if (choice["actual_updates"]!=128
                        or qc.gates(bp["metrics"],bp["parent"])[1]!=bp["held_pass"]
                        or qc.gates(chosen["metrics"],choice["parent"])[1]!=bp["dev_pass"]
                        or bp["joint_pass"]!=(bp["dev_pass"] and bp["held_pass"])):
                    raise ValueError("historical BP identity/gates differ")
                for split,old in (("dev",choice["parent"]),("held",bp["parent"])):
                    if max(abs(splits[split]["KEEP"]["f64"][g][m]-old[g][m])
                           for g in old for m in old[g])>p["tolerance"]["native_selected_metric_max_abs"]:
                        raise ValueError("historical BP used another parent/function")
                result=dict(status="ALL_SELECTED_HEADS_EVALUATED",seed=seed,parity_pass=parity,splits=splits,
                    decisions=decisions,historical_bp128=dict(dev=chosen["metrics"],held=bp["metrics"],
                        dev_pass=bp["dev_pass"],held_pass=bp["held_pass"],joint_pass=bp["joint_pass"],
                        new_updates=0,historical_updates=128),
                    joint_quality={a:dict(f32=bool(splits["dev"][a]["f32_quality"] and splits["held"][a]["f32_quality"]),
                        f64=bool(splits["dev"][a]["f64_quality"] and splits["held"][a]["f64_quality"])) for a in ARMS},
                    all_head_seal_sha256=sha(read(args.work/"ALL_HEADS_SEALED.json")),work=work,
                    selection_changed=False,historical_held_known=True,new_blind_test=False)
            result.update(cpu_seconds=time.process_time()-cpu,process_cpu_seconds=time.process_time(),
                wall_seconds=time.monotonic()-wall,encoder_forwards=0,autograd_calls=0,promotion=False)
            save(args.out,result)
            return result.get("parity_pass",True)
        except Exception as error:
            save(args.out,dict(status="FAILED",failure_type=type(error).__name__,
                failure_message_sha256=sha(str(error).encode()),work=work,
                cpu_seconds=time.process_time()-cpu,process_cpu_seconds=time.process_time(),
                wall_seconds=time.monotonic()-wall,incomplete_operation_counts_unknown=True,
                new_candidate=False,retry=False,promotion=False))
            return False


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("stage",choices=("preflight","evaluate"))
    for name in ("inputs","work","out"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--seed",type=int,choices=(137,311,557))
    raise SystemExit(0 if run(parser.parse_args()) else 1)
