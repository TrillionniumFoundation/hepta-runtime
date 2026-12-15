# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One frozen retained-data/native192 attempt; no candidate/threshold adaptation."""
from pathlib import Path
import argparse,hashlib,json,os,platform,resource,signal,stat,struct,sys,time,traceback

def bootstrap_read(p,pin,cap):
    p=Path(p)
    if not p.is_absolute() or p.resolve(strict=True)!=p:raise ValueError("real absolute input")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size>cap:raise ValueError("bounded regular input")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        if len(raw)!=pin["bytes"] or hashlib.sha256(raw).hexdigest()!=pin["sha256"]:
            raise ValueError("frozen input hash")
        if (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(
            os.fstat(fd).st_dev,os.fstat(fd).st_ino,os.fstat(fd).st_size,
            os.fstat(fd).st_mtime_ns,os.fstat(fd).st_ctime_ns):raise ValueError("input changed")
        return raw
    finally:os.close(fd)

def main():
    start=time.monotonic();cpu_start=time.process_time()
    ap=argparse.ArgumentParser()
    ap.add_argument("--binding",required=True);ap.add_argument("--binding-sha256",required=True)
    ap.add_argument("--binding-bytes",required=True,type=int)
    ap.add_argument("--source-seal-sha256",required=True);ap.add_argument("--source-seal-bytes",required=True,type=int)
    args=ap.parse_args();here=Path(__file__).resolve().parent
    bp={"bytes":args.binding_bytes,"sha256":args.binding_sha256}
    sp={"bytes":args.source_seal_bytes,"sha256":args.source_seal_sha256}
    binding=json.loads(bootstrap_read(args.binding,bp,1<<20))
    seal=json.loads(bootstrap_read(here/"SOURCE_SEAL.json",sp,1<<20))
    if set(p.name for p in here.iterdir())!=set(seal["files"])|{"SOURCE_SEAL.json"}:
        raise ValueError("complete sealed source")
    for name,pin in seal["files"].items():
        if Path(name).name!=name:raise ValueError("source basename")
        bootstrap_read(here/name,pin,1<<20)
    if str(here)!=binding["source_directory"] or binding["schema"]!="b4-native192-bound-attempt-v1":
        raise ValueError("binding/source identity")
    if binding["source_seal"]!=sp:raise ValueError("binding/seal")
    sys.path.insert(0,str(here))
    import common
    from common import need,parse,record,encoded,durable_bytes
    from lpm_support import (fresh,Output,checked,source_verify,elapsed_guard,BInputs,
                             bump,WORLDS,LAWS,GROUPS,OBJECTIVES,exact)
    import authority,inputs,world,lpm_retained,lpm_objectives,lpm_native,lpm_certificates
    runtime=parse((here/"RUNTIME_AND_ABI.json").read_bytes())
    need(tuple(sys.version_info[:3])==tuple(runtime["python_version"]) and
         sys.byteorder=="little" and platform.system()=="Linux" and
         platform.machine()=="x86_64" and struct.calcsize("P")==8,"qualified integer ABI platform")
    need(Path(sys.executable).resolve()==Path(runtime["python"]["path"]).resolve(),
         "bound original portable interpreter")
    checked(runtime["python"]["path"],{k:runtime["python"][k] for k in ("bytes","sha256")},64<<20)
    need(runtime["cpu_id"]==binding["cpu_id"]==0 and 0 in os.sched_getaffinity(0),
         "original qualified CPU0")
    os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("100s child alarm")))
    signal.alarm(100)
    c=fresh();io=common.fresh_counts();check=elapsed_guard(start)
    space=os.statvfs(Path(binding["output_directory"]).parent)
    need(space.f_bavail*space.f_frsize>=32<<20,"observed32MiB output reserve")
    out=Output(binding["output_directory"],io);reader=None;native=None
    try:
        protocol_pin=seal["files"]["PROTOCOL_FROZEN.json"]
        need(binding["protocol"]==protocol_pin,"frozen actual protocol")
        protocol=parse(checked(here/"PROTOCOL_FROZEN.json",protocol_pin,1<<20))
        need(protocol["candidate_ordinal"]==4 and protocol["native_calls"]==192 and
             protocol["S"]==16 and protocol["alpha"]=="1/20","fixed scientific recipe")
        old=authority.verify_authority(runtime["original_78_authority_paths"],io)
        accept=parse((here/"ORIGINAL_ABI3_ACCEPTANCE.json").read_bytes())
        hs=accept["authoritative_H_status"]
        need(hs["state"]=="succeeded" and type(hs["exit_code"]) is int and hs["exit_code"]==0
             and hs["output_complete"] is True and hs["output_durable"] is True
             and hs["terminal_publication_confirmed"] is True and not hs["timed_out"]
             and not hs["cancelled"] and accept["job_id"]==hs["job_id"],
             "prior externally observed ABI3 success")
        ar=runtime["original_ABI3_result"];arp={k:ar[k] for k in ("bytes","sha256")}
        need(accept["RESULT"]==arp,"same ABI3 original result")
        qr=parse(checked(ar["path"],arp,1<<20))
        need(qr["status"]=="PASS_ROG_ABI_3" and qr["pins"]==runtime["original_ABI3_pins"]
             and qr["native_call_intents"]==qr["native_returns"]==3
             and [x["status_u64"] for x in qr["returns"]]==["72","4294967293","17179869184"],
             "same qualified image/ABI returns, no rerun")
        bh=parse((here/"B_H_TERMINAL.original.json").read_bytes())
        need(bh["isError"] is False and len(bh["content"])==1 and
             bh["content"][0]["type"]=="text","original B terminal response")
        bs=parse(bh["content"][0]["text"])
        need(bs["job_id"]=="1a27a5b66b2-10ced-1dce7" and bs["state"]=="succeeded"
             and type(bs["exit_code"]) is int and bs["exit_code"]==0
             and bs["output_complete"] is True and bs["output_durable"] is True
             and bs["terminal_publication_confirmed"] is True and not bs["timed_out"]
             and not bs["cancelled"],"prior complete B child authority")
        image=runtime["image"];ip={k:image[k] for k in ("bytes","sha256")}
        checked(image["path"],ip,1<<20)
        whole=parse((here/"ORIGINAL_INPUT_MANIFEST.json").read_bytes())
        selection=parse((here/"INPUT_SELECTION.json").read_bytes())
        reader=inputs.SelectedInputs(binding["original_private_zip"],binding["original_public_root"],
                                     whole,selection,io,check)
        _globals,schedules=world.globals_bound(reader,selection["pins"])
        br=BInputs(binding["B_evidence_directory"],
                   parse((here/"B_INPUT_SELECTION.json").read_bytes()),check)
        prior,rr,provenance=lpm_retained.globals_bound(br)
        roots,groups=lpm_retained.root_atoms(rr,prior,c)
        plans=[];metadata=[]
        for wi,wname in enumerate(WORLDS):
            check();w=world.load_world(reader,wname,schedules[wi],io,check)
            bump(c,"worlds");bump(c,"states",len(w["states"]))
            actual=lpm_retained.forward(br,w,c,check)
            for law in LAWS:
                bv=lpm_retained.values(br,w,law,roots,prior)
                group=wname.split("_")[0]+"/"+law
                pp=lpm_objectives.prepare(w,law,actual,bv,groups[group]["tau_A"],c,check)
                need(str(pp[0]["A_values"][0])==prior["baseline_roots_exact"][wname+"/"+law],
                     "same prior complete A root")
                for p in pp:
                    index=len(plans)
                    p["packet_pin"]=out.raw("private/call_%03d_input.bin"%index,p["packet"])
                    metadata.append({"call":index,"world":wname,"law":law,"objective":p["objective"],
                        "packet":p["packet_pin"],"states":len(p["ticks"]),
                        "tau_exact":p["tau_exact"],"B4_action_sha256":p["B4_action_sha256"],
                        "source_rows":p["source_rows"],
                        "expected_choice_rows":list(p["expected_choice_rows"]),
                        "exact_zero_by_original_support":list(p["exact_zero_by_original_support"]),
                        "terminal_targets_sha256":p["terminal_targets_sha256"]})
                    plans.append(p)
        old_input_report=reader.finish();b_input_report=br.finish();reader.close();reader=None
        need(c["worlds"]==32 and c["states"]==15066 and c["law_graphs"]==64 and
             c["law_states"]==30132 and c["all_original_edges"]==32486
             and c["packet_encodes"]==192 and c["zero_case_boolean_rows"]==60264,
             "all bounded plans prepared before native")
        out.save("private/PREPARED_CALLS.json",metadata)
        out.save("PREPARED.json",{"counts":dict(c),"original_inputs":old_input_report,
            "B_inputs":b_input_report,"prior_B":provenance,"old_kernel_authority":old,
            "ABI3_result":arp,"groups_tau_A":{g:str(groups[g]["tau_A"]) for g in GROUPS},
            "native_calls_so_far":0,"fixed_packet_order":"world, learned/independent, primary/LPM_tau_A/ES0"})
        check()
        native=lpm_native.RecordingNative(Path(image["path"]).parent,
             {"native_image_sha256":ip["sha256"],"entry":image["entry"]})
        reports=lpm_native.execute(plans,native,roots,out,c,check)
        summary=lpm_certificates.aggregate(reports,groups,prior,c)
        for key,value in {"native_call_intents":192,"native_call_returns":192,
            "native_output_decodes":192,"native_output_states":90396,"primary_calls":64,
            "lpm_tau_A_calls":64,"es0_calls":64,"primary_retained_containment_rows":30132,
            "es0_retained_containment_rows":30132,"lpm_root_retained_containment_rows":64,
            "primary_A_residual_rows":30132,"primary_B4_residual_rows":30132,
            "B4_fee_reward_identity_rows":30132,"B4_first_tie_rows":15066}.items():
            need(c[key]==value,"complete exact count "+key)
        checked(image["path"],ip,1<<20);source_verify(here,sp)
        check();accepted_at=time.monotonic()-start
        result={"schema":"b4-native192-objective-tail-certificate-v1",
            "status":"COMPLETE_FIXED_192_NATIVE_MEASUREMENT","certificate":summary,
            "counts":c,"source_seal":sp,"protocol":protocol_pin,"actual_binding":bp,
            "runtime_and_ABI":seal["files"]["RUNTIME_AND_ABI.json"],
            "image":ip,"entry":image["entry"],"candidate_ordinal":4,
            "prior_B_result":br.selection["files"]["RESULTS.json"],
            "original_input_report":old_input_report,"B_input_report":b_input_report,
            "scientific_acceptance_elapsed_seconds":accepted_at,
            "scientific_CPU_seconds":time.process_time()-cpu_start,
            "scoped_trust":"prior completed model and risk originals plus retained compiler/ABI authority",
            "new_Pocket4_model_or_true_law_proof":False,"production_adoption":False}
        rp=out.save("RESULTS.json",result)
        mp=out.save("MANIFEST.json",{"files":dict(out.files),"stored_bytes":out.bytes})
        out.save("COMPLETE.json",{"status":result["status"],"result":rp,"manifest":mp,
            "certificate_status":summary["status"],"counts":c,
            "scientific_acceptance_elapsed_seconds":accepted_at,
            "finalization_not_claimed_inside_scientific_deadline":True})
        print(json.dumps({"status":result["status"],"certificate_status":summary["status"],
               "native_calls":c["native_call_returns"],"output_states":c["native_output_states"]}),flush=True)
        return 0
    except BaseException as exc:
        failure={"status":"FAILED_OR_INDETERMINATE","error_type":type(exc).__name__,
            "error":str(exc)[:1000],"counts":c,"scientific_elapsed":time.monotonic()-start,
            "native_attempted_observed":None if native is None else native.attempted_calls,
            "native_returns_observed":None if native is None else native.returned_calls,
            "automatic_retry":False,"partial_outputs_preserved":True}
        try:out.save("FAILURE.json",failure)
        except BaseException:pass
        print(json.dumps(failure),flush=True);traceback.print_exc()
        return 1
    finally:
        if reader is not None:reader.close()
        signal.alarm(0)
if __name__=="__main__":raise SystemExit(main())
