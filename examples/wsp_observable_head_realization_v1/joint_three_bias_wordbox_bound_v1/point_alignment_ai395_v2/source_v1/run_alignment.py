"""One exact two-point alignment observation over retained original words."""
from pathlib import Path
import argparse,gzip,hashlib,os,resource,signal,sys,time,traceback
from common import need,read,parse,canonical,identity,source_verify,OriginalInputs,Evidence,gunzip
from capture_io import load_world
from point_alignment import models,point_world,WORLD_ORDER,hexword,key
from point_authority import authority
from limits import RESOURCES,TOTAL_STATES
ZERO=("model_forward_calls","represent_calls","H_capture_calls","matrix_products","new_value_DP",
      "new_risk_DP","solver_calls","native_calls","candidate_writes","parameter_edits",
      "new_worlds","new_seeds","training_steps")
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True)
    ap.add_argument("--request-bytes",required=True,type=int);ap.add_argument("--request-sha256",required=True)
    a=ap.parse_args();begin=time.monotonic();cpu=time.process_time();here=Path(__file__).resolve().parent
    raw=read(a.request,{"bytes":a.request_bytes,"sha256":a.request_sha256},1024*1024);r=parse(raw)
    need(r["schema"]=="joint3-captured-t4-point-alignment-request-v1"
         and r["stage"]=="ALIGN_A_AXIS1" and r["source_directory"]==str(here)
         and r["limits"]==RESOURCES,"exact frozen alignment request")
    need(r["CPU"]==0 and 0 in os.sched_getaffinity(0),"bound single available CPU")
    os.sched_setaffinity(0,{0});resource.setrlimit(resource.RLIMIT_AS,(RESOURCES["AS"],RESOURCES["AS"]))
    resource.setrlimit(resource.RLIMIT_CPU,(RESOURCES["CPU"],RESOURCES["CPU"]+1))
    def alarm(*_):raise TimeoutError("alignment alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(RESOURCES["alarm"])
    def check():need(time.monotonic()-begin<=RESOURCES["science"],"alignment acceptance deadline")
    c={k:0 for k in (*ZERO,"input_reads_started","input_reads_completed","input_bytes_hashed",
       "JSON_role_decodes_started","JSON_role_decodes_completed","worlds_loaded",
       "retained_state_rows_validated","original_raw_graph_objects_JSON_decoded",
       "RNE_additions_started","RNE_additions_completed","point_state_rows_compared",
       "state_rows_completed","worlds_completed","actual_forward_gzip_decodes",
       "parent_and_candidate_gzip_decodes")}
    evidence=None;reports=[];spools={};active=None
    try:
        seal=source_verify(here,r["source_seal"])
        need(identity((here/"PROTOCOL_FROZEN.json").read_bytes())==r["protocol"],"frozen semantic protocol")
        evidence=Evidence(r["evidence_directory"])
        evidence.save("STARTED.json",{"request":identity(raw),"source_seal":seal,
            "status":"ALIGNMENT_STARTED","maximum_RNE_additions":120528,"maximum_state_rows":15066,
            "new_Actor_or_graph_execution":False,"all_Actor_box_invariance_claimed":False})
        pins=parse((here/"INPUT_PINS.json").read_bytes());paths=parse((here/"ROLE_PATHS.json").read_bytes())
        reader=OriginalInputs(paths,pins,c,check)
        auth=authority(reader,pins)
        ab=reader.take("parent_gzip",False);bb=reader.take("axis1_gzip",False)
        c["parent_and_candidate_gzip_decodes"]=2
        aw,bw,box=models(ab,bb);del ab,bb
        capture_rows={x["world"]:x for x in auth.pop("_capture_worlds")}
        evidence.save("EXISTING_POINT_AUTHORITY.json",auth)
        for w in WORLD_ORDER:
            check();active=w
            x,old,summary=load_world(reader,w,c,check)
            t4=reader.take(w+"/T4",False);fr=reader.take(w+"/AXIS_FORWARD",False)
            c["actual_forward_gzip_decodes"]+=1;fwd=parse(gunzip(fr,16*1024*1024));del fr
            bound=capture_rows[w]
            need(len(x["states"])==bound["states"] and summary["state_order_sha256"]==bound["state_order_sha256"],
                 "captured t4 same original state order")
            evidence.save("intents/"+w+".json",{"world":w,"counts_before":dict(c),
                "maximum_new_RNE":8*len(x["states"]),"source_roles":{s:pins["roles"][w+"/"+s]
                    for s in ("INPUTS","FORWARD","SUMMARY","T4","AXIS_FORWARD")}})
            report,spool=point_world(t4,x,old,summary,fwd,(aw,bw),c,check)
            need(report["digests"]["t4"]==pins["roles"][w+"/T4"]["sha256"]
                 and report["digests"]["A_actual_scores"]==bound["actual_score_sha256"],
                 "whole actual t4 and A score source digests")
            spool["world"]=w
            spool["source_roles"]={s:pins["roles"][w+"/"+s] for s in ("INPUTS","FORWARD","SUMMARY","T4","AXIS_FORWARD")}
            spool["parent_bias_words"]=[hexword(v) for v in aw]
            spool["AXIS1_bias_words"]=[hexword(v) for v in bw]
            spools[w]=evidence.raw("private/"+w+".POINTS.json.gz",gzip.compress(canonical(spool),mtime=0))
            evidence.save("private/"+w+".WORD_COMPARISON.json",report)
            public={k:v for k,v in report.items() if k!="first_witnesses"}
            public["world"]=w;public["private_witness_count"]=len(report["first_witnesses"])
            evidence.save("worlds/"+w+".json",public);reports.append(public)
            c["worlds_completed"]+=1
            evidence.save("progress/"+w+".json",dict(c));active=None
            del x,old,summary,t4,fwd,report,spool
        reader.finish(pins)
        need(c["worlds_completed"]==32 and c["worlds_loaded"]==32
             and c["state_rows_completed"]==c["retained_state_rows_validated"]==TOTAL_STATES
             and c["point_state_rows_compared"]==30132
             and c["RNE_additions_started"]==c["RNE_additions_completed"]==120528
             and c["actual_forward_gzip_decodes"]==32 and c["parent_and_candidate_gzip_decodes"]==2
             and all(c[k]==0 for k in ZERO),"complete bounded exact point work")
        aligned=all(z["all_words_and_actions_align"] for z in reports)
        status="COMPLETE_A_AXIS1_CAPTURED_RNE_POINT_ALIGNMENT" if aligned else "COMPLETE_POINT_MISMATCH_NO_BOUND_ADMISSION"
        evidence.save("private/POINT_DOMAIN.json",{"schema":"captured-t4-three-bias-domain-v1",
            "parent_bias_words":[hexword(v) for v in aw],"AXIS1_bias_words":[hexword(v) for v in bw],
            "root_box":[[str(lo),str(hi)] for lo,hi in box],"radius_exact":"1/16",
            "point_spools":spools,"both_points_word_aligned":aligned,
            "all_Actor_box_invariance_claimed":False})
        check();elapsed=time.monotonic()-begin
        result={"status":status,"scientific_seconds":elapsed,"CPU_seconds":time.process_time()-cpu,
            "request":identity(raw),"source_seal":seal,"counts":c,"all_words_and_actions_align":aligned,
            "scope":"original A true t4, RNE separate b2 addition, retained fixed terminal words; exactly two existing points",
            "A_and_AXIS1_value_authority_transfer_allowed":aligned,
            "all_Actor_box_invariance_claimed":False,"fresh12_unchanged":True,
            "new_parameter_word_or_candidate_created":False,
            "point_authority":auth,"worlds":reports,"point_spools":spools,
            "on_mismatch":"retain full bounded comparison; no new lower-bound or B&B admission"}
        evidence.complete(result);print(status,flush=True)
    except BaseException as exc:
        if evidence is not None:
            try:evidence.save("FAILURE.json",{"status":"FAILED_OR_INDETERMINATE","type":type(exc).__name__,
                "message":str(exc),"traceback":traceback.format_exc(),"active_world":active,
                "counts":c,"scientific_seconds":time.monotonic()-begin,
                "original_inputs_unchanged":True,"new_bound_claim":False,"retry_allowed":False})
            except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
