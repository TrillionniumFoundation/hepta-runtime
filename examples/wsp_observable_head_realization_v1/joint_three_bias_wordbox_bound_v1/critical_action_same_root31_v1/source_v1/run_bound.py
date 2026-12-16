"""One bounded captured-prefix upper search; no parameter candidate output."""
from pathlib import Path
import argparse,os,platform,resource,signal,sys,time,traceback
from common import need,read,parse,identity,source_verify,OriginalInputs,Evidence
from authority import admit
from prepare import build
from search import Search
from limits import RESOURCES,ZERO,EXTRA_CAPS,OUTPUT_FILES,THREAD_KEYS
class BudgetStop(Exception):pass
class BoundedEvidence(Evidence):
    def raw(self,name,b):
        need(len(self.files)<OUTPUT_FILES,"fixed output member cap")
        return super().raw(name,b)
def lower_limit(which,soft,hard):
    old=resource.getrlimit(which)
    need((old[0]==resource.RLIM_INFINITY or old[0]>=soft) and
         (old[1]==resource.RLIM_INFINITY or old[1]>=hard),
         "inherited limits already admit frozen budget; never raise them")
    resource.setrlimit(which,(soft,hard))
    return {"observed_before":list(old),"applied":list(resource.getrlimit(which))}
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True)
    ap.add_argument("--request-bytes",required=True,type=int);ap.add_argument("--request-sha256",required=True)
    a=ap.parse_args();begin=time.monotonic();cpu=time.process_time();here=Path(__file__).resolve().parent
    raw=read(a.request,{"bytes":a.request_bytes,"sha256":a.request_sha256},1024*1024);r=parse(raw)
    need(r["schema"]=="joint3-critical-mask-bound31-request-v1"
         and r["stage"]=="CRITICAL_MASK_BOUND_ONLY_31" and r["source_directory"]==str(here)
         and r["limits"]==RESOURCES and r["dependency_paths"]==[]
         and r["comparison_start"]=="SAME_ORIGINAL_ROOT_NO_EXTERNAL_CACHE","frozen stdlib-only request")
    need(list(sys.version_info[:3])==r["python"]["version"]
         and platform.python_implementation()=="CPython"
         and Path(sys.executable).resolve()==Path(r["python"]["path"]).resolve(),
         "actual AI395 interpreter, not old NumPy profile identity")
    read(r["python"]["path"],{k:r["python"][k] for k in ("bytes","sha256")},64*1024*1024)
    need(r["CPU"]==0 and 0 in os.sched_getaffinity(0)
         and all(os.environ.get(k)=="1" for k in THREAD_KEYS),"single CPU/thread admission")
    os.sched_setaffinity(0,{0})
    limits={"AS":lower_limit(resource.RLIMIT_AS,RESOURCES["AS"],RESOURCES["AS"]),
            "CPU":lower_limit(resource.RLIMIT_CPU,RESOURCES["CPU"],RESOURCES["CPU_hard"]),
            "FSIZE":lower_limit(resource.RLIMIT_FSIZE,RESOURCES["FSIZE"],RESOURCES["FSIZE"])}
    sys.set_int_max_str_digits(32768)
    def alarm(*_):raise TimeoutError("inner alarm; no successful finalization assumed")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(RESOURCES["alarm"])
    def clock():return {"wall_seconds":time.monotonic()-begin,"CPU_seconds":time.process_time()-cpu}
    def check():
        z=clock()
        if z["wall_seconds"]>RESOURCES["science"]:raise BudgetStop("WALL_ACCEPTANCE_DEADLINE")
        if z["CPU_seconds"]>RESOURCES["graceful_CPU_stop"]:raise BudgetStop("GRACEFUL_CPU_STOP")
    names=(*ZERO,"input_reads_started","input_reads_completed","input_bytes_hashed",
      "JSON_role_decodes_started","JSON_role_decodes_completed","worlds_loaded",
      "retained_state_rows_validated","original_raw_graph_objects_JSON_decoded",
      "point_gzip_decodes_started","point_gzip_decodes_completed","prepared_worlds",
      "law_graphs_validated","all_action_edges_validated",
      "DP_intents","DP_completed","state_intents","action_intents","edge_intents",*EXTRA_CAPS)
    c={k:0 for k in names};evidence=None;search=None;stage="ADMISSION"
    try:
        seal=source_verify(here,r["source_seal"])
        need(identity((here/"PROTOCOL_FROZEN.json").read_bytes())==r["protocol"],
             "exact source/protocol binding")
        evidence=BoundedEvidence(r["evidence_directory"])
        evidence.save("STARTED.json",{"request":identity(raw),"source_seal":seal,
            "limits":limits,"python":r["python"],"affinity":sorted(os.sched_getaffinity(0)),
            "status":"BOUND_ONLY_STARTED","scientific_mode":"captured_prefix_RNE_only",
            "original_Actor_box_invariance_claimed":False,"new_candidate":False})
        pins=parse((here/"INPUT_PINS.json").read_bytes())
        paths=parse((here/"ROLE_PATHS.json").read_bytes())
        link=parse((here/"EXISTING_BOUND_LINK.json").read_bytes())
        reader=OriginalInputs(paths,pins,c,check)
        stage="EXISTING_AUTHORITY";auth=admit(reader,pins,link)
        evidence.save("EXISTING_AUTHORITY.json",{**auth["authority_receipt"],
            "input_pins":{k:pins["roles"][k] for k in pins["authority_roles"]},
            "lower_exact":str(auth["lower"]),"prior_upper_exact":str(auth["prior_upper"]),
            "new_value_or_risk_replay":False})
        evidence.save("private/DOMAIN.json",auth["point_domain"])
        stage="GRAPH_ADMISSION";worlds=build(reader,pins,auth,c,check)
        evidence.save("INPUT_AUDIT.json",{"roles":pins["summary"],"counts":dict(c),
            "originals_unchanged":True,"models_or_arrays_imported":False,
            "normalization":"exact stored probability divided by exact row sum",
            "risk_bound_inherited":True,"all_action_DAG_validated":True})
        stage="BOUND_SEARCH"
        search=Search(worlds,auth,pins,c,evidence,check,clock)
        try:reason=search.run()
        except BudgetStop as exc:reason=str(exc)
        retained=search.retained()
        need(all(c[k]==0 for k in ZERO),"all forbidden operations remain zero")
        result={"status":"COMPLETE_BOUNDED_CRITICAL_MASK_CAPTURED_PREFIX_CERTIFICATE",
            "scientific_seconds":clock()["wall_seconds"],"CPU_seconds":clock()["CPU_seconds"],
            "last_accepted_scientific_checkpoint":retained["last_committed_cover"]["accepted_after_fsync"],
            "request":identity(raw),"source_seal":seal,"counts":c,
            "stop_reason":reason,"bounded_search":retained,
            "lower_exact":str(auth["lower"]),"prior_upper_exact":str(auth["prior_upper"]),
            "upper_exact":retained["certificate"]["upper"],"gap_exact":retained["certificate"]["gap"],
            "fresh12_unchanged":True,"whole_network_or_Actor_box_optimum_claimed":False,
            "new_candidate_or_production_adoption":False,
            "risk_scope":"fixed accepted AXIS1 lower only; upper relaxes risk constraints",
            "target":"equal64 fixed normalized laws, original terminal reward minus edge fees",
            "scope":"finite radius1/16 triple-bias captured-t RNE model, all other scores fixed",
            "partial_case_retained_not_used_for_bound":search.active}
        evidence.complete(result);print(result["status"],flush=True)
    except BaseException as exc:
        if evidence is not None:
            try:evidence.save("FAILURE.json",{"status":"FAILED_OR_INDETERMINATE",
                "stage":stage,"type":type(exc).__name__,"message":str(exc),
                "traceback":traceback.format_exc(),"counts":c,"elapsed":clock(),
                "last_complete_cover":None if search is None else search.last,
                "partial_case":None if search is None else search.active,
                "new_successful_bound_publication":False,"retry_allowed":False,
                "original_inputs_unchanged":True,"partial_files_retained":True})
            except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
