"""One finite read-only pass over original proof files; no producer imports."""
from pathlib import Path
import argparse,os,platform,resource,signal,sys,time,traceback
from common import need,read,parse,source_verify,identity,Reader,Evidence
from diagnose import analyze
from limits import RESOURCES,ZERO,THREAD_KEYS
def lower(which,soft,hard):
    old=resource.getrlimit(which)
    need((old[0]==resource.RLIM_INFINITY or old[0]>=soft) and
         (old[1]==resource.RLIM_INFINITY or old[1]>=hard),"inherited resources admit budget; no raises")
    resource.setrlimit(which,(soft,hard));return {"observed":list(old),"applied":[soft,hard]}
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True)
    ap.add_argument("--sha256",required=True);ap.add_argument("--bytes",type=int,required=True)
    a=ap.parse_args();start=time.monotonic();cpu=time.process_time()
    here=Path(__file__).resolve().parent
    rraw=read(a.request,{"bytes":a.bytes,"sha256":a.sha256});r=parse(rraw)
    need(r["schema"]=="joint3-existing31-frontier-diagnostic-request-v1" and
         r["stage"]=="READONLY_FRONTIER_STATS" and r["source_directory"]==str(here)
         and r["limits"]==RESOURCES and r["dependency_paths"]==[],"frozen stdlib diagnostic request")
    need(platform.python_implementation()=="CPython" and list(sys.version_info[:3])==r["python"]["version"]
         and Path(sys.executable).resolve()==Path(r["python"]["path"]).resolve()
         and Path(sys.executable).stat().st_size==r["python"]["bytes"],
         "same already observed interpreter path/version/extent")
    need(r["python"]["identity_scope"]=="historically_hashed_AI395_interpreter_size_version_checked_here",
         "do not pretend to rehash executable within proof-input budget")
    need(r["CPU"]==0 and 0 in os.sched_getaffinity(0) and
         all(os.environ.get(k)=="1" for k in THREAD_KEYS),"single CPU/thread input")
    os.sched_setaffinity(0,{0})
    applied={"AS":lower(resource.RLIMIT_AS,RESOURCES["AS"],RESOURCES["AS"]),
             "CPU":lower(resource.RLIMIT_CPU,RESOURCES["CPU"],RESOURCES["CPU_hard"]),
             "FSIZE":lower(resource.RLIMIT_FSIZE,RESOURCES["FSIZE"],RESOURCES["FSIZE"])}
    sys.set_int_max_str_digits(32768)
    def timeout(*_):raise TimeoutError("diagnostic inner alarm")
    signal.signal(signal.SIGALRM,timeout);signal.alarm(RESOURCES["alarm"])
    def clock():return {"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu}
    def check():
        need(clock()["wall_seconds"]<=RESOURCES["analysis"],"read-only analysis acceptance deadline")
    c={k:0 for k in (*ZERO,"input_reads_started","input_reads_completed","input_bytes_intended",
       "input_bytes_hashed","gzip_started","gzip_completed","gzip_logical_bytes",
       "JSON_decodes_started","JSON_decodes_completed","case_roots_read","retained_rows_read",
       "retained_possible_action_entries","retained_reported_edge_products","batches_complete",
       "equal64_root_reaggregations","metadata_word_decodes")}
    evidence=None;reader=None
    try:
        seal=source_verify(here,r["source_seal"])
        need(identity((here/"PROTOCOL_FROZEN.json").read_bytes())==r["protocol"],"frozen protocol")
        evidence=Evidence(r["evidence_directory"])
        evidence.save("STARTED.json",{"request":identity(rraw),"source_seal":seal,
          "limits":applied,"affinity":sorted(os.sched_getaffinity(0)),"python":r["python"],
          "Python_ELF_rehashed_in_this_pass":False,"no_model_or_value_recurrence":True})
        pins=parse((here/"INPUT_PINS.json").read_bytes());reader=Reader(c,check)
        obj=analyze(pins,reader,evidence,c,check)
        need(all(c[k]==0 for k in ZERO),"forbidden operation counters remain zero")
        check();accepted=clock()
        obj.update(counts=dict(c),request=identity(rraw),source_seal=seal,
                   accepted_analysis_time=accepted,
                   scientific_reexecution=False,output_finalization_deadline_seconds=RESOURCES["alarm"])
        evidence.complete(obj)
        print(obj["status"],flush=True)
    except BaseException as exc:
        if evidence is not None:
            try:evidence.save("FAILURE.json",{"status":"FAILED_OR_INDETERMINATE_DIAGNOSTIC",
              "type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc(),
              "elapsed":clock(),"counts":dict(c),"completed_input_ledger":
                  [] if reader is None else reader.ledger,
              "original_scientific_bounds_unchanged":True,"retry_permitted":False,
              "partial_files_retained":True})
            except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
