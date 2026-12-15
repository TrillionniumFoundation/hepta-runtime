"""Independent internal audit of retained exposure catalogue; stdlib only."""
from pathlib import Path
from collections import Counter, defaultdict
import argparse, hashlib, json, os, re, resource, signal, stat, sys, time, traceback

ROOT=Path("/home/qian-qi/wsp_history_catalogue_independent_20261215_5177_v1")
OCC_KEYS={"cohort","domain","fit","occurrence","origin","physical_signature_sha256",
          "public_canonical_sha256","public_id","split"}
SIG_KEYS={"occurrence_count","occurrences","sha256","signature"}

def need(ok,msg):
    if not ok: raise ValueError(msg)
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,"duplicate JSON key");out[k]=v
        return out
    def bad(v): raise ValueError("nonfinite literal")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def stable(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path,pin,cap=4*1024**2):
    p=Path(path);need(p.is_absolute(),"absolute bound original")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin["bytes"]<=cap,
             "bounded original regular file")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),"original bytes unchanged")
        need(identity(b)=={"bytes":pin["bytes"],"sha256":pin["sha256"]},"whole original SHA256")
        return b
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def save(out,name,obj):
    p=out/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    b=canonical(obj)+b"\n";need(len(b)<=4*1024**2,"output size cap")
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    syncdir(p.parent);return identity(b)
def hex64(x):
    return type(x) is str and len(x)==64 and all(c in "0123456789abcdef" for c in x)
def jsonl(raw,expected,counts,check,label):
    need(raw.endswith(b"\n") and b"\r" not in raw,"complete LF JSONL")
    lines=raw.splitlines()
    need(len(lines)==expected and all(0<len(b)<=32768 for b in lines),"exact bounded JSONL extent")
    for i,b in enumerate(lines):
        if i%64==0:check()
        obj=parse(b)
        need(canonical(obj)==b,"canonical original JSONL bytes")
        counts[label]+=1
        yield obj

def audit(data,raw,pins,counts,check):
    result=data["result"];proof=data["certificate"];complete=data["complete"];owner=data["owner"]
    ip=data["original_input_pins"];manifest=data["original_manifest"];request=data["original_request"]
    seal=data["original_source_seal"];sig_audit=data["signature_source_audit"]
    rolepin=lambda n:{k:pins["roles"][n][k] for k in ("bytes","sha256")}
    need(result["schema"]=="history-exposure-catalogue-result-v1" and
         proof["schema"]=="complete-bound-history-catalogue-v1","exact original schemas")
    need(result["status"]==complete["status"]=="COMPLETE_BOUND_HISTORY_CATALOGUE" and
         complete["work_completed"] is True and complete["results"]==rolepin("result"),
         "complete original result authority")
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["exit_code"]==0 and owner["reaped"] is True
         and owner["results"]==rolepin("result") and owner["request"]==result["request"]==rolepin("original_request"),
         "original owned result chain")
    need(result["input_pins"]==request["input_pins"]==rolepin("original_input_pins")
         and request["source_seal"]==rolepin("original_source_seal"),"original source/input identities")
    row=next(x for x in seal["files"] if x["path"]=="INPUT_PINS.json")
    need({k:row[k] for k in ("bytes","sha256")}==rolepin("original_input_pins"),"sealed original input list")
    need(sig_audit["function_AST_equal"] is True and sig_audit["original_module_imported"] is False
         and sig_audit["original_generator_called"] is False,"inherited original signature-source observation")
    need(result["arbitrary_external_history_coverage"] is False and proof["arbitrary_external_history_coverage"] is False
         and result["source_union_complete"] is True,"declared finite source-union scope")
    need(ip["new_world_generation"]==ip["new_entropy_draws"]==ip["model_calls"]==ip["DP_calls"]==0,
         "old source-union programme scope")
    names={"occurrences":"OCCURRENCES.jsonl","signatures":"SIGNATURES.jsonl","hashes":"SIGNATURE_HASHES.json"}
    for role,name in names.items():
        need(rolepin(role)==result["catalogue_outputs"][name]==proof["outputs"][name]
             ==manifest["files"]["catalogue/"+name],"original catalogue identity chain")
    for role,name in (("certificate","CATALOGUE_CERTIFICATE.json"),("signature_source_audit","SIGNATURE_SOURCE_AUDIT.json")):
        need(rolepin(role)==manifest["files"][name],"original proof member identity")
    need(manifest["file_count"]==len(manifest["files"])
         and manifest["total_bytes"]==sum(x["bytes"] for x in manifest["files"].values()),"whole old manifest accounting")
    required=set(ip["required_physical_fields"])
    need(required=={"schema","deadline","initial_budget","target_tick","duration","drive","reliability",
                    "read_price","read_delay","prior_distance","latency_price","repair_price","failure_probability"}
         and ip["excluded_fields_only"]==["id","packets","packet_sha256"],"all13 physical fields, exact three omissions")
    archive_members={}
    for a in ip["archives"]:
        need(a["id"] in ("training","confirmation") and len(a["public_members"])==400,"two original400 member lists")
        for p in a["public_members"]:
            key=(a["id"],p["path"])
            need(key not in archive_members,"unique pinned original archive public")
            archive_members[key]={"bytes":p["bytes"],"sha256":p["sha256"]}
    need(len(archive_members)==800,"complete original selected archive identities")
    specs={s["source_id"]:s for s in ip["containers"]}
    need(len(specs)==len(ip["containers"])==58,"complete fixed58 container definitions")
    need("current32_FRESH_SCHEDULES" not in specs,"one explicit current32 source")
    specs["current32_FRESH_SCHEDULES"]={"source_id":"current32_FRESH_SCHEDULES",
        "format":"wrapped_public_list","expected_count":32,"cohort":"current_exposed_new32",
        "fit":53,"split":None,"domain":None}
    source_expected={"archive:training":400,"archive:confirmation":400}
    source_expected.update({k:s["expected_count"] for k,s in specs.items()})
    need(sum(source_expected.values())==4160,"exact original input occurrence budget")
    occurrences=[];cohorts=Counter();source_counts=Counter();seen_origins=set()
    for record in jsonl(raw["occurrences"],4160,counts,check,"occurrence_rows_parsed"):
        i=len(occurrences)
        need(type(record) is dict and set(record)==OCC_KEYS,"exact occurrence record schema")
        need(type(record["occurrence"]) is int and record["occurrence"]==i,"consecutive immutable occurrence ID")
        need(hex64(record["physical_signature_sha256"]) and hex64(record["public_canonical_sha256"]),"digest formats")
        need(type(record["public_id"]) is str and len(record["public_id"])<=1024,"public ID syntax only")
        need(record["fit"] is None or type(record["fit"]) is int,"fit metadata type")
        need(record["split"] is None or type(record["split"]) is str,"split metadata type")
        need(record["domain"] in (None,"iid","ood"),"original optional domain")
        origin=record["origin"];need(type(origin) is dict,"origin object")
        kind=origin["kind"]
        if kind=="archive_member":
            need(set(origin)=={"archive","kind","original_member","path"},"archive origin schema")
            key=(origin["archive"],origin["path"])
            need(key in archive_members and origin["original_member"]==archive_members[key],
                 "original archive member whole-byte pin retained")
            seen_key=("archive",)+key
            need(record["cohort"]==origin["archive"]+"_archive","archive cohort")
            if origin["archive"]=="training":
                m=re.fullmatch(r"fit_(11|23|37|53|71)/data/(train|validation)_fit\1_\d{4}/public.json",origin["path"])
                need(m is not None and record["fit"]==int(m[1]) and record["split"]==m[2]
                     and record["domain"] is None,"original training path metadata")
            else:
                m=re.fullmatch(r"confirmation/(iid|ood)_fit(11|23|37|53|71)_\d{4}/public.json",origin["path"])
                need(m is not None and record["fit"]==int(m[2]) and record["split"]=="confirmation"
                     and record["domain"]==m[1],"original confirmation path metadata")
            source_id="archive:"+origin["archive"]
            counts["archive_origin_member_links"]+=1
        else:
            need(kind=="container_record","no unregistered origin kind")
            source_id=origin["source_id"]
            need(source_id in specs,"pinned original container")
            spec=specs[source_id];index=origin["record_index"]
            need(type(index) is int and 0<=index<spec["expected_count"],"original container row index")
            expected_keys={"kind","source_id","record_index"}
            if spec["format"]=="registry":
                expected_keys|={"registry_source","registry_schedule_sha256"}
                need(type(origin["registry_source"]) is str and
                     origin["registry_schedule_sha256"]==record["physical_signature_sha256"],"stored original registry hash link")
            else:
                need(record["fit"]==spec.get("fit"),"fixed container fit metadata")
                if spec["format"]=="wrapped_public_list":
                    need(record["split"]=="exposed_fresh" and record["domain"] in ("iid","ood"),
                         "original wrapped split metadata")
                else:
                    need(record["split"]==spec.get("split") and record["domain"]==spec.get("domain"),
                         "original fixed split/domain metadata")
            need(set(origin)==expected_keys and record["cohort"]==spec["cohort"],"original origin keys/cohort")
            seen_key=("container",source_id,index)
            counts["container_origin_row_links"]+=1
        need(seen_key not in seen_origins,"each pinned original occurrence source appears once")
        seen_origins.add(seen_key);source_counts[source_id]+=1;cohorts[record["cohort"]]+=1
        occurrences.append(record)
    need(dict(source_counts)==source_expected==proof["source_record_counts"],"complete source-ID/index coverage")
    need(dict(cohorts)==ip["expected_occurrences"]==proof["cohort_counts"],"complete source cohort counts")
    need(len(seen_origins)==4160 and counts["archive_origin_member_links"]==800
         and counts["container_origin_row_links"]==3360,"all4160 unique source occurrences")
    assigned=[None]*4160;groups={};signature_texts=set();previous=None;duplicate_groups=0
    rebuilt=[]
    for record in jsonl(raw["signatures"],3376,counts,check,"signature_rows_parsed"):
        need(type(record) is dict and set(record)==SIG_KEYS,"exact signature record schema")
        sig=record["signature"];digest=record["sha256"];indices=record["occurrences"]
        need(type(sig) is str and 0<len(sig.encode("utf-8"))<=8192 and hex64(digest),"bounded full signature string")
        need(previous is None or previous<sig,"strict original lexical signature order")
        previous=sig
        physical=parse(sig)
        need(type(physical) is dict and set(physical)==required,"complete physical key set")
        need(canonical(physical).decode("utf-8")==sig,"canonical physical JSON without numeric normalization")
        deadline=physical["deadline"]
        need(type(deadline) is int and 1<=deadline<=64 and type(physical["schema"]) is str,"original bounded physical metadata")
        need(all(type(physical[k]) is list and len(physical[k])==deadline
                 for k in ("duration","drive","reliability","read_price","read_delay")),"all original physical arrays retained")
        need(hashlib.sha256(sig.encode("utf-8")).hexdigest()==digest,"independent canonical physical SHA256")
        counts["canonical_physical_hashes_verified"]+=1
        need(sig not in signature_texts and digest not in groups,"no duplicate signature or digest collision")
        signature_texts.add(sig)
        need(type(indices) is list and 0<len(indices)<=4160 and
             all(type(i) is int and 0<=i<4160 for i in indices) and indices==sorted(set(indices)),
             "nonempty sorted unique occurrence group")
        need(type(record["occurrence_count"]) is int and record["occurrence_count"]==len(indices),
             "exact group multiplicity")
        duplicate_groups+=int(len(indices)>1)
        for i in indices:
            need(assigned[i] is None and occurrences[i]["physical_signature_sha256"]==digest,
                 "one-to-one occurrence partition and reverse hash association")
            assigned[i]=digest;counts["association_links_verified"]+=1
        groups[digest]=indices
        rebuilt.append({"signature_sha256":digest,"occurrences":indices,"occurrence_count":len(indices)})
    need(len(groups)==len(signature_texts)==3376 and all(x is not None for x in assigned)
         and counts["association_links_verified"]==4160,"complete deduplication and occurrence partition")
    hashes=parse(raw["hashes"])
    need(type(hashes) is list and len(hashes)==3376 and all(hex64(x) for x in hashes)
         and hashes==sorted(set(hashes))==sorted(groups),"complete sorted hash denylist equals full signature catalogue")
    need(canonical(hashes)+b"\n"==raw["hashes"],"original canonical whole denylist bytes")
    need(result["original_public_occurrences"]==proof["original_occurrences"]==len(occurrences)==4160
         and result["unique_physical_signatures"]==proof["unique_physical_signatures"]==len(groups)==3376
         and result["duplicate_occurrences"]==proof["duplicate_occurrences"]==4160-3376==784
         and proof["duplicate_signature_groups"]==duplicate_groups==464,"original reported counts independently recovered")
    check()
    cert={"schema":"independent-exposure-association-certificate-v1",
          "occurrence_hashes_in_original_ID_order":assigned,
          "signature_groups_in_original_signature_lexical_order":rebuilt,
          "source_counts":dict(source_counts),"cohort_counts":dict(cohorts),
          "unique_hashes_sorted":hashes,"input_pins":pins["summary"],
          "canonical_signature_semantics":"Python JSON roundtrip with exact int/float representation, all13 physical fields, no rounding or normalization.",
          "not_recomputed":"Full public_canonical_sha256 requires omitted id/packets/packet_sha256 and original public bytes; those fields are format/provenance checked only here."}
    report={"status":"PASS_INDEPENDENT_RETAINED_CATALOGUE_INTERNAL_RELATIONS",
            "original_occurrences":4160,"unique_physical_signatures":3376,"duplicate_occurrences":784,
            "duplicate_signature_groups":duplicate_groups,"source_counts":dict(source_counts),"cohort_counts":dict(cohorts),
            "full_sha256_verified_for_all_bound_inputs":True,"canonical_physical_hashes_verified":3376,
            "all_4160_associations_verified":True,"complete_dedup_hashlist_verified":True,
            "original_archive_member_pin_links_verified":800,
            "original_container_row_index_links_verified":3360,
            "original_source_union_scope_only":True,"arbitrary_external_history_coverage":False,
            "original_full_public_payloads_independently_reparsed":False,
            "public_canonical_hashes_independently_recomputed":False,
            "original_91_objects_read_or_downloaded":0,"new_schedule_signature_calls_from_original_public":0,
            "new_model_DP_or_seed":0,"producer_module_imports":0,
            "same_numeric_value_different_original_int_float_tokens_not_collapsed":True,
            "counts":dict(counts)}
    return report,cert

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--request",required=True,type=Path)
    ap.add_argument("--bytes",required=True,type=int);ap.add_argument("--sha256",required=True);a=ap.parse_args()
    rb=read(a.request,{"bytes":a.bytes,"sha256":a.sha256},1024**2);req=parse(rb)
    need(req["schema"]=="independent-exposure-catalogue-request-v1" and Path(req["root"])==ROOT,"unique exact request")
    need(list(sys.version_info[:3])==[3,12,16] and Path(sys.executable).resolve()==Path(req["python"]["path"]).resolve(),"fixed existing Python")
    read(req["python"]["path"],req["python"],64*1024**2)
    need(0 in os.sched_getaffinity(0),"CPU0 available");os.sched_setaffinity(0,{0});os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_FSIZE,(4*1024**2,)*2)
    def expired(*_):raise TimeoutError("independent catalogue alarm25")
    signal.signal(signal.SIGALRM,expired);signal.alarm(25)
    start=time.monotonic();cpu=time.process_time()
    here=Path(__file__).resolve().parent
    need(here==ROOT/"source_v1" and set(req["source_files"])=={"audit_catalogue.py","INPUT_PINS.json","PROTOCOL_FROZEN.json"}
         and {p.name for p in here.iterdir()}==set(req["source_files"]),"sealed exact source set")
    for name,pin in req["source_files"].items():read(here/name,pin,1024**2)
    pins=parse((here/"INPUT_PINS.json").read_bytes())
    out=Path(req["out"]);need(out==ROOT/"attempt_v1","fixed independent attempt")
    fs=os.statvfs(ROOT);need(fs.f_bavail*fs.f_frsize>=16*1024**2,"16MiB independent audit reserve")
    out.mkdir(mode=0o700,exist_ok=False,parents=False);syncdir(ROOT)
    counts={"bound_input_reads":0,"bound_input_bytes":0,"occurrence_rows_parsed":0,"signature_rows_parsed":0,
            "archive_origin_member_links":0,"container_origin_row_links":0,"canonical_physical_hashes_verified":0,
            "association_links_verified":0,"original_public_payload_reads":0,"HTTP_calls":0,
            "models":0,"DP":0,"solver":0,"new_worlds":0,"new_seeds":0}
    def check():need(time.monotonic()-start<=20,"20 second independent audit work limit")
    save(out,"STARTED.json",{"request":identity(rb),"pid":os.getpid(),"source_files":req["source_files"],"scope":"retained catalogue internal proof, no original world regeneration"})
    try:
        raw={};data={};inputs={}
        for role,pin in pins["roles"].items():
            check();b=read(pin["path"],pin);raw[role]=b
            counts["bound_input_reads"]+=1;counts["bound_input_bytes"]+=len(b)
            if role not in ("occurrences","signatures","hashes"):data[role]=parse(b)
            inputs[role]={"path":pin["path"],**identity(b)}
        need(counts["bound_input_reads"]==pins["summary"]["roles"]
             and counts["bound_input_bytes"]==pins["summary"]["bytes"],"complete bound original input coverage")
        save(out,"INPUT_AUDIT.json",inputs)
        report,cert=audit(data,raw,pins,counts,check)
        cp=save(out,"private/ASSOCIATION_CERTIFICATE.json",cert)
        check();report.update(request=identity(rb),input_pins=identity((here/"INPUT_PINS.json").read_bytes()),
            association_certificate=cp,wall_seconds=time.monotonic()-start,CPU_seconds=time.process_time()-cpu)
        rp=save(out,"RESULTS.json",report)
        save(out,"COMPLETE.json",{"status":report["status"],"results":rp,"association_certificate":cp,"counts":counts})
        print(json.dumps({"status":report["status"],"results":rp,"certificate":cp}),flush=True)
    except BaseException as exc:
        try:save(out,"FAILURE.json",{"status":"FAILED_OR_UNRESOLVED_CATALOGUE_AUDIT","error":type(exc).__name__,"message":str(exc),
                  "traceback":traceback.format_exc(),"counts":counts,"no_retry":True})
        except BaseException:pass
        raise
    finally:signal.alarm(0)

if __name__=="__main__":main()
