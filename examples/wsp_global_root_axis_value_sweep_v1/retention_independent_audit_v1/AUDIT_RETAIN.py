# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""UNEXECUTED original-byte retention / independent recorded-region audit.
Stdlib only; no producer imports, DP, forward, risk scan, solver or native.
"""
from __future__ import annotations
import argparse, gzip, hashlib, io, json, math, os, resource, signal, stat, struct, sys, time, zipfile
from pathlib import Path
from bisect import bisect_right
from fractions import Fraction as F

TASK="/home/qian-qi/wsp_global_axis_root_value_20261215_5177_v1"
RUN=TASK+"/value_sweep_attempt_v1"
EVIDENCE=RUN+"/evidence"
SOURCE=TASK+"/source_v1"
REQUEST_PIN={"bytes":11592,"sha256":"c649cc7a35bd3a3351e2e16ecd00530a76a374c27d76721ed9ac4912b100f49e"}
MANIFEST_PIN={"bytes":8760,"sha256":"5b025104da7ff37ac87040b26acc5758b4297ff3d86891bf436bcdbaaa34489b"}
COMPLETE_PIN={"bytes":1518,"sha256":"fa02b98d8dffcf7e567afaeb1da372e6629450f62e1e13331c37d8e8e604f3c6"}
RESULT_PIN={"bytes":143768,"sha256":"f2a89bc9b09ccbe5c79e92175ec81bd8c2cc229d371ce87a29fa14ed672de3f7"}
SEAL_PIN={"bytes":3066,"sha256":"ab4e4909daa61cbbb185f35c77e2c2f45f7a76df361e74f98fe4d093e8a9aaf2"}
INPUT_PINS_PIN={"bytes":12135,"sha256":"a186bdd3e4be270985530012ca654f25d555d37ebef02140aa90b1b0176fd47b"}
PROTOCOL_PIN={"bytes":5714,"sha256":"735f58ea3b2b0852cc5cfe180f0e2c15be4ade6e1c244266dad1c874d676a801"}
PYTHON={"path":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12",
"bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
ROOTS=tuple(w+"/"+law for w in WORLDS for law in LAWS)
GROUPS=("iid/learned","iid/independent","ood/learned","ood/independent")
LIMITS={"retain":(268435456,15,25,16777216),"audit":(536870912,45,70,4194304)}
COST={"model":0,"forward":0,"native":0,"solver":0,"gradient":0,"new_DP":0,"risk_DP":0,
"new_graph":0,"checkpoint_decode":0,"parameter_writes":0,"read_operations":0,
"input_bytes":0,"gzip_logical_bytes":0}
START=DEADLINE=None

def need(ok,message):
    if not ok:raise ValueError(message)
def check():need(time.monotonic()<=DEADLINE,"retention/audit acceptance deadline")
def identity(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def pairs(items):
    result={}
    for k,v in items:
        need(k not in result,"duplicate JSON key");result[k]=v
    return result
def parse(raw):
    def bad(x):raise ValueError("nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def canonical(x):
    return (json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n").encode()
def version(s):return ":".join(map(str,(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)))
def relative(name):
    p=Path(name)
    need(type(name)is str and name and not p.is_absolute() and str(p)==name
         and all(x not in ("",".","..") for x in p.parts),"canonical relative name")
    return p
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def read_exact(path,pin,cap=16777216,expected_version=None):
    check();p=Path(path)
    need(p.is_absolute() and p.resolve(strict=True)==p,"fixed real absolute input")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);COST["read_operations"]+=1
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin["bytes"]<=cap,
             "regular exact bounded input")
        if expected_version is not None:need(version(a)==expected_version,"observed original version")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(cap+1)
        COST["input_bytes"]+=len(raw)
        need(COST["input_bytes"]<=50331648,"48MiB aggregate raw read cap")
        need(version(a)==version(os.fstat(fd))==version(p.lstat()),"stable original read")
    finally:os.close(fd)
    need(identity(raw)==pin,"original bytes/SHA")
    return raw,{"path":str(p),**pin,"version":version(a)}
def gunzip(raw,cap):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:result=f.read(cap+1)
    need(len(result)<=cap,"bounded logical gzip")
    COST["gzip_logical_bytes"]+=len(result)
    need(COST["gzip_logical_bytes"]<=67108864,"64MiB logical gzip cap")
    return result

class Output:
    def __init__(self,path,cap):
        self.path=Path(path)
        need(self.path.is_absolute() and self.path.parent.resolve(strict=True)==self.path.parent,"owned parent")
        self.path.mkdir(mode=0o700,exist_ok=False);syncdir(self.path.parent);syncdir(self.path)
        self.cap=cap;self.total=0;self.files={}
    def save(self,name,raw):
        relative(name)
        need("/" not in name and len(raw)+self.total<=self.cap,"bounded flat output")
        with (self.path/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        syncdir(self.path);self.total+=len(raw);self.files[name]=identity(raw)
        return self.files[name]

class Originals:
    def __init__(self,spec):
        records=spec["records"];need(type(records)is list and len(records)==178,"fixed178 originals")
        self.records={};self.cache={};self.observed={};names=set();paths=set()
        for rec in records:
            key,name=rec["key"],rec["archive_name"]
            need(key not in self.records and name not in names and rec["path"] not in paths,"unique original")
            relative(name)
            need(set(rec["pin"])=={"bytes","sha256"} and type(rec["pin"]["bytes"])is int
                 and 0<=rec["pin"]["bytes"]<=16777216 and rec["visibility"] in ("public","private"),
                 "original record schema")
            names.add(name);paths.add(rec["path"]);self.records[key]=rec
        need(sum(r["pin"]["bytes"] for r in records)==4718494,"fixed original bytes")
        need(sum(r["visibility"]=="public" for r in records)==65,"public65")
        need(sum(r["visibility"]=="private" for r in records)==113,"private113")
    def get(self,key):
        if key not in self.cache:
            r=self.records[key]
            b,o=read_exact(r["path"],r["pin"],expected_version=r.get("version"))
            self.cache[key]=b;self.observed[key]=o
        return self.cache[key]
    def obj(self,key):return parse(self.get(key))
    def gz(self,key,cap):return parse(gunzip(self.get(key),cap))

def exact_tree(root,expected):
    root=Path(root);need(root.resolve(strict=True)==root and root.is_dir(),"original tree root")
    seen=set();allowed={""}
    for name in expected:
        p=Path(name).parent
        while str(p)!=".":allowed.add(str(p));p=p.parent
    for here,dirs,files in os.walk(root,followlinks=False):
        rel=str(Path(here).relative_to(root))
        need(rel=="." or rel in allowed,"no unknown original subdirectory")
        for name in dirs:need(not (Path(here)/name).is_symlink(),"no directory link")
        for name in files:
            p=Path(here)/name;need(not p.is_symlink(),"no file link")
            seen.add(str(p.relative_to(root)))
    need(seen==set(expected),"exact complete original tree")

def controls(spec,o):
    need(spec["schema"]=="axis-sweep-completed-originals-audit-binding-v1"
         and spec["scientific_job"]=={"host":"rog","job_id":"1a27abc5651-10ced-1e172"},"original owner")
    hsraw=spec["authoritative_H_status_original"].encode()
    need(identity(hsraw)==spec["authoritative_H_status_pin"],"retained H status")
    hs=parse(hsraw)
    need(hs["job_id"]=="1a27abc5651-10ced-1e172" and hs["state"]=="succeeded" and hs["exit_code"]==0
         and hs["output_complete"]is True and hs["output_durable"]is True
         and hs["terminal_publication_confirmed"]is True and hs["automatic_retry"]is False,"original terminal")
    raw=o.get("request");need(identity(raw)==REQUEST_PIN,"original request anchor");r=parse(raw)
    need(r["stage"]=="SWEEP" and r["run_root"]==RUN and r["evidence_directory"]==EVIDENCE
         and r["source_directory"]==SOURCE and r["source_seal"]==SEAL_PIN
         and r["protocol"]==PROTOCOL_PIN and r["python"]==PYTHON and r["cpu_affinity"]==[0],
         "original source/path/runtime request")
    mr,cr=o.get("evidence/MANIFEST.json"),o.get("evidence/COMPLETE.json")
    need(identity(mr)==MANIFEST_PIN and identity(cr)==COMPLETE_PIN,"original manifest/complete")
    m,c=parse(mr),parse(cr)
    need(c["status"]=="COMPLETE_REFERENCE_PRIMARY_AXIS_UNION_OPTIMUM"
         and c["manifest"]==MANIFEST_PIN and c["results"]==RESULT_PIN
         and m["files"]["RESULTS.json"]==RESULT_PIN and len(m["files"])==72
         and sum(p["bytes"] for p in m["files"].values())==m["stored_bytes"]==1581673,"complete chain")
    owners=("OWNER_INTENT.json","CHILD_STARTED.json","OWNER_RESULT.json","science.stdout","science.stderr")
    runkeys={"evidence/"+n for n in m["files"]}|{"evidence/MANIFEST.json","evidence/COMPLETE.json"}|{"owner/"+n for n in owners}
    need({k for k in o.records if k.startswith(("evidence/","owner/"))}==runkeys,"all79 execution originals")
    for name,pin in m["files"].items():
        rec=o.records["evidence/"+name]
        need(rec["pin"]==pin and rec["path"]==EVIDENCE+"/"+name
             and rec["visibility"]==("private" if name.startswith("private/") else "public"),"member binding")
    for name,pin in (("MANIFEST.json",MANIFEST_PIN),("COMPLETE.json",COMPLETE_PIN)):
        rec=o.records["evidence/"+name]
        need(rec["pin"]==pin and rec["path"]==EVIDENCE+"/"+name and rec["visibility"]=="public","control path")
    for name in owners:
        need(o.records["owner/"+name]["path"]==RUN+"/"+name
             and o.records["owner/"+name]["visibility"]=="public","owner path")
    owner=o.obj("owner/OWNER_RESULT.json");child=o.obj("owner/CHILD_STARTED.json");intent=o.obj("owner/OWNER_INTENT.json")
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["exit_code"]==0 and owner["reaped"]is True
         and owner["child_started"]is True and owner["error"]is None and owner["stage"]=="SWEEP"
         and owner["request"]==REQUEST_PIN and owner["child_evidence_directory"]==EVIDENCE
         and owner["child_pid"]==child["identity"]["pid"] and intent["request"]==REQUEST_PIN
         and intent["maximum_children"]==1 and intent["no_retry"]is True,"original child reaped")
    sr=o.get("source/SOURCE_SEAL.json");need(identity(sr)==SEAL_PIN,"source seal");seal=parse(sr)
    need(len(seal["files"])==21,"source21 plusseal")
    for name,pin in {**seal["files"],"SOURCE_SEAL.json":SEAL_PIN}.items():
        rec=o.records["source/"+name]
        need(rec["pin"]==pin and rec["path"]==SOURCE+"/"+name and rec["visibility"]=="public","source binding")
        o.get("source/"+name)
    need({k for k in o.records if k.startswith("source/")}==
         {"source/"+n for n in seal["files"]}|{"source/SOURCE_SEAL.json"},"all22 source files")
    pr=o.get("source/INPUT_PINS.json");need(identity(pr)==INPUT_PINS_PIN,"input pins");pins=parse(pr)
    need(set(pins["roles"])==set(r["original_paths"]) and len(pins["roles"])==76
         and sum(p["bytes"] for p in pins["roles"].values())==2995880,"all76 roles")
    need({k for k in o.records if k.startswith("input/")}=={"input/"+k for k in pins["roles"]},"exact roles")
    for key,pin in pins["roles"].items():
        rec=o.records["input/"+key]
        need(rec["path"]==r["original_paths"][key] and rec["pin"]==pin and rec["visibility"]=="private",
             "role identity/private scope")
    need(o.records["request"]["path"]==TASK+"/SWEEP_REQUEST.json"
         and o.records["request"]["visibility"]=="public","original request path")
    counts=c["counts"]
    need(counts["global_policy_regions"]==2938 and counts["retained_endpoint_root_substitutions"]==768
         and counts["incremental_value_rows"]==35188 and counts["incremental_edge_products"]==44474,
         "original actual counts")
    for k in ("model_forward","native_calls","new_baseline_DP_passes","full_candidate_DP_passes",
              "risk_distribution_DP_passes","solver_calls","training_steps","new_checkpoint_writes"):
        need(counts[k]==0,"original zero-work declaration")
    exact_tree(RUN,{k if k.startswith("evidence/") else k.removeprefix("owner/") for k in runkeys})
    exact_tree(SOURCE,set(seal["files"])|{"SOURCE_SEAL.json"})
    return r,m,c,pins

def retain(o,out):
    for key in sorted(o.records):check();o.get(key)
    archives={}
    for visibility,name in (("public","PUBLIC_ORIGINALS.zip"),("private","PRIVATE_ORIGINALS.zip")):
        chosen=sorted((r["archive_name"],k) for k,r in o.records.items() if r["visibility"]==visibility)
        path=out.path/name
        with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_STORED,allowZip64=False) as z:
            for member,key in chosen:
                check();info=zipfile.ZipInfo(member,date_time=(1980,1,1,0,0,0))
                info.create_system=3;info.external_attr=0o100600<<16;info.compress_type=zipfile.ZIP_STORED
                z.writestr(info,o.get(key))
        with path.open("rb") as f:os.fsync(f.fileno());raw=f.read(8388609)
        need(len(raw)<=8388608 and out.total+len(raw)<=out.cap,"archive8MiB,total16MiB")
        out.total+=len(raw);out.files[name]=identity(raw);syncdir(out.path)
        verified=[]
        with zipfile.ZipFile(io.BytesIO(raw),"r") as z:
            need(z.namelist()==[n for n,_ in chosen],"complete ordered ZIP member list")
            for member,key in chosen:
                info=z.getinfo(member)
                need(not info.is_dir() and not info.flag_bits&1
                     and info.file_size==o.records[key]["pin"]["bytes"],"regular original member")
                b=z.read(member)
                need(identity(b)==o.records[key]["pin"],"original CRC/SHA member")
                verified.append({"name":member,"key":key,**identity(b)})
        archives[visibility]={"archive":name,**identity(raw),"original_members":len(chosen),
                             "original_bytes":sum(x["bytes"] for x in verified),"members":verified}
    need(len(o.cache)==178 and sum(map(len,o.cache.values()))==4718494,"all178 original bytes")
    return {"status":"COMPLETE_ORIGINAL_BYTE_RETENTION","archives":archives,"input_versions":o.observed,
            "scientific_results_recomputed":False,"original_gzip_payloads_not_decoded":True,
            "no_scientific_claim_advanced":True}

SIGN=1<<63
FINITE_MAX=0x7fefffffffffffff
GRID_SIZE=2*(FINITE_MAX+1)

def rational(text):
    need(type(text)is str and len(text)<=20000,"bounded exact fraction text")
    q=F(text);need(str(q)==text,"canonical exact fraction")
    return q
def uint_word(text):
    need(type(text)is str and len(text)==16 and text==text.lower(),"canonical16 hex word")
    bits=int(text,16);need(f"{bits:016x}"==text and ((bits>>52)&2047)!=2047,"finite word")
    return bits
def value(bits):
    need(type(bits)is int and 0<=bits<1<<64 and ((bits>>52)&2047)!=2047,"finite uint64")
    x=struct.unpack("<d",struct.pack("<Q",bits))[0]
    need(math.isfinite(x),"finite binary64")
    return F.from_float(x)
def ordinal(bits):
    value(bits)
    return FINITE_MAX-(bits&(SIGN-1)) if bits&SIGN else FINITE_MAX+1+bits
def from_ordinal(k):
    need(type(k)is int and 0<=k<GRID_SIZE,"finite exact ordinal")
    return SIGN|(FINITE_MAX-k) if k<=FINITE_MAX else k-FINITE_MAX-1
def domain_check(d,parent):
    need(type(d)is dict,"domain object")
    lo,hi,pk=d["lower_rank"],d["upper_rank"],ordinal(parent)
    need(type(lo)is int and type(hi)is int and 0<=lo<=pk<=hi<GRID_SIZE,"closed finite rank interval")
    p=value(parent);low,high=value(from_ordinal(lo)),value(from_ordinal(hi));radius=F(1,16)
    need(p-radius<=low<=high<=p+radius,"domain endpoint containment")
    if lo:need(value(from_ordinal(lo-1))<p-radius,"no excluded legal lower word")
    if hi+1<GRID_SIZE:need(value(from_ordinal(hi+1))>p+radius,"no excluded legal upper word")
    expected={"parent_word_hex":f"{parent:016x}","parent_rank":pk,"radius_exact":"1/16",
              "lower_rank":lo,"upper_rank":hi,"lower_word_hex":f"{from_ordinal(lo):016x}",
              "upper_word_hex":f"{from_ordinal(hi):016x}","lower_value_exact":str(low),
              "upper_value_exact":str(high),"finite_word_count":hi-lo+1,
              "includes_negative_zero":lo<=ordinal(SIGN)<=hi,"includes_positive_zero":lo<=ordinal(0)<=hi}
    need(d==expected,"complete exact closed-box domain")
    COST["domains_checked"]=COST.get("domains_checked",0)+1
    return lo,hi,pk
def ordered_keys(keys,lo,hi):
    need(type(keys)is list and all(type(k)is int and lo<k<=hi for k in keys)
         and keys==sorted(set(keys)),"strict interior exact event ranks")
def group(root):
    w,law=root.split("/")
    return w[:3]+"/"+law
def aggregate(roots):
    need(set(roots)==set(ROOTS),"complete64 roots")
    sums={g:F(0) for g in GROUPS}
    for key in ROOTS:sums[group(key)]+=roots[key]
    return {"equal64_mean_exact":str(sum(sums.values(),F(0))/64),
            "group_means_exact":{g:str(sums[g]/16) for g in GROUPS}}
def selection_key(p):
    return (-rational(p["equal64_mean_exact"]),abs(rational(p["actual_delta_exact"])),
            p["axis_action"],p["representative_rank"])

def retained_authorities(o,request,pins):
    ac,am,ar,ap,ao=(o.obj("input/"+n) for n in
                    ("stage_a_complete","stage_a_manifest","stage_a_results","stage_a_pool","stage_a_owner"))
    cc,cm,cr,co=(o.obj("input/"+n) for n in ("cost_complete","cost_manifest","cost_results","cost_owner"))
    roles=pins["roles"]
    need(ac["status"]==ar["status"]=="COMPLETE_FIXED_POOL_REFERENCE"
         and ac["manifest"]==roles["stage_a_manifest"] and ac["results"]==roles["stage_a_results"]
         and am["files"]["RESULTS.json"]==roles["stage_a_results"]
         and am["files"]["private/POOL.json"]==roles["stage_a_pool"],"original A chain")
    need(ao["status"]=="CHILD_SUCCEEDED" and ao["exit_code"]==0 and ao["reaped"]is True
         and ao["stage"]=="A" and ao["child_evidence_directory"]==request["stage_a_evidence_directory"],
         "original A owner")
    need(ar["source_seal"]==pins["authority"]["stage_a_source_seal"]
         and ar["reference_baseline_action_disagreements"]==0
         and ac["counts"]["baseline_residual_rows"]==30132
         and ac["counts"]["new_baseline_value_DP"]==0,"original A authority scope")
    need(cc["status"]==cr["status"]=="COMPLETE_EVENT_COST_ONLY_NO_VALUE_SWEEP"
         and cc["manifest"]==roles["cost_manifest"] and cc["results"]==roles["cost_results"]
         and cm["files"]["RESULTS.json"]==roles["cost_results"],"original cost chain")
    need(co["status"]=="CHILD_SUCCEEDED" and co["exit_code"]==0 and co["reaped"]is True
         and co["stage"]=="AUDIT" and co["child_evidence_directory"]==request["cost_evidence_directory"]
         and co["request"]==pins["authority"]["cost_request"]
         and cr["source_seal"]==pins["authority"]["cost_source_seal"],"original cost owner")
    need(type(ap)is list and len(ap)==12 and [x["ordinal"] for x in ap]==list(range(12)),"original12 points")
    parent={}
    for p in ap:
        axis=p["axis_action"];need(type(axis)is int and axis in (1,2,3),"pool axis")
        bits=uint_word(p["original_word_hex"])
        need(axis not in parent or parent[axis]==bits,"same original bias word")
        parent[axis]=bits
    need(set(parent)=={1,2,3},"three parent bias words")
    base={key:rational(text) for key,text in ar["baseline_roots_exact"].items()}
    need(set(base)==set(ROOTS),"original A64")
    for world in WORLDS:
        need(am["files"]["private/prepared/"+world+".json.gz"]==roles[world+"/prepared"]
             and cm["files"]["private/events/"+world+".json.gz"]==roles[world+"/events"],
             "original prepared/event metadata identities without decoding")
    return ar,ap,cr,cm,parent,base

def audit(o,request,manifest,complete,pins):
    result=o.obj("evidence/RESULTS.json")
    need(identity(o.get("evidence/RESULTS.json"))==RESULT_PIN
         and result["status"]==complete["status"] and result["counts"]==complete["counts"]
         and result["source_seal"]==SEAL_PIN and result["protocol"]==PROTOCOL_PIN,"original sweep result")
    need(result["reference_optimum_established"]is True and result["actual_model_forwards"]==0
         and result["risk_distribution_evaluations"]==0 and result["checkpoint_encodings"]==0,
         "reference-only result scope")
    ar,pool,cr,cm,parents,baseline=retained_authorities(o,request,pins)
    base_summary=aggregate(baseline)
    need(result["baseline"]==base_summary,"baseline exact64/group means")
    base_mean=rational(base_summary["equal64_mean_exact"])
    axis_originals={}
    local={}
    domains={}
    global_keys={}
    for axis in (1,2,3):
        a=str(axis)
        g=o.gz("evidence/private/global_axis_"+a+"_regions.json.gz",16777216)
        need(type(g)is dict and set(g)=={"axis_action","domain","regions","best",
             "maximizing_region_count","top2_positive_regions"} and g["axis_action"]==axis,"axis report schema")
        lo,hi,pk=domain_check(g["domain"],parents[axis])
        need(g["domain"]==cr["axis_reports"][a]["domain"],"original cost domain binding")
        ks=o.gz("input/axis_"+a+"/keys",1048576);ordered_keys(ks,lo,hi)
        need(cm["files"]["private/global_axis_"+a+"_keys.json.gz"]==pins["roles"]["axis_"+a+"/keys"]
             and len(ks)==cr["axis_reports"][a]["global_group_count"],"original global event key authority")
        global_keys[axis]=ks;domains[axis]=(lo,hi,pk);axis_originals[axis]=g
    for w in WORLDS:
        check()
        d=o.gz("evidence/private/local_roots/"+w+".json.gz",2097152)
        need(set(d)=={"world","original_prepared","original_events","trajectories"} and d["world"]==w
             and d["original_prepared"]==pins["roles"][w+"/prepared"]
             and d["original_events"]==pins["roles"][w+"/events"]
             and set(d["trajectories"])=={"1","2","3"},"local root provenance")
        for axis in (1,2,3):
            rows=d["trajectories"][str(axis)];lo,hi,pk=domains[axis]
            need(set(rows)==set(LAWS) and rows["learned"]["ranks"]==rows["independent"]["ranks"],
                 "law-independent local policy thresholds")
            for law in LAWS:
                t=rows[law]
                need(set(t)=={"ranks","root_values_exact","parent_local_region","original_root_exact"},
                     "recorded local trajectory fields")
                keys=t["ranks"];ordered_keys(keys,lo,hi)
                values=[rational(s) for s in t["root_values_exact"]]
                need(len(values)==len(keys)+1,"one root per local word region")
                j=bisect_right(keys,pk)
                need(type(t["parent_local_region"])is int and t["parent_local_region"]==j
                     and rational(t["original_root_exact"])==values[j]==baseline[w+"/"+law],
                     "parent-on-event uses post-event region and original A")
                local[(w,axis,law)]=(keys,values)
                COST["local_root_rationals"]=COST.get("local_root_rationals",0)+len(values)
                COST["local_parent_checks"]=COST.get("local_parent_checks",0)+1
    need(COST["local_root_rationals"]==6062 and COST["local_parent_checks"]==192,"all192 local trajectories")
    axis_summaries={};all_positive=[];axis_best=[]
    COST["regions_checked"]=0;COST["root_fraction_substitutions"]=0;COST["parent_region_checks"]=0
    COST["exact_group_mean_checks"]=0
    for axis in (1,2,3):
        check();g=axis_originals[axis];lo,hi,pk=domains[axis];keys=global_keys[axis]
        union=sorted({k for w in WORLDS for k in local[(w,axis,"learned")][0]})
        need(union==keys,"global event union complete; no omission or invented boundary")
        need(len(g["regions"])==len(keys)+1==[1750,858,330][axis-1]
             ==cr["axis_reports"][str(axis)]["reference_policy_regions"],"frozen full region count")
        left=lo;candidates=[];previous=None
        for ordinal_index,(right_open,stored) in enumerate(zip(keys+[hi+1],g["regions"],strict=True)):
            if ordinal_index%8==0:check()
            right=right_open-1
            need(left<=right and (previous is None or left==previous+1),"continuous rank coverage")
            rep=min(max(pk,left),right);bits=from_ordinal(rep);delta=value(bits)-value(parents[axis])
            roots={}
            for world in WORLDS:
                for law in LAWS:
                    lk,lv=local[(world,axis,law)]
                    j=bisect_right(lk,left)
                    need(j==bisect_right(lk,right),"no hidden local event inside a global region")
                    roots[world+"/"+law]=lv[j]
            summary=aggregate(roots);mean=rational(summary["equal64_mean_exact"])
            row={"axis_action":axis,"region_ordinal":ordinal_index,"lower_rank":left,"upper_rank":right,
                 "finite_word_count":right-left+1,"representative_rank":rep,
                 "original_word_hex":f"{parents[axis]:016x}","proposed_word_hex":f"{bits:016x}",
                 "actual_delta_exact":str(delta),"equal64_mean_exact":str(mean),
                 "equal64_delta_from_A_exact":str(mean-base_mean),
                 "group_means_exact":summary["group_means_exact"]}
            need(stored==row,"independent word/region64-mean/4-group comparison")
            candidate={**row,"root_values_exact":{k:str(roots[k]) for k in ROOTS}}
            candidates.append(candidate)
            if mean>base_mean:all_positive.append(candidate)
            if left<=pk<=right:
                need(roots==baseline,"entire64 parent region original equality")
                COST["parent_region_checks"]+=1
            COST["regions_checked"]+=1;COST["root_fraction_substitutions"]+=64
            COST["exact_group_mean_checks"]+=4
            previous=right;left=right_open
        need(previous==hi and left==hi+1,"whole closed domain endpoints")
        need(sum(p["finite_word_count"] for p in candidates)==g["domain"]["finite_word_count"],
             "every finite word covered once")
        best=min(candidates,key=selection_key)
        maximum=rational(best["equal64_mean_exact"])
        maximizing=sum(rational(p["equal64_mean_exact"])==maximum for p in candidates)
        positive=sorted((p for p in candidates if rational(p["equal64_mean_exact"])>base_mean),
                        key=selection_key)
        need(g["best"]==best and g["maximizing_region_count"]==maximizing
             and g["top2_positive_regions"]==positive[:2],"independent axis optimum and nearest-parent representative order")
        public={k:v for k,v in g.items() if k!="regions"}
        need(result["axis_reports"][str(axis)]==public,"public/private axis report agreement")
        axis_best.append(best)
        axis_summaries[str(axis)]={"domain":g["domain"],"regions":len(candidates),
            "maximum_equal64_mean_exact":str(maximum),"maximizing_regions":maximizing,
            "best_representative":best,"positive_regions":len(positive)}
    need(COST["regions_checked"]==2938 and COST["root_fraction_substitutions"]==188032
         and COST["exact_group_mean_checks"]==11752 and COST["parent_region_checks"]==3,
         "complete fixed aggregation budget")
    # Independently sort ALL positive region representatives, not producer top2-per-axis output.
    all_positive.sort(key=selection_key)
    expected=[];seen=set();parent_tuple=tuple(parents[a] for a in (1,2,3))
    for p in all_positive:
        words=list(parent_tuple);words[p["axis_action"]-1]=uint_word(p["proposed_word_hex"])
        key=tuple(words)
        if key in seen:continue
        seen.add(key)
        need(key!=parent_tuple,"strict positive representative is not baseline")
        expected.append({**p,"proposal_ordinal":len(expected),
             "bias_word_tuple_hex":[f"{x:016x}" for x in words],"baseline_no_change":False,
             "checkpoint_encoded":False,"actual_NumPy_verified":False,"risk_verified":False})
        if len(expected)==2:break
    selected=o.obj("evidence/private/SELECTED_POINTS.json")
    need(selected==result["selected_proposals"]==expected,"all-region tuple-exact atmost2 selection")
    need(result["no_positive_reference_point"]==(not expected),"positive flag")
    best=min(axis_best,key=selection_key)
    need(result["best_reference_point"]==best and result["maximum_equal64_mean_exact"]==best["equal64_mean_exact"],
         "three-axis union maximum")
    need(len(expected)<=2 and complete["counts"]["selected_reference_action_rows"]==15066*len(expected),
         "original reference label count, not Actor evidence")
    old_checks=[]
    COST["old12_root_checks"]=0
    for p in pool:
        axis=p["axis_action"];k=ordinal(uint_word(p["proposed_word_hex"]))
        lo,hi,_=domains[axis];need(lo<=k<=hi,"old12 point inside frozen domain")
        original=ar["pool_reports"][str(p["ordinal"])]["root_values_exact"]
        need(set(original)==set(ROOTS),"old12 original64 vector")
        roots={}
        for world in WORLDS:
            for law in LAWS:
                keys,values=local[(world,axis,law)]
                root=world+"/"+law;roots[root]=values[bisect_right(keys,k)]
                need(roots[root]==rational(original[root]),"old12 exact root consistency")
                COST["old12_root_checks"]+=1
        old_checks.append({"ordinal":p["ordinal"],"axis_action":axis,
                           "proposed_word_hex":p["proposed_word_hex"],**aggregate(roots)})
    need(COST["old12_root_checks"]==768,"all768 legacy root checks")
    return {"status":"PASS_RECORDED_REGION_AGGREGATION_AND_SELECTION",
       "original_scientific_job":{"host":"rog","job_id":"1a27abc5651-10ced-1e172"},
       "baseline":base_summary,"axes":axis_summaries,"union_best":best,
       "maximum_equal64_mean_exact":best["equal64_mean_exact"],
       "gain_over_A_exact":str(rational(best["equal64_mean_exact"])-base_mean),
       "selected":expected,"old12":old_checks,"input_versions":o.observed,
       "independence":"No producer import; independent Python-int word/rank and Fraction aggregation of retained roots",
       "selection_scope":"Frozen clamp representative per region, then ordering; not global minimum word-rank among all signed-zero numerical ties",
       "trusted_authorities_not_recomputed":["original Stage A/reference Bellman proof","original event/first-index threshold proof",
                                            "original local incremental value trajectories"],
       "new_DP":0,"new_model":0,"new_native":0,"new_risk":0,"new_parameter_or_candidate_scientific_scan":0,
       "not_established":["actual Actor equivalence","risk acceptance","joint three-bias optimum",
                          "fresh holdout gain","production adoption"]}

def main():
    global START,DEADLINE
    parser=argparse.ArgumentParser()
    parser.add_argument("--mode",choices=tuple(LIMITS),required=True)
    parser.add_argument("--spec-sha256",required=True)
    parser.add_argument("--spec-bytes",type=int,required=True)
    args=parser.parse_args()
    mem,cpu,alarm,cap=LIMITS[args.mode]
    resource.setrlimit(resource.RLIMIT_AS,(mem,mem))
    resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu))
    resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def expired(*_):raise TimeoutError("bounded original retention/audit alarm")
    signal.signal(signal.SIGALRM,expired);signal.alarm(alarm)
    START=time.monotonic();DEADLINE=START+(20 if args.mode=="retain" else 60)
    need(sys.version_info[:3]==(3,12,16),"pinned CPython3.12.16")
    need(0 in os.sched_getaffinity(0),"original CPU0 available")
    os.sched_setaffinity(0,{0});os.umask(0o077)
    sys.set_int_max_str_digits(20000)
    for name in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS"):
        os.environ[name]="1"
    need(0<args.spec_bytes<=262144,"bounded frozen spec")
    raw=sys.stdin.buffer.read(args.spec_bytes+1)
    need(identity(raw)=={"bytes":args.spec_bytes,"sha256":args.spec_sha256},"frozen stdin bytes")
    spec=parse(raw)
    original_argv=sys.orig_argv
    need(original_argv.count("-c")==1,"one exact Python source argument")
    source_text=original_argv[original_argv.index("-c")+1]
    need(identity(source_text.encode())==spec["program"],"actual -c source exact SHA")
    need(Path(sys.executable).resolve()==Path(PYTHON["path"]).resolve(),"bound original interpreter")
    py,_=read_exact(PYTHON["path"],{k:PYTHON[k] for k in ("bytes","sha256")},67108864)
    del py
    need(spec["outputs"]=={"retain":TASK+"/retention_originals_v1",
                           "audit":TASK+"/independent_region_audit_v1"},"owned create-only destinations")
    o=Originals(spec)
    out=None
    try:
        request,manifest,complete,pins=controls(spec,o)
        vfs=os.statvfs(TASK)
        need(vfs.f_bavail*vfs.f_frsize>=67108864,"64MiB free before new metadata output")
        out=Output(spec["outputs"][args.mode],cap)
        out.save("INTENT.json",canonical({"mode":args.mode,"spec":identity(raw),"program":spec["program"],
            "original_H_job":spec["scientific_job"],"scientific_replay_permitted":False,
            "limits":{"CPU_count":1,"AS":mem,"CPU_seconds":cpu,"acceptance_seconds":20 if args.mode=="retain" else 60,
                      "alarm_seconds":alarm,"aggregate_output_bytes":cap},"pid":os.getpid()}))
        result=retain(o,out) if args.mode=="retain" else audit(o,request,manifest,complete,pins)
        check()
        result["accepted_elapsed_seconds"]=time.monotonic()-START
        result["CPU_seconds"]=time.process_time()
        result["counters"]=dict(COST)
        result["program"]=spec["program"];result["spec"]=identity(raw)
        rp=out.save("RESULTS.json",canonical(result))
        mp=out.save("MANIFEST.json",canonical({"files":dict(out.files),"stored_bytes":out.total,
                                               "original_scientific_job":spec["scientific_job"]}))
        cp=out.save("COMPLETE.json",canonical({"status":result["status"],"results":rp,"manifest":mp,
            "mode":args.mode,"counters":dict(COST),"scientific_replay":False,
            "final_fsync_in_alarm_window_not_acceptance_window":True}))
        print(json.dumps({"status":result["status"],"RESULTS":rp,"COMPLETE":cp,
                          "output":str(out.path),"new_DP":0,"model":0,"native":0},sort_keys=True),flush=True)
    except BaseException as exc:
        if out is not None:
            try:out.save("FAILURE.json",canonical({"status":"FAILED_OR_UNRESOLVED","mode":args.mode,
                 "error_type":type(exc).__name__,"message":str(exc),"counters":dict(COST),
                 "retained_outputs":dict(out.files),"no_retry":True}))
            except BaseException:pass
        raise
    finally:
        signal.alarm(0)

if __name__=="__main__":main()
