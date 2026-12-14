"""Bounded stdlib Fraction certificate on one retained LP ray; no solver or forward."""
from pathlib import Path, PurePosixPath
from fractions import Fraction as F
import argparse
import ast
import datetime
import hashlib
import io
import json
import math
import os
import signal
import stat
import struct
import sys
import time
import traceback
import zipfile

PLAN_SHA="32f07f72a0aa1c25e86a60129987574d99b8363094cb3aa79a52a41fe7f3cf02"
ARRAY_KEYS=("features","logits","labels","row_ids","prediction","correct","ce","brier")
READ_KEYS=("features","labels","row_ids","prediction","correct")

def need(value,message):
    if not value:raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def rec(value):
    value=F(value)
    return {"numerator":str(value.numerator),"denominator":str(value.denominator),
            "approximate":float(value)}

def from_record(value):
    return F(int(value["numerator"]),int(value["denominator"]))

def regular(path,cap):
    need(path.is_absolute() and path.resolve(strict=True)==path,"Noncanonical input path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        first=os.fstat(stream.fileno())
        need(stat.S_ISREG(first.st_mode) and first.st_nlink==1,"Expected single-link regular file")
        need(0<=first.st_size<=cap,"Input file exceeds fixed size bound")
        raw=stream.read(cap+1);last=os.fstat(stream.fileno())
        need(len(raw)==first.st_size and all(getattr(first,k)==getattr(last,k) for k in
            ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"Input changed during read")
    return raw

def bound(item):
    raw=regular(Path(item["path"]),item["bytes"])
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"Frozen input identity differs")
    return raw

def save_new(path,value):
    body=(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
    with path.open("xb") as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())
    return {"name":path.name,"bytes":len(body),"sha256":sha(body)}

def load_npy(body,shape,descr):
    need(len(body)>=10 and body[:6]==b"\x93NUMPY","Bad NPY magic")
    version=tuple(body[6:8])
    need(version in ((1,0),(2,0),(3,0)),"Unsupported NPY version")
    length_bytes=2 if version==(1,0) else 4
    header_bytes=int.from_bytes(body[8:8+length_bytes],"little")
    start=8+length_bytes
    need(header_bytes<=65536 and start+header_bytes<=len(body),"Bad NPY header length")
    header=ast.literal_eval(body[start:start+header_bytes].decode("utf-8" if version==(3,0) else "latin1"))
    need(set(header)=={"descr","fortran_order","shape"} and
         header["descr"]==descr and header["fortran_order"] is False and
         header["shape"]==shape,"NPY shape, dtype or order differs")
    data=body[start+header_bytes:]
    size=math.prod(shape);width=1 if descr=="|b1" else 8
    need(len(data)==size*width,"NPY payload length differs")
    code={"<f8":"<d","<i8":"<q","|b1":"<?"}[descr]
    if descr=="|b1":need(all(x in (0,1) for x in data),"Noncanonical bool")
    values=[x[0] for x in struct.iter_unpack(code,data)]
    if descr=="<f8":need(all(math.isfinite(x) for x in values),"Nonfinite retained feature")
    return [tuple(values[i:i+shape[1]]) for i in range(0,size,shape[1])] if len(shape)==2 else values

def load_baseline(raw,counts):
    decoded={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        expected={s+"__"+k+".npy" for s in ("fit","development") for k in ARRAY_KEYS}
        names=archive.namelist()
        need(len(names)==16 and len(set(names))==16 and set(names)==expected,"Unexpected NPZ members")
        need(sum(x.file_size for x in archive.infolist())<=16777216,"Retained NPZ expansion bound")
        for split,n in (("fit",5999),("development",1495)):
            item={}
            for key in READ_KEYS:
                counts["arrays_decoded"]+=1;need(counts["arrays_decoded"]<=10,"Array decoding budget exceeded")
                shape=(n,8) if key=="features" else (n,)
                descr="<f8" if key=="features" else "|b1" if key=="correct" else "<i8"
                item[key]=load_npy(archive.read(split+"__"+key+".npy"),shape,descr)
            need(all(0<=x<10 for x in item["labels"]+item["prediction"]),"Invalid class index")
            need(item["correct"]==[p==y for p,y in zip(item["prediction"],item["labels"])],
                 "Retained correctness differs")
            decoded[split]=item
    return decoded

class Interval:
    def __init__(self):
        self.lower=F(0);self.upper=F(1)
        self.lower_support={"kind":"lambda_lower","value":rec(0)}
        self.upper_support={"kind":"lambda_upper","value":rec(1)}
        self.constant_failures=[]
        self.inequalities=2
    def add(self,a,b,identity):
        self.inequalities+=1
        if b>0:
            value=-a/b
            if value>self.lower:self.lower=value;self.lower_support=identity
        elif b<0:
            value=-a/b
            if value<self.upper:self.upper=value;self.upper_support=identity
        elif a<0:self.constant_failures.append(identity)
    def nonempty(self):
        return not self.constant_failures and self.lower<=self.upper

def sparse_coefficients(feature,y,j):
    output=[]
    for k,value in enumerate(tuple(feature)+(1.0,)):
        if value:
            q=F(value)
            output.extend([{"coordinate":k*10+y,"value":rec(q)},
                           {"coordinate":k*10+j,"value":rec(-q)}])
    return sorted(output,key=lambda x:x["coordinate"])

def pair_rows(feature,y,theta,direction):
    x=tuple(F(v) for v in feature)+(F(1),)
    for j in range(10):
        if j==y:continue
        margin=sum((v*(theta[k*10+y]-theta[k*10+j]) for k,v in enumerate(x)),F(0))
        slope=sum((v*(direction[k*10+y]-direction[k*10+j]) for k,v in enumerate(x)),F(0))
        yield j,margin,slope

def scan(plan,raw,counts):
    original=json.loads(raw["case"]);selection=json.loads(raw["selection"])
    protocol=json.loads(raw["scientific_protocol"]);lp=json.loads(raw["lp"])
    need(original["status"]=="REACHABILITY_UNRESOLVED" and original["parent"]==plan["parent"],
         "Original case identity/status differs")
    need(protocol["tau"]==plan["tau"] and protocol["physical_linf_radius"]==plan["radius"] and
         protocol["target_original_row_ids"][plan["parent"]]==0,"Original domain differs")
    need(lp["value_valid"] and len(lp["col_value"])==91 and
         all(type(x) in (int,float) and math.isfinite(x) for x in lp["col_value"]),"Invalid retained LP direction")
    need(len(raw["parent"])==1526,"Parent byte count differs")
    theta=[F(v) for v in struct.unpack("<90d",raw["parent"][806:])]
    direction=[F(float(v)) for v in lp["col_value"][:90]]
    baseline=load_baseline(raw["baseline"],counts)
    features=baseline["fit"]["features"]+baseline["development"]["features"]
    labels=baseline["fit"]["labels"]+baseline["development"]["labels"]
    ids=baseline["fit"]["row_ids"]+baseline["development"]["row_ids"]
    correct=baseline["fit"]["correct"]+baseline["development"]["correct"]
    need(len(set(ids))==7494 and set(ids)==set(range(7494)),"Retained original row IDs differ")
    protected=selection["protected_concatenated_positions"]
    need(protected==[i for i,v in enumerate(correct) if v] and len(protected)==6792,
         "Original R selection differs")
    need([ids[i] for i in protected]==selection["protected_original_row_ids"],
         "Protected original IDs differ")
    need(selection["baseline_exact_prediction_disagreement_positions"]==[],
         "Original exact-affine qualification did not pass")
    target=selection["target_fit_position"]
    need(type(target) is int and target==plan["retained_target_fit_position"]==0 and
         ids[target]==selection["target_original_row_id"]==0 and not correct[target],
         "Original fixed E differs")
    tau=F(plan["tau"]);radius=F(plan["radius"]);interval=Interval()
    rows=[];negative=[];target_rows=[];min_one=None
    parent_zero_count=0;zero_negative_count=0
    for protected_rank,position in enumerate(protected):
        y=labels[position];split="fit" if position<5999 else "development"
        split_position=position if position<5999 else position-5999
        for j,m,d in pair_rows(features[position],y,theta,direction):
            row_id=len(rows);counts["retention_comparisons"]+=1
            need(counts["retention_comparisons"]<=61128,"Retention row budget exceeded")
            need(m>=0 and (j>y or m>0),"Original parent exact first-max differs")
            identity={"kind":"R","matrix_row":row_id,"protected_rank":protected_rank,
                "concatenated_position":position,"split":split,"split_position":split_position,
                "original_row_id":ids[position],"label":y,"competitor":j,
                "requires_strict_firstmax_margin":j<y}
            a=m;slack=m+d
            interval.add(a,d,identity)
            rows.append((a,d,identity))
            min_one=slack if min_one is None else min(min_one,slack)
            parent_zero_count+=int(m==0)
            if slack<0:
                zero_negative_count+=int(m==0)
                negative.append(dict(identity,baseline_margin=rec(m),direction_dot=rec(d),
                    original_slack_at_lambda_one=rec(slack),baseline_margin_is_zero=m==0,
                    sparse_coefficients=sparse_coefficients(features[position],y,j)))
                need(len(negative)<=16,"More negative rows than the frozen original audit")
    for j,m,d in pair_rows(features[target],labels[target],theta,direction):
        counts["target_comparisons"]+=1;need(counts["target_comparisons"]<=9,"Target row budget exceeded")
        identity={"kind":"E","matrix_row":len(rows),"original_row_id":0,
            "fit_position":target,"label":labels[target],"competitor":j}
        a=m-tau;slack=a+d
        interval.add(a,d,identity);rows.append((a,d,identity))
        min_one=min(min_one,slack)
        target_rows.append(dict(identity,baseline_margin=rec(m),direction_dot=rec(d),
            tau=rec(tau),original_rhs=rec(tau-m),original_slack_at_lambda_one=rec(slack),
            sparse_coefficients=sparse_coefficients(features[target],labels[target],j)))
    box=[]
    for k,d in enumerate(direction):
        counts["box_inequalities"]+=2
        identity={"kind":"box","coordinate":k,"head_feature_or_bias_row":k//10,"class":k%10}
        interval.add(radius,d,dict(identity,bound="lower"))
        interval.add(radius,-d,dict(identity,bound="upper"))
        box.append(dict(identity,original_direction_word=rec(d),
            original_direction_f64_hex=struct.pack("<d",float(lp["col_value"][k])).hex(),
            lower_rhs=rec(-radius),upper_rhs=rec(radius),
            lower_slack_at_lambda_one=rec(radius+d),upper_slack_at_lambda_one=rec(radius-d)))
    need(len(rows)==61137 and counts["retention_comparisons"]==61128 and
         counts["target_comparisons"]==9 and counts["box_inequalities"]==180 and
         interval.inequalities==61319,"Original constraint counts differ")
    target_bad=sum(from_record(x["original_slack_at_lambda_one"])<0 for x in target_rows)
    box_bad=sum(int(radius+d<0)+int(radius-d<0) for d in direction)
    expected=plan["expected_original_fixed_tau_failures"]
    need(len(negative)==expected["retention_rows"]==16 and target_bad==expected["target_rows"]==0
         and box_bad==expected["box_bounds"]==0,"Original negative-constraint classification differs")
    need(min_one==from_record(expected["minimum_row_slack"])==
         from_record(original["reachability_witness"]["minimum_slack"]),
         "Original exact minimum slack was not reproduced")
    need(original["reachability_witness"]["failed_rows"]==16 and
         original["reachability_witness"]["failed_bounds"]==0,"Original primal audit differs")
    public={"original_case_status":"REACHABILITY_UNRESOLVED","original_case_status_unchanged":True,
        "parent":plan["parent"],"fixed_target_original_row_id":0,"protected_rows":6792,
        "constraint_counts":dict(counts),"retention_negative_rows_at_lambda_one":len(negative),
        "target_negative_rows_at_lambda_one":target_bad,"box_negative_bounds_at_lambda_one":box_bad,
        "original_minimum_row_slack":rec(min_one),
        "parent_zero_margin_comparisons":parent_zero_count,
        "negative_rows_with_zero_parent_margin":zero_negative_count,
        "closed_ray_interval":{"lower":rec(interval.lower),"upper":rec(interval.upper),
            "constant_infeasibility_count":len(interval.constant_failures),"nonempty":interval.nonempty()},
        "one_rational_witness":None,"exact_firstmax_at_witness":None,
        "serialized_f64_feasibility_claim":False,"quality_gate_evaluations":0,
        "full_domain_infeasibility_claim":False,"minimum_norm_claim":False}
    private={"original_negative_retention_rows":negative,"all_target_rows":target_rows,
        "all_box_coordinates":box,"lower_endpoint_support":interval.lower_support,
        "upper_endpoint_support":interval.upper_support,
        "constant_infeasibility_supports":interval.constant_failures,
        "original_solver_direction_definition":"Fraction(each retained col_value F64), first 90 coordinates",
        "coefficient_definition":"(features[0:8],1) at y minus competitor in row-major 9x10 head"}
    if interval.nonempty():
        lam=(interval.lower+interval.upper)/2
        counts["witness_choices"]+=1;need(counts["witness_choices"]==1,"Multiple witnesses forbidden")
        row_min=None;firstmax_bad=0;strict_zero=0
        for a,d,identity in rows:
            slack=a+lam*d;need(slack>=0,"Computed witness violates an original constraint")
            row_min=slack if row_min is None else min(row_min,slack)
            if identity["kind"]=="R":
                is_bad=slack<0 or (identity["requires_strict_firstmax_margin"] and slack==0)
                firstmax_bad+=int(is_bad)
                strict_zero+=int(identity["requires_strict_firstmax_margin"] and slack==0)
        box_min=min(radius-abs(lam*d) for d in direction)
        need(F(0)<=lam<=F(1) and box_min>=0,"Computed witness violates scale or box")
        for row in negative:
            row["witness_margin"]=rec(from_record(row["baseline_margin"])+lam*from_record(row["direction_dot"]))
        for row in target_rows:
            row["witness_target_margin"]=rec(from_record(row["baseline_margin"])+lam*from_record(row["direction_dot"]))
        for row in box:
            d=from_record(row["original_direction_word"])
            row["witness_lower_slack"]=rec(radius+lam*d);row["witness_upper_slack"]=rec(radius-lam*d)
        public["one_rational_witness"]={"lambda":rec(lam),"all_original_closed_constraints_pass":True,
            "minimum_original_row_slack":rec(row_min),"minimum_box_slack":rec(box_min),
            "selection_rule":"single exact rational midpoint; no search or floating tolerance"}
        public["exact_firstmax_at_witness"]={"passed":firstmax_bad==0,
            "violations":firstmax_bad,"lower_class_zero_ties":strict_zero}
        private["lambda"]=rec(lam)
    else:
        public["ray_empty_scope"]="Only lambda times the one retained LP direction; not the whole head domain"
    public["constraint_counts"]=dict(counts)
    return public,private

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source-sha256",required=True);args=ap.parse_args()
    os.umask(0o077);here=Path(__file__).absolute().parent
    need(sha(regular(Path(__file__).absolute(),65536))==args.source_sha256,"Ray source identity differs")
    plan_raw=regular(here/"RAY_PLAN.json",32768);need(sha(plan_raw)==PLAN_SHA,"Ray plan differs")
    plan=json.loads(plan_raw);need(here==Path(plan["own_directory"]),"Ray output directory differs")
    out=here/"evidence_v1";out.mkdir(mode=0o700,exist_ok=False)
    save_new(out/"STARTED.json",{"source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,
        "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"solver_calls":0,"model_calls":0})
    counts={"arrays_decoded":0,"retention_comparisons":0,"target_comparisons":0,
        "box_inequalities":0,"witness_choices":0}
    started=time.monotonic();status="FAILED";failure=None;public={};private={}
    def deadline(signum,frame):raise TimeoutError("Fixed 120-second arithmetic deadline")
    signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,120)
    try:
        available=os.sched_getaffinity(0);need(bool(available),"No CPU available")
        os.sched_setaffinity(0,{min(available)})
        raw={name:bound(item) for name,item in plan["inputs"].items()}
        public,private=scan(plan,raw,counts)
        for name,item in plan["inputs"].items():
            need(bound(item)==raw[name],"Frozen input changed during arithmetic")
        status="CERTIFICATE_COMPLETE"
    except BaseException as error:
        failure={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    private_identity=save_new(out/"PRIVATE_RAY_EVIDENCE.json",private)
    report={"schema":"wsp31-retained-anchored-ray-certificate-v1","status":status,
        "source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,
        "scientific_protocol_sha256":plan["scientific_protocol_sha256"],
        "inputs":plan["inputs"],"failure":failure,"arithmetic_result":public,
        "actual_counts":counts,"wall_seconds":time.monotonic()-started,
        "solver_calls":0,"model_calls":0,"new_baselines":0,"candidate_serializations":0,
        "production_writes":0,"scientific_qualification_reruns":0,"private_artifact":private_identity,
        "original_result_rewritten":False,"original_result_status":"REACHABILITY_UNRESOLVED",
        "posthoc_retained_evidence_analysis":True,"no_new_holdout_or_direction":True}
    identity=save_new(out/"RAY_CERTIFICATE.json",report)
    save_new(out/"COMPLETE.json",{"status":status,"public_artifact":identity,"private_artifact":private_identity})
    print(json.dumps({"status":status,"public_artifact":identity,"private_artifact":private_identity,
        "solver_calls":0,"model_calls":0},sort_keys=True),flush=True)
    return 0 if failure is None else 1

if __name__=="__main__":raise SystemExit(main())
