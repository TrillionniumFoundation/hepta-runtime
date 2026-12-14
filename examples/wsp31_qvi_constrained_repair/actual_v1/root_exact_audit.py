"""Independent WSP31 evidence arithmetic; stdlib only, no model or solver.
Reconstructs certificates from immutable checkpoint words and retained features.
Does not import the experiment, NumPy, SciPy, HiGHS, or an inference implementation.
"""
import argparse, ast, datetime, hashlib, io, json, math, pathlib, struct, time, zipfile
from fractions import Fraction as F
ARCHIVE_SHA="041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe"
MANIFEST_SHA="bb666314639423738997e129fae09018af9b4c11b9b7389010e904e1fe131ea8"
BOUND={
 "trained_raw":{"parent":"143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299",
 "case":"dfb0c9eafa8d998071bc8dcd9c7cbe019f74eadbb179112ee0e9135e1d2a90bc"},
 "trained_anchored_folded":{"parent":"0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26",
 "case":"9915415f7d41daf72905cfc9f0c1b11eb064b095126d53a009c90cd7506477d2"}}
def require(ok,message):
    if not ok: raise ValueError(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def identity(b): return {"bytes":len(b),"sha256":sha(b)}
def rat(x):
    n,d=int(x["numerator"]),int(x["denominator"])
    require(d>0,"Invalid rational denominator")
    q=F(n,d)
    require(q.numerator==n and q.denominator==d,"Noncanonical rational")
    require(float(q)==x["approximate"],"Rational display differs")
    return q
def record(q):
    return {"numerator":str(q.numerator),"denominator":str(q.denominator),"approximate":float(q)}
def i64_bytes(values): return struct.pack("<"+str(len(values))+"q",*values)
def read_npy(b,expected_shape,expected_type):
    require(b[:6]==b"\x93NUMPY","NPY magic")
    major,minor=b[6],b[7]
    require((major,minor) in ((1,0),(2,0),(3,0)),"NPY version")
    start=10 if major==1 else 12
    size=struct.unpack_from("<H" if major==1 else "<I",b,8)[0]
    header=ast.literal_eval(b[start:start+size].decode("utf8" if major==3 else "latin1"))
    require(header=={"descr":expected_type,"fortran_order":False,"shape":expected_shape},"NPY schema")
    payload=b[start+size:]
    code,width={"<f8":("d",8),"<i8":("q",8),"|b1":("B",1)}[expected_type]
    count=math.prod(expected_shape)
    require(len(payload)==count*width,"NPY payload length")
    values=struct.unpack("<"+str(count)+code,payload)
    if code=="d": require(all(math.isfinite(v) for v in values),"Nonfinite retained value")
    if code=="B": require(all(v in (0,1) for v in values),"Noncanonical Boolean")
    return values,payload

def audit(args):
    started=time.perf_counter()
    archive=pathlib.Path(args.archive).read_bytes()
    require(len(archive)==2533292 and sha(archive)==ARCHIVE_SHA,"Private archive identity")
    z=zipfile.ZipFile(io.BytesIO(archive))
    require(len(z.namelist())==len(set(z.namelist())),"Duplicate archive member")
    manifest_bytes=z.read("ARTIFACT_MANIFEST.json")
    require(sha(manifest_bytes)==MANIFEST_SHA,"Private manifest identity")
    manifest=json.loads(manifest_bytes)
    require(not manifest["incomplete_possible"],"Incomplete producer archive")
    expected_names={"ARTIFACT_MANIFEST.json"}|{e["name"] for e in manifest["files"]}
    require(set(z.namelist())==expected_names and len(expected_names)==11,"Private exact coverage")
    payloads={}
    for item in manifest["files"]:
        b=z.read(item["name"])
        require(identity(b)=={k:item[k] for k in ("bytes","sha256")},"Private member identity")
        payloads[item["name"]]=b
    output={"schema":"wsp31-independent-root-exact-audit-v1","status":"PASS",
      "utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
      "archive":identity(archive),"manifest":identity(manifest_bytes),
      "private_members_verified":len(payloads),"archive_entries_verified":len(expected_names),
      "source":identity(pathlib.Path(__file__).read_bytes()),
      "standard_library_only":True,"new_model_forward_calls":0,"new_solver_calls":0,
      "checkpoint_parameter_writes":0,"official_test_arrays_read":0,
      "private_values_emitted":False,"cases":{},
      "limitations":[
       "Cached feature and prediction evidence is read; original dynamics are not rerun.",
       "The finite binary64 affine domain is certified; no interval bound for dynamics is inferred.",
       "The absolute-margin bound is a post-execution consequence of the same dual, not a new solve.",
       "No fresh holdout, live rollback, full-network impossibility or global NDU proof is claimed."]}
    fields={"features":("<f8",8),"logits":("<f8",10),"labels":("<i8",None),
      "row_ids":("<i8",None),"prediction":("<i8",None),"correct":("|b1",None),
      "ce":("<f8",None),"brier":("<f8",None)}
    for tag,bound in BOUND.items():
        case_bytes=(pathlib.Path(args.public)/"run"/("CASE_"+tag+".json")).read_bytes()
        require(sha(case_bytes)==bound["case"],"Public case identity")
        case=json.loads(case_bytes)
        parent_path=pathlib.Path(args.parents)/(tag+".hcsnq")
        parent=parent_path.read_bytes()
        require(len(parent)==1526 and sha(parent)==bound["parent"],"Original parent identity")
        theta=list(map(F,struct.unpack("<90d",parent[806:])))
        require(all(math.isfinite(float(x)) for x in theta),"Parent finite head")
        prefix="private_run/"+tag+"__"
        retained_npz=payloads[prefix+"baseline.npz"]
        require(identity(retained_npz)=={k:case["baseline_snapshot"][k] for k in ("bytes","sha256")},
                "Public/private baseline identity")
        nz=zipfile.ZipFile(io.BytesIO(retained_npz))
        expected_npz={s+"__"+k+".npy" for s in ("fit","development") for k in fields}
        require(set(nz.namelist())==expected_npz and len(nz.namelist())==16,"NPZ exact coverage")
        splits={}
        for split,n in (("fit",5999),("development",1495)):
            item={};bodies={}
            for key,(typ,cols) in fields.items():
                shape=(n,) if cols is None else (n,cols)
                values,body=read_npy(nz.read(split+"__"+key+".npy"),shape,typ)
                item[key]=values;bodies[key]=body
            require(all(0<=y<10 for y in item["labels"]),"Class range")
            predictions=[max(range(10),key=lambda k:item["logits"][10*i+k]) for i in range(n)]
            require(tuple(predictions)==item["prediction"],"Stored-logit first maximum")
            correct=tuple(int(y==p) for y,p in zip(item["labels"],predictions))
            require(correct==item["correct"],"Stored correct mask")
            metrics=case["baseline_metrics"][split]
            require(sum(correct)==metrics["correct"] and metrics["rows"]==n,"Public correct counts")
            for key,metric_key in (("features","features_f64le_sha256"),
                                   ("logits","logits_f64le_sha256"),
                                   ("prediction","predictions_sha256")):
                require(sha(bodies[key])==metrics[metric_key],"Public array digest")
            splits[split]=item
        features=splits["fit"]["features"]+splits["development"]["features"]
        labels=splits["fit"]["labels"]+splits["development"]["labels"]
        row_ids=splits["fit"]["row_ids"]+splits["development"]["row_ids"]
        correct=splits["fit"]["correct"]+splits["development"]["correct"]
        require(len(row_ids)==7494 and len(set(row_ids))==7494 and set(row_ids)==set(range(7494)),
                "Original complete row identity")
        protected=[i for i,v in enumerate(correct) if v]
        protected_ids=[row_ids[i] for i in protected]
        wrong=[i for i,v in enumerate(splits["fit"]["correct"]) if not v]
        target=min(wrong,key=lambda i:splits["fit"]["row_ids"][i])
        selection=json.loads(payloads[prefix+"selection.json"])
        require(protected==selection["protected_concatenated_positions"],"R positions")
        require(protected_ids==selection["protected_original_row_ids"],"R original identities")
        require(target==selection["target_fit_position"]==case["selection"]["target_fit_position"],
                "Fixed error selection")
        require(row_ids[target]==selection["target_original_row_id"]==0,"Fixed original error")
        require(sha(i64_bytes(protected_ids))==selection["protected_original_row_ids_sha256"],
                "R identity digest")
        for split,select_key in (("fit","original_fit_order_sha256"),
                                 ("development","original_dev_order_sha256")):
            require(sha(i64_bytes(splits[split]["row_ids"]))==selection[select_key],"Split-order digest")
        require(selection["protected_rows"]==len(protected)==case["selection"]["protected_rows"],
                "Protected count")
        require(selection["baseline_exact_prediction_disagreement_positions"]==[],
                "Producer exact-affine qualification status")
        lp=json.loads(payloads[prefix+"lp.json"])
        certificate=json.loads(payloads[prefix+"lp_upper.json"])
        nu=list(map(rat,certificate["retention_multipliers"]))
        lam=list(map(rat,certificate["target_multipliers"]))
        require(len(nu)==9*len(protected) and len(lam)==9,"Multiplier dimensions")
        require(all(x>=0 for x in nu+lam) and sum(lam,F(0))==1,"Dual validity")
        require(rat(certificate["lambda_sum"])==1,"Recorded lambda sum")
        require(len(lp["row_dual"])==len(nu)+9,"Returned dual shape")
        clipped=[max(F(0),F(x)) for x in lp["row_dual"]]
        divisor=sum(clipped[-9:],F(0))
        require(divisor>0,"Positive target divisor")
        require([x/divisor for x in clipped[:-9]]==nu and [x/divisor for x in clipped[-9:]]==lam,
                "All multipliers derived from returned binary64 dual")
        q=[F(0)]*90
        def add_comparison(position,competitor,weight):
            y=labels[position]
            for j in range(9):
                x=F(1) if j==8 else F(features[8*position+j])
                q[j*10+y]+=weight*x
                q[j*10+competitor]-=weight*x
        active_retention=[]
        for ri,weight in enumerate(nu):
            if weight:
                position=protected[ri//9];y=labels[position]
                competitor=(ri%9) if (ri%9)<y else (ri%9)+1
                add_comparison(position,competitor,weight)
                active_retention.append(ri)
        y=labels[target];margin=[];competitors=[k for k in range(10) if k!=y]
        for competitor,weight in zip(competitors,lam):
            m=sum(((F(1) if j==8 else F(features[8*target+j])) *
                   (theta[j*10+y]-theta[j*10+competitor]) for j in range(9)),F(0))
            margin.append(m)
            if weight: add_comparison(target,competitor,weight)
        target_term=sum((a*b for a,b in zip(lam,margin)),F(0))
        norm=sum(map(abs,q),F(0))
        upper=target_term+norm
        require(upper==rat(certificate["upper_bound"])==rat(case["lp_upper"]["upper_bound"]),
                "Independent exact upper equality")
        require(upper<F(1,2**20),"Original unreachability threshold")
        require(min(margin)==rat(case["problem"]["zero_update_signed_lp_witness_t"]),
                "Exact signed zero-update witness")
        qtheta=sum((a*b for a,b in zip(q,theta)),F(0))
        label_upper=qtheta+norm
        require(sha(parent_path.read_bytes())==bound["parent"],"Parent unchanged after audit")
        output["cases"][tag]={
          "status":"DOMAIN_UNREACHABLE_CERTIFIED","parent":identity(parent),
          "public_case_sha256":sha(case_bytes),"baseline_npz":identity(retained_npz),
          "rows":7494,"stored_logit_argmax_checks":7494,"protected_rows":len(protected),
          "fixed_target_original_row_id":row_ids[target],"retention_multiplier_count":len(nu),
          "nonzero_retention_multipliers":len(active_retention),
          "nonzero_target_multipliers":sum(x!=0 for x in lam),
          "dual_normalization_exact":True,"lambda_sum":record(sum(lam,F(0))),
          "target_term_lambda_dot_m":record(target_term),"coefficient_l1_norm":record(norm),
          "coefficient_dot_parent":record(qtheta),"independent_upper":record(upper),
          "absolute_margin_relaxation_upper":record(label_upper),
          "absolute_margin_relaxation_infeasibility_certified":label_upper<F(1,2**20),
          "absolute_margin_relaxation_domain":
            "C_R*(theta+d)>=0; A_E*(theta+d)>=t; ||d||_infinity<=1. "
            "Necessary weak margins include first-maximum label retention; a bound at least tau is inconclusive.",
          "original_checkpoint_bytes_unchanged":True}
    output["wall_seconds"]=time.perf_counter()-started
    return output

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("archive","parents","public","output"):
        parser.add_argument("--"+name,required=True)
    args=parser.parse_args()
    result=audit(args)
    payload=json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+"\n"
    with open(args.output,"x",encoding="utf8") as out: out.write(payload)
    print(payload,end="")

