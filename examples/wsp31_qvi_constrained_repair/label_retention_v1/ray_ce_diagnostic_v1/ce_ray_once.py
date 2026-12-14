"""One bounded retained-ray CE diagnostic. No model, solver, or candidate execution."""
from pathlib import Path
from fractions import Fraction as F
import argparse,ast,datetime,hashlib,io,json,math,os,resource,signal,stat,struct,sys,time,traceback,zipfile

OWN=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_ray_ce_diagnostic_v1")
PLAN_SHA="8304e83182fe43cc8123086e4f4d30ae58c856b19a957a0f74118e0939c21bb0"
PROPOSAL_SHA="ec9fe33725676af1fa968d0350926092febdd76adea2795bbaa6fd08bdfcea6c"
PARENT="trained_anchored_folded"
FAMILIES=("exact_rational_parent_head_product","exact_dyadic_retained_machine_logits")
TAYLOR_N=64
PRECISION=256
SCALE=1<<PRECISION
MAX_SQUARINGS=16
MAX_BITS=131072
FIT_ROWS=5999
POOL=16
ARRAY_KEYS=("features","logits","labels","row_ids","prediction","correct","ce","brier")
READ_KEYS=("features","logits","labels","row_ids","prediction","correct")
COUNTS={k:0 for k in ("input_files_read","input_bytes_read","npz_inventory_members","npz_member_payloads_read",
 "selected_rows","checkpoint_words_decoded","direction_words_read","exact_parent_logit_rows_attempted",
 "exact_parent_logit_rows_completed","exact_direction_logit_rows_attempted","exact_direction_logit_rows_completed",
 "derivative_rows_attempted","derivative_rows_completed","fixed_family_records_saved","numeric_unresolved_rows",
 "exp_enclosure_calls_attempted","exp_enclosure_calls_completed","taylor_polynomial_terms","tail_bounds",
 "range_halvings","interval_squarings","outward_dyadic_roundings")}
COUNTS["numeric_rows_decoded_by_member"]={k:0 for k in READ_KEYS}
AUDIT=[]
class ContractError(Exception):pass
class NumericUnresolved(Exception):pass

def need(ok,message):
    if not ok:raise ContractError(message)

def bump(key,maximum):
    COUNTS[key]+=1
    need(COUNTS[key]<=maximum,"Operation budget exceeded: "+key)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def record(v):
    return {"numerator":str(v.numerator),"denominator":str(v.denominator)}

def checked(v):
    if not isinstance(v,F):v=F(v)
    if v.numerator.bit_length()>MAX_BITS or v.denominator.bit_length()>MAX_BITS:
        raise NumericUnresolved("FIXED_RATIONAL_BIT_LIMIT")
    return v

def regular(path,cap):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,"Input path is not the fixed regular path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=cap,"Invalid input file type/size")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(cap+1)
        after=os.fstat(fd)
        need(len(raw)==before.st_size==after.st_size and before.st_mtime_ns==after.st_mtime_ns,"Input changed while reading")
        return raw
    finally:os.close(fd)

def bound(item,scientific=False):
    raw=regular(Path(item["path"]),item["bytes"])
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"Frozen file identity mismatch")
    AUDIT.append({"path":item["path"],"bytes":len(raw),"sha256":sha(raw)})
    if scientific:
        COUNTS["input_files_read"]+=1;COUNTS["input_bytes_read"]+=len(raw)
        need(COUNTS["input_files_read"]<=9,"Scientific input-file budget")
    return raw

def reject_constant(value):raise ContractError("Nonfinite JSON constant")

def parse(raw):return json.loads(raw,parse_constant=reject_constant)

def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def save_new(path,value):
    raw=(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
    need(len(raw)<=33554432,"Evidence file bound")
    with path.open("xb") as stream:
        need(stream.write(raw)==len(raw),"Evidence short write")
        stream.flush();os.fsync(stream.fileno())
    sync_directory(path.parent)
    need(path.read_bytes()==raw,"Evidence readback mismatch")
    return {"name":path.name,"bytes":len(raw),"sha256":sha(raw)}

def inventory(directory):
    out=[]
    for path in sorted(directory.iterdir()):
        need(path.is_file() and not path.is_symlink(),"Unexpected output entry")
        raw=regular(path,33554432)
        out.append({"name":path.name,"bytes":len(raw),"sha256":sha(raw)})
    return out

def outward(lo,hi):
    need(F(0)<=lo<=hi,"Invalid positive interval")
    lower=checked(F((lo.numerator*SCALE)//lo.denominator,SCALE))
    upper=checked(F((hi.numerator*SCALE+hi.denominator-1)//hi.denominator,SCALE))
    bump("outward_dyadic_roundings",320*2*(MAX_SQUARINGS+1))
    bump("outward_dyadic_roundings",320*2*(MAX_SQUARINGS+1))
    # For exp of a nonpositive argument, intersection with [0,1] is rigorous.
    lower=max(F(0),lower);upper=min(F(1),upper)
    need(F(0)<=lower<=upper<=F(1),"Outward interval intersection failed")
    return lower,upper

def exp_negative(x):
    bump("exp_enclosure_calls_attempted",320)
    x=checked(x);need(x<=0,"Exponential argument must be nonpositive")
    if x==0:
        bump("exp_enclosure_calls_completed",320)
        return F(1),F(1),{"method":"exact_zero","range_squarings":0,"lower":record(F(1)),"upper":record(F(1))}
    r=checked(-x);m=0
    while r>1:
        if m>=MAX_SQUARINGS:raise NumericUnresolved("FIXED_EXP_RANGE_LIMIT")
        r=checked(r/2);m+=1;bump("range_halvings",320*MAX_SQUARINGS)
    term=F(1);total=F(1);bump("taylor_polynomial_terms",320*(TAYLOR_N+1))
    for k in range(1,TAYLOR_N+1):
        term=checked(checked(term*r)/k);total=checked(total+term)
        bump("taylor_polynomial_terms",320*(TAYLOR_N+1))
    next_term=checked(checked(term*r)/(TAYLOR_N+1))
    ratio=checked(r/(TAYLOR_N+2));need(0<=ratio<1,"Invalid Taylor tail ratio")
    tail=checked(next_term/checked(1-ratio));bump("tail_bounds",320)
    exp_positive_upper=checked(total+tail)
    need(1<=total<=exp_positive_upper,"Invalid positive Taylor enclosure")
    # S <= exp(r) <= S+tail, hence 1/(S+tail) <= exp(-r) <= 1/S.
    lo,hi=outward(checked(1/exp_positive_upper),checked(1/total))
    trace=[{"after_squarings":0,"lower":record(lo),"upper":record(hi)}]
    for k in range(m):
        lo,hi=outward(checked(lo*lo),checked(hi*hi));bump("interval_squarings",320*MAX_SQUARINGS)
        trace.append({"after_squarings":k+1,"lower":record(lo),"upper":record(hi)})
    bump("exp_enclosure_calls_completed",320)
    return lo,hi,{"method":"rational_taylor_reciprocal_outward_square","taylor_degree":TAYLOR_N,
        "precision_bits":PRECISION,"range_squarings":m,"reduced_positive_r":record(r),"outward_trace":trace}

def npy_view(body,shape,descr):
    need(len(body)>=10 and body[:6]==b"\x93NUMPY","Bad NPY magic")
    version=tuple(body[6:8]);need(version in ((1,0),(2,0),(3,0)),"Unsupported NPY version")
    length_bytes=2 if version==(1,0) else 4
    header_bytes=int.from_bytes(body[8:8+length_bytes],"little");start=8+length_bytes
    need(header_bytes<=65536 and start+header_bytes<=len(body),"NPY header bound")
    header=ast.literal_eval(body[start:start+header_bytes].decode("utf-8" if version==(3,0) else "latin1"))
    need(set(header)=={"descr","fortran_order","shape"} and header["descr"]==descr and
        header["fortran_order"] is False and header["shape"]==shape,"NPY shape/dtype/order mismatch")
    data=memoryview(body)[start+header_bytes:];width=1 if descr=="|b1" else 8
    need(len(data)==math.prod(shape)*width,"NPY payload length mismatch")
    return {"data":data,"shape":shape,"descr":descr}

def baseline_views(raw):
    views={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist();expected={s+"__"+k+".npy" for s in ("fit","development") for k in ARRAY_KEYS}
        names=[i.filename for i in infos]
        need(len(names)==16 and len(set(names))==16 and set(names)==expected,"NPZ member inventory mismatch")
        COUNTS["npz_inventory_members"]=16
        need(sum(i.file_size for i in infos)<=16777216,"NPZ total expansion bound")
        need(all(not i.is_dir() and not (i.flag_bits&1) and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) for i in infos),
             "Unexpected NPZ member encoding")
        for key in READ_KEYS:
            bump("npz_member_payloads_read",6)
            shape=(FIT_ROWS,8) if key=="features" else (FIT_ROWS,10) if key=="logits" else (FIT_ROWS,)
            descr="<f8" if key in ("features","logits") else "|b1" if key=="correct" else "<i8"
            views[key]=npy_view(archive.read("fit__"+key+".npy"),shape,descr)
    return views

def selected_row(views,key,position):
    need(type(position) is int and 0<=position<FIT_ROWS,"Invalid selected position")
    COUNTS["numeric_rows_decoded_by_member"][key]+=1
    need(COUNTS["numeric_rows_decoded_by_member"][key]<=POOL,"Sparse numeric row budget")
    view=views[key];data=view["data"]
    if key in ("features","logits"):
        width=8 if key=="features" else 10
        values=struct.unpack_from("<"+"d"*width,data,position*width*8)
        need(all(math.isfinite(v) for v in values),"Nonfinite selected float")
        return values
    if key=="correct":
        value=data[position];need(value in (0,1),"Noncanonical selected boolean");return bool(value)
    return struct.unpack_from("<q",data,position*8)[0]

def exact_logits(feature,head):
    out=[]
    for j in range(10):
        total=F(0)
        for k in range(9):total=checked(total+checked(feature[k]*head[k*10+j]))
        out.append(total)
    return out

def derivative(logits,direction,y,work):
    need(len(logits)==len(direction)==10 and 0<=y<10,"Derivative dimensions")
    maximum=max(logits)
    work.update(logits=[record(x) for x in logits],direction_logits=[record(x) for x in direction],
                maximum_intercept=record(maximum),exp_intervals=[])
    intervals=[]
    for j,z in enumerate(logits):
        x=checked(z-maximum)
        work["current_exp_class"]=j
        lo,hi,trace=exp_negative(x)
        intervals.append((lo,hi));work["exp_intervals"].append(
            {"class_index":j,"argument":record(x),"lower":record(lo),"upper":record(hi),"construction":trace})
    nlo=F(0);nhi=F(0);blo=F(0);bhi=F(0);contrasts=[]
    for j,(lo,hi) in enumerate(intervals):
        a=checked(direction[j]-direction[y]);contrasts.append(record(a))
        nlo=checked(nlo+checked(a*(lo if a>=0 else hi)))
        nhi=checked(nhi+checked(a*(hi if a>=0 else lo)))
        blo=checked(blo+lo);bhi=checked(bhi+hi)
    need(nlo<=nhi and 1<=blo<=bhi,"Derivative interval consistency")
    divisions=[checked(a/b) for a in (nlo,nhi) for b in (blo,bhi)]
    glo=min(divisions);ghi=max(divisions)
    need(glo<=ghi,"Derivative quotient interval")
    status="CERTIFIED_POSITIVE_DERIVATIVE" if nlo>0 else "CERTIFIED_NONPOSITIVE_DERIVATIVE" if nhi<=0 else "UNRESOLVED_SIGN_INTERVAL"
    if nlo>0:need(glo==checked(nlo/bhi) and glo>0,"Positive derivative lower bound mismatch")
    work.update(direction_contrasts=contrasts,numerator_lower=record(nlo),numerator_upper=record(nhi),
        denominator_lower=record(blo),denominator_upper=record(bhi),derivative_lower=record(glo),
        derivative_upper=record(ghi),status=status,strict_positive=nlo>0)
    return {"status":status,"strict_positive":nlo>0,"derivative_lower":record(glo),"derivative_upper":record(ghi)}

def select_fixed_rows(negative,selection,midpoint):
    fit=negative["fit"];ids=fit["original_row_ids"];failed=fit["protected_ce_increases"]
    need(len(ids)==FIT_ROWS and all(type(x) is int and 0<=x<7494 for x in ids) and len(set(ids))==FIT_ROWS,"Fit row ID identity")
    need(len(failed)==2888 and all(type(x) is int for x in failed) and len(set(failed))==2888,"Fixed failure-list identity")
    lookup={rid:position for position,rid in enumerate(ids)}
    need(all(rid in lookup for rid in failed),"Failure ID outside fit")
    pp=selection["protected_concatenated_positions"];pi=selection["protected_original_row_ids"]
    need(len(pp)==len(pi)==6792 and len(set(pp))==6792 and len(set(pi))==6792,"Original protected-set identity")
    need(all(type(p) is int and 0<=p<7494 for p in pp) and all(type(i) is int and 0<=i<7494 for i in pi),"Protected-set range")
    protected=dict(zip(pp,pi))
    need(selection["baseline_exact_prediction_disagreement_positions"]==[],"Original exact-affine qualification not retained")
    need(selection["target_original_row_id"]==selection["target_fit_position"]==0,"Original fixed target changed")
    need(midpoint["cache_primary_gate"]["protected_ce_increases"]==3609 and
         midpoint["cache_primary_gate"]["splits"]["fit"]["protected_ce_increases"]==2888,"Original rejection counts changed")
    chosen=[]
    for rank,rid in enumerate(sorted(failed)[:POOL]):
        pos=lookup[rid]
        need(protected.get(pos)==rid and rid!=0,"Selected row not original protected R")
        chosen.append({"selection_rank":rank,"original_row_id":rid,"fit_position":pos})
    need(len(chosen)==POOL,"Fixed witness pool is not complete")
    COUNTS["selected_rows"]=POOL
    return chosen

def blank_family():
    return {"expected_fixed_pool_records":POOL,"records":[],"positive_witnesses":0,"nonpositive_derivatives":0,
            "unresolved_rows":0,"status":"NOT_EVALUATED","certified_ideal_ray_obstruction":False}

def run_diagnostic(proposal,raw,private,families,progress):
    case=parse(raw["case"]);selection=parse(raw["selection"]);lp=parse(raw["lp"])
    midpoint=parse(raw["midpoint_result"]);original=parse(raw["scientific_protocol"]);ray=parse(raw["ray_certificate"])
    need(case["status"]=="REACHABILITY_UNRESOLVED" and case["parent"]==PARENT,"Original LP result identity")
    need(midpoint["status"]=="CACHE_PRIMARY_GATE_REJECTED" and midpoint["accepted"] is False and
         midpoint["full_forward_budget"]["original_oracle_batch_calls_completed"]==0,"Original midpoint result identity")
    need(original["tau"]=="1/1048576" and original["physical_linf_radius"]=="1" and original["target_original_row_ids"][PARENT]==0,"Original domain identity")
    need(ray["status"]=="CERTIFICATE_COMPLETE" and ray["failure"] is None and
         ray["arithmetic_result"]["one_rational_witness"]["all_original_closed_constraints_pass"] and
         ray["arithmetic_result"]["exact_firstmax_at_witness"]["passed"],"Original retained-ray certificate changed")
    need(lp["value_valid"] and len(lp["col_value"])==91 and
         all(type(v) in (int,float) and math.isfinite(v) for v in lp["col_value"]),"Retained LP direction schema")
    need(len(raw["parent"])==1526,"Original parent byte count")
    theta_values=struct.unpack("<90d",raw["parent"][806:])
    need(all(math.isfinite(v) for v in theta_values),"Nonfinite parent head")
    theta=[checked(F(v)) for v in theta_values];COUNTS["checkpoint_words_decoded"]=90
    delta=[checked(F(float(v))) for v in lp["col_value"][:90]];COUNTS["direction_words_read"]=90
    chosen=select_fixed_rows(parse(raw["midpoint_negative_rows"]),selection,midpoint)
    save_new(private/"SELECTION.json",{"posthoc_diagnostic_selection":True,"rule":proposal["witness_pool"],
        "selected_rows":chosen,"no_row_replacement":True,"original_target_unchanged":0})
    views=baseline_views(raw["baseline"])
    for item in chosen:
        rank=item["selection_rank"];position=item["fit_position"]
        progress.update(stage="fixed_row",selection_rank=rank)
        values={k:selected_row(views,k,position) for k in READ_KEYS}
        need(values["row_ids"]==item["original_row_id"] and values["correct"] is True and
             type(values["labels"]) is int and 0<=values["labels"]<10 and values["prediction"]==values["labels"],"Selected protected row check")
        feature=[checked(F(v)) for v in values["features"]]+[F(1)]
        machine=[checked(F(v)) for v in values["logits"]];y=values["labels"]
        zparent=None;d=None;zerror=None;derror=None
        bump("exact_parent_logit_rows_attempted",POOL)
        try:zparent=exact_logits(feature,theta);bump("exact_parent_logit_rows_completed",POOL)
        except NumericUnresolved as error:zerror=str(error)
        bump("exact_direction_logit_rows_attempted",POOL)
        try:d=exact_logits(feature,delta);bump("exact_direction_logit_rows_completed",POOL)
        except NumericUnresolved as error:derror=str(error)
        for family_index,family in enumerate(FAMILIES):
            progress.update(stage="derivative_row",family=family)
            bump("derivative_rows_attempted",2*POOL)
            work=dict(item,family=family,label=y,features_with_bias=[record(x) for x in feature],
                      parent_intercept_definition="Exact Fraction feature-by-parent product",
                      cached_intercept_definition="Exact dyadic value of stored baseline logits",
                      direction_definition="Exact Fraction feature-by-first-90-retained-LP-col_value product")
            try:
                if derror is not None:raise NumericUnresolved("DIRECTION_ROW_"+derror)
                if family_index==0 and zerror is not None:raise NumericUnresolved("PARENT_ROW_"+zerror)
                observation=derivative(zparent if family_index==0 else machine,d,y,work)
                bump("derivative_rows_completed",2*POOL)
            except NumericUnresolved as error:
                bump("numeric_unresolved_rows",2*POOL)
                work.update(status="UNRESOLVED_NUMERIC_BOUND",reason=str(error),strict_positive=False)
                observation={"status":"UNRESOLVED_NUMERIC_BOUND","strict_positive":False,"reason":str(error)}
            identity=save_new(private/("row_%02d_%s.json"%(rank,"exact_parent" if family_index==0 else "cached_machine")),work)
            summary={"selection_rank":rank,"status":observation["status"],"private_witness":identity}
            if observation["strict_positive"]:
                summary["derivative_lower_bound"]=observation["derivative_lower"]
                families[family]["positive_witnesses"]+=1
            elif observation["status"]=="CERTIFIED_NONPOSITIVE_DERIVATIVE":families[family]["nonpositive_derivatives"]+=1
            else:families[family]["unresolved_rows"]+=1
            families[family]["records"].append(summary);bump("fixed_family_records_saved",2*POOL)
            print(json.dumps({"event":"fixed_family_record_saved","selection_rank":rank,"family":family,
                "status":summary["status"],"private_witness_sha256":identity["sha256"],
                "exp_enclosures_attempted":COUNTS["exp_enclosure_calls_attempted"]},sort_keys=True),flush=True)
    need(COUNTS["fixed_family_records_saved"]==32 and COUNTS["derivative_rows_attempted"]==32,"Fixed pool incomplete")
    need(COUNTS["npz_member_payloads_read"]==6 and all(v==16 for v in COUNTS["numeric_rows_decoded_by_member"].values()),"Sparse decode counts")
    for family in FAMILIES:
        group=families[family];need(len(group["records"])==16,"Family pool incomplete")
        group["certified_ideal_ray_obstruction"]=group["positive_witnesses"]>0
        group["status"]="CERTIFIED_IDEAL_RAY_CE_OBSTRUCTION" if group["positive_witnesses"] else "UNRESOLVED_FIXED_POOL_NO_POSITIVE_WITNESS"
    need(not any(name in sys.modules for name in ("numpy","scipy","torch","highspy")),"Unexpected numerical package imported")
    progress["stage"]="complete"

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source-sha256",required=True);args=ap.parse_args()
    os.umask(0o077);entry=Path(__file__).absolute();here=entry.parent
    need(here==OWN and entry.name=="ce_ray_once.py","Fixed entry path mismatch")
    need(sha(regular(entry,65536))==args.source_sha256,"Entry source hash mismatch")
    attempt=here/"attempt_v1";attempt.mkdir(mode=0o700,exist_ok=False);sync_directory(here)
    public=attempt/"public";private=attempt/"private";public.mkdir();private.mkdir();sync_directory(attempt)
    started=time.monotonic();cpu_started=time.process_time();progress={"stage":"admission"}
    families={name:blank_family() for name in FAMILIES}
    failure=None;plan=None;proposal=None;inputs_bound=False
    result={"schema":"wsp31-retained-ray-ce-derivative-result-v1","status":"INCOMPLETE",
        "source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,"proposal_sha256":PROPOSAL_SHA,
        "parent":PARENT,"original_midpoint_status":"CACHE_PRIMARY_GATE_REJECTED",
        "original_lp_status":"REACHABILITY_UNRESOLVED","original_results_rewritten":False,
        "prior_primary_gate_amended":False,"accepted_candidate":False,"original_parent_retained":True,
        "model_calls":0,"cached_numpy_head_batches":0,"original_oracle_batches":0,"new_baseline_forwards":0,
        "lp_calls":0,"qp_calls":0,"backpropagation_calls":0,"test_examples":0,"candidate_serializations":0,
        "checkpoint_writes":0,"new_scales":0,"new_targets":0,"new_directions":0,
        "platform_exp_calls":0,"platform_log_calls":0,"adaptive_precision":False,
        "physical_f64_exclusion_claim":False,"whole_head_infeasibility_claim":False,
        "unseen_quality_claim":False,"global_ndu_optimality_claim":False,
        "scope":"Two separate real affine logit families on one retained direction; never a machine-F64 or full-head exclusion."}
    def timeout(signum,frame):raise TimeoutError("Fixed 120-second diagnostic deadline")
    signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,120)
    try:
        save_new(public/"STARTED.json",{"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,"proposal_sha256":PROPOSAL_SHA,
            "maximum_selected_rows":16,"maximum_derivative_rows":32,"maximum_exp_enclosures":320,
            "inner_seconds":120,"outer_seconds":180,"model_calls":0,"solver_calls":0})
        available=os.sched_getaffinity(0);need(bool(available),"No CPU available")
        os.sched_setaffinity(0,{min(available)});resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
        plan_raw=regular(here/"RUN_PLAN.json",65536);need(sha(plan_raw)==PLAN_SHA,"Run-plan hash mismatch");plan=parse(plan_raw)
        need(plan["own_directory"]==str(here),"Run-plan directory mismatch")
        proposal_raw=bound(dict(plan["proposal"],path=str(here/"PROTOCOL_PROPOSAL.json")))
        need(sha(proposal_raw)==PROPOSAL_SHA,"Proposal changed");proposal=parse(proposal_raw)
        bound(dict(plan["derivation"],path=str(here/"DERIVATION.md")))
        need(tuple(proposal["intercept_families"])==FAMILIES and proposal["witness_pool"]["take"]==16 and
             proposal["witness_pool"]["expected_existing_fit_count"]==2888,"Proposal pool/families mismatch")
        interval=proposal["interval_arithmetic"]
        need(interval["taylor_degree"]==TAYLOR_N and interval["dyadic_precision_bits"]==PRECISION and
             interval["range_reduction_squarings_max"]==MAX_SQUARINGS and
             interval["maximum_rational_numerator_or_denominator_bits"]==MAX_BITS and
             interval["adaptive_precision"] is False,"Interval contract mismatch")
        need(plan["budgets"]==proposal["budgets"] and plan["arrays"]==proposal["arrays"] and
             plan["interval_arithmetic"]==interval,"Implementation/proposal budgets differ")
        runtime=plan["runtime"]
        need(tuple(sys.version_info[:3])==tuple(runtime["python_version"]) and
             str(Path(sys.executable).absolute())==runtime["interpreter"],"Interpreter identity")
        executable=regular(Path(runtime["interpreter"]),33554432)
        need(sha(executable)==runtime["python_executable_sha256"],"Interpreter hash")
        AUDIT.append({"path":runtime["interpreter"],"bytes":len(executable),"sha256":sha(executable)})
        bound(runtime["libpython"])
        need(len(proposal["inputs"])==9,"Input binding count")
        raw={key:bound(item,scientific=True) for key,item in proposal["inputs"].items()}
        inputs_bound=True
        save_new(public/"INPUT_BINDING.json",{"proposal_sha256":PROPOSAL_SHA,
            "inputs":[dict(name=k,bytes=v["bytes"],sha256=v["sha256"]) for k,v in proposal["inputs"].items()],
            "runtime":{"python_version":runtime["python_version"],"python_executable_sha256":runtime["python_executable_sha256"],
                       "libpython_sha256":runtime["libpython"]["sha256"]},"external_numeric_packages_imported":[]})
        progress["stage"]="retained_input_diagnostic"
        run_diagnostic(proposal,raw,private,families,progress)
        result["status"]="FIXED_POOL_DIAGNOSTIC_COMPLETE"
    except BaseException as error:
        failure={"type":type(error).__name__,"message":str(error),"stage":dict(progress),"traceback":traceback.format_exc()}
        result["status"]="EXECUTION_INCOMPLETE"
        for group in families.values():
            group["status"]="UNRESOLVED_INCOMPLETE_CONTROLLER"
            group["certified_ideal_ray_obstruction"]=False
            group["partial_witnesses_preserved"]=bool(group["records"])
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    # Finalization performs only evidence writes/hashes, no further scientific arithmetic.
    result.update(inputs_bound=inputs_bound,failure=failure,progress=progress,families=families,
                  counts=COUNTS,wall_seconds=time.monotonic()-started,cpu_seconds=time.process_time()-cpu_started)
    try:
        save_new(private/"INPUT_AUDIT.json",{"reads":AUDIT,"scientific_input_count":COUNTS["input_files_read"],
             "scientific_input_bytes":COUNTS["input_bytes_read"],"inputs_bound":inputs_bound})
        result["private_artifacts"]=inventory(private)
        rid=save_new(public/"RESULTS.json",result)
        manifest=save_new(public/"MANIFEST.json",{"public_files":inventory(public),"private_files":inventory(private)})
        complete=save_new(public/"COMPLETE.json",{"status":result["status"],"result":rid,"manifest":manifest,
            "failure":failure is not None,"family_statuses":{k:v["status"] for k,v in families.items()},
            "counts":COUNTS,"model_calls":0,"solver_calls":0,"candidate_encodings":0})
        print(json.dumps({"event":"diagnostic_complete","status":result["status"],"result":rid,"complete":complete,
             "family_statuses":{k:v["status"] for k,v in families.items()},"counts":COUNTS,
             "original_midpoint_status":"CACHE_PRIMARY_GATE_REJECTED","original_lp_status":"REACHABILITY_UNRESOLVED",
             "model_calls":0,"solver_calls":0,"candidate_encodings":0},sort_keys=True),flush=True)
    except BaseException as error:
        print(json.dumps({"event":"EVIDENCE_FINALIZATION_FAILED","error_type":type(error).__name__,
             "message":str(error),"progress":progress,"existing_attempt_preserved":True,
             "counts":COUNTS,"no_retry":True},sort_keys=True),flush=True)
        return 2
    return 0 if failure is None else 1

if __name__=="__main__":
    try:raise SystemExit(main())
    except SystemExit:raise
    except BaseException as error:
        print(json.dumps({"event":"ENTRY_OR_ATTEMPT_SETUP_FAILED","error_type":type(error).__name__,
            "message":str(error),"no_retry":True,"existing_attempt_not_removed":True},sort_keys=True),flush=True)
        raise SystemExit(2)
