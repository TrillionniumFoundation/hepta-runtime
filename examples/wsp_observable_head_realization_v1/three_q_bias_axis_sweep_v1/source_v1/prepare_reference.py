"""Read pinned retained evidence, form exact fixed-H reference; no original model import."""
from fractions import Fraction as F
from pathlib import Path
import gzip,hashlib,io,json,math,os,stat,struct
from axis_sweep import Problem,Row,Class,validate,bounded
from binary64_grid import value,require
from audit_view import public_view,state_view

WORLDS=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
ROOTS=tuple(w+"/"+l for w in WORLDS for l in ("learned","independent"))
MAX_FILE=16*1024*1024

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(x):return hashlib.sha256(x).hexdigest()
def record(x):return {"bytes":len(x),"sha256":sha(x)}
def parse(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            require(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(x):raise ValueError("nonfinite JSON constant")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def fraction(x):
    require(type(x) is str and 0<len(x)<=65536,"canonical retained fraction string")
    y=F(x);require(str(y)==x,"canonical retained rational");return bounded(y)
def word(x):
    require(type(x) in (int,float) and math.isfinite(x),"finite stored numeric input")
    y=float(x)
    require(type(x) is not int or int(y)==x,"integer exactly representable")
    return int.from_bytes(struct.pack("<d",y),"little")
def stable(st):
    return st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns

class Reader:
    def __init__(self,paths,check,progress):
        self.paths=paths;self.check=check;self.seen={};self.payload_bytes=0;self.progress=progress
        self.progress["input_reads_started"]=0;self.progress["input_reads_completed"]=0
    def read(self,role,pin):
        self.check();require(role in self.paths and role not in self.seen,"one read per bound role")
        self.progress["input_reads_started"]+=1;self.progress["last_input_role"]=role
        path=Path(self.paths[role]);require(path.is_absolute(),"absolute retained file path")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            st=os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_size==pin["bytes"]<=MAX_FILE,"bounded regular role")
            with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(MAX_FILE+1)
            require(stable(st)==stable(os.fstat(fd))==stable(path.lstat()),"stable source bytes")
            require(record(raw)==pin,"complete original role byte identity")
        finally:os.close(fd)
        self.seen[role]=pin;self.payload_bytes+=len(raw)
        self.progress["input_reads_completed"]+=1;self.progress["input_payload_bytes"]=self.payload_bytes
        self.check();return raw
    def report(self):
        require(set(self.paths)==set(self.seen),"exact complete role set, no unbound extra input")
        return {"files":self.seen,"role_reads":len(self.seen),"payload_bytes":self.payload_bytes}

def _gunzip(raw,limit):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:out=f.read(limit+1)
    require(len(out)<=limit,"bounded gzip logical extent")
    return out

def _classes(raw,check):
    classes=[];members={};keys=set()
    total=0;logical_sha=hashlib.sha256()
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        for ordinal,line in enumerate(f):
            check();total+=len(line);logical_sha.update(line)
            require(total<=64*1024*1024 and len(line)<=1024*1024,"bounded class certificate stream")
            x=parse(line)
            require(x["class_ordinal"]==ordinal and x["tick"]==5,"original class order")
            ckey=x["C_canonical_json"].encode()
            require(sha(ckey)==x["C_sha256"] and ckey not in keys,"full unique C identity")
            keys.add(ckey)
            require(len(x["legal_mask"])==len(x["common_safe_mask"])==6 and
                all(type(v) is bool for v in x["legal_mask"]+x["common_safe_mask"]),
                "complete legal/safe masks")
            require(len(x["action_gains"])==6 and
                    x["absent_root_contribution_means_exact_zero"] is True,"six retained gain slots")
            gains=[];roots=[]
            for a,g in enumerate(x["action_gains"]):
                require((g is not None)==x["legal_mask"][a],"retained legal gain extent")
                if g is None:gains.append(None);roots.append(None);continue
                require(g["action"]==a and set(g["unweighted_root_delta_exact"])<=set(ROOTS),
                        "root contribution owner")
                gains.append(fraction(g["equal64_delta_exact"]))
                roots.append(tuple((k,fraction(v)) for k,v in sorted(g["unweighted_root_delta_exact"].items())))
            uids=[]
            for m in x["members"]:
                w,i=m["world"],m["state_index"]
                require(w in WORLDS and type(i) is int and 0<=i<1024,"retained class member")
                uid=w+":"+str(i);require(uid not in members,"unique T membership")
                members[uid]=(x["C_sha256"],ckey,m["state_key_sha256"],tuple(x["legal_mask"]))
                uids.append(uid)
            classes.append(Class(x["C_sha256"],tuple(uids),x["A_action"],
                   tuple(x["common_safe_mask"]),tuple(gains),tuple(roots)))
    require(len(classes)==3997 and len(members)==4529,"original T5 class/member counts")
    return tuple(classes),members,{"logical_bytes":total,"logical_sha256":logical_sha.hexdigest()}

def prepare(binding,pins,check=lambda:None,progress=None):
    """Only source-derived fixed-H math. Input paths are explicit, never a provider identity."""
    require(binding["schema"]=="q-bias-fixed-H-bound-paths-v1" and
            binding["execution_context"]["kind"] in ("local","heptacompute"),
            "explicit future execution context")
    progress={} if progress is None else progress
    reader=Reader(binding["paths"],check,progress);g=pins["global_roles"]
    def get(role):return parse(reader.read(role,g[role]))
    original=get("original_manifest")
    hm=get("capture_manifest");hr=get("capture_result");ha=get("capture_root_audit")
    tm=get("targetfree_manifest");tr=get("targetfree_result");roots=get("targetfree_roots")
    require(original["original_result_sha256"]==pins["original_result_sha256"],"fixed32 source owner")
    require(hr["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE",
            "actual retained H capture owner")
    require(hm["files"]["RESULTS.json"]==g["capture_result"],"capture result manifest link")
    require(tm["files"]["RESULTS.json"]==g["targetfree_result"] and
            tm["files"]["private/CLASS_MAXIMA.jsonl.gz"]==g["targetfree_classes"] and
            tm["files"]["private/ROOT_DECOMPOSITION.json"]==g["targetfree_roots"],
            "actual T5 result/certificate identity")
    require(tr["status"]=="COMPLETE_EXACT_ABSTRACT_ACTION_ENVELOPES" and
            tr["weight_candidate_created"] is False,"T5 labels, not weight adoption")
    require(tr["private_certificate_refs"]=={
        "CLASS_MAXIMA.jsonl.gz":g["targetfree_classes"],"ROOT_DECOMPOSITION.json":g["targetfree_roots"]},
        "T5 exact private proof links")
    require(set(roots["baseline64_roots_exact"])==set(ROOTS),"complete original64 root source")
    parent_raw=_gunzip(reader.read("parent_gzip",g["parent_gzip"]),1024*1024)
    parent=parse(parent_raw)
    require(record(canonical(parent))==pins["parent_canonical"],"original whole A canonical")
    require(parent["schema"]=="joint-policy-v1" and parent["head_dimensions"]==[85,48,4] and
            parent["public_dimensions"]==43,"original full architecture")
    n=parent["network"];require(len(n["w2"])==len(n["b2"])==4 and
                               all(len(row)==48 for row in n["w2"]),"full readout shape")
    weights=tuple(tuple(value(word(x)) for x in row) for row in n["w2"][:3])
    bias_words=tuple(word(x) for x in n["b2"][:3]);bias=tuple(map(value,bias_words))
    classes,members,logical=_classes(reader.read("targetfree_classes",g["targetfree_classes"]),check)
    require(logical["logical_bytes"]==roots["class_records"]["logical_bytes"] and
            logical["logical_sha256"]==roots["class_records"]["logical_sha256"],
            "complete uncompressed class stream identity")
    rows=[];seen_T=set();count={"worlds":0,"H49_words":0,"exact_head_products":0,
        "exact_head_bias_adds":0,"retained_A_first_tie_rows":0,"source_view_rows":0,
        "baseline_reference_rows":0,"reference_baseline_action_disagreements":0}
    progress["reference_counts"]=count
    # The original input files contain retained raw graphs; they are only JSON-decoded.
    # No graph is constructed, normalized, iterated, optimized, or used for a new DP.
    for w in WORLDS:
        check()
        inp=parse(reader.read(w+"/INPUTS",original["files"]["private/"+w+"/INPUTS.json"]))
        old=parse(reader.read(w+"/FORWARD",original["files"]["private/"+w+"/FORWARD.json"]))
        summary=parse(reader.read(w+"/SUMMARY",original["files"]["worlds/"+w+".json"]))
        nstate=len(inp["states"])
        require(inp["schema"]=="additional-frozen-fit53-new-graph-v1" and 0<nstate<=1024 and
                nstate==len(inp["state_keys"])==len(inp["masks"])==summary["states"],"world extent")
        require(sha(canonical(inp["public"]))==summary["public_sha256"] and
                sha(canonical(inp["state_keys"]))==summary["state_order_sha256"],"public/order binding")
        require(old["complete_original_predict_calls"]==4*nstate and
                old["first_legal_index_tie"] is True,"original forward provenance")
        ss=old["scores"]["A"];aa=old["actions"]["A"]
        require(len(ss)==len(aa)==nstate,"retained whole A score/action rows")
        hraw=reader.read(w+"/H49",hm["files"]["private/"+w+".H49.f64"])
        require(len(hraw)==nstate*49*8,"H49 exact extent")
        pub=public_view(inp["public"]);scores_digest=hashlib.sha256()
        action_digest=hashlib.sha256();mask_digest=hashlib.sha256()
        for i,state in enumerate(inp["states"]):
            if i%16==0:check()
            require(canonical(state).decode()==inp["state_keys"][i],"original state key")
            ckey,mask,tick=state_view(inp["public"],state,pub)
            require(list(mask)==inp["masks"][i] and all(type(v) is bool for v in inp["masks"][i]),
                    "source-derived legal mask")
            require(len(ss[i])==6 and type(aa[i]) is int and 0<=aa[i]<6,"A record")
            sw=tuple(word(x) for x in ss[i]);scores=tuple(map(value,sw))
            for b in sw:scores_digest.update(b.to_bytes(8,"little"))
            action_digest.update(struct.pack("<q",aa[i]));mask_digest.update(bytes(map(int,mask)))
            from axis_sweep import first
            require(sw[0]==0 and first(scores,mask)==aa[i],"original actual first-index label")
            hs=tuple(value(int.from_bytes(hraw[(i*49+j)*8:(i*49+j+1)*8],"little"))
                     for j in range(49))
            require(hs[-1]==1 and all(-1<=x<=1 for x in hs[:-1]),"retained tanh H and exact bias")
            ref=list(scores)
            for a in range(3):
                # Do not anchor to stored A Q scores: the intercept is H dot original W plus b.
                ref[a+1]=bounded(sum((weights[a][j]*hs[j] for j in range(48)),F(0))+bias[a])
                count["exact_head_products"]+=48;count["exact_head_bias_adds"]+=1
            uid=w+":"+str(i);cid=None
            if tick==5:
                require(uid in members,"all T has original certificate")
                cid,saved_C,sthash,saved_mask=members[uid]
                require(ckey==saved_C and sha(inp["state_keys"][i].encode())==sthash and
                        tuple(mask)==saved_mask,"original T class/state/mask identity")
                seen_T.add(uid)
            require((uid in members)==(tick==5),"C includes clock; no cross-T reuse")
            if first(ref,mask)!=aa[i]:
                count["reference_baseline_action_disagreements"]+=1
            rows.append(Row(uid,tick,tuple(mask),aa[i],tuple(ref),cid))
            count["H49_words"]+=49;count["retained_A_first_tie_rows"]+=1
            count["source_view_rows"]+=1;count["baseline_reference_rows"]+=1
        require(scores_digest.hexdigest()==summary["full_forward"]["scores_sha256"]["A"] and
                action_digest.hexdigest()==summary["full_forward"]["actions_sha256"]["A"] and
                mask_digest.hexdigest()==summary["mask_sha256"],"original whole A numerical words")
        for law in ("learned","independent"):
            require(summary["laws"][law]["arms"]["A"]["normalized_value"]["root_exact"]==
                roots["baseline64_roots_exact"][w+"/"+law],"same normalized-law A roots")
        count["worlds"]+=1
    require(len(rows)==15066 and seen_T==set(members) and count["H49_words"]==738234 and
            count["exact_head_products"]==2169504 and count["exact_head_bias_adds"]==45198,
            "complete bounded reference construction")
    audit={"input_reads":reader.report(),"counts":count,"class_stream":logical,
        "capture_root_audit_identity":g["capture_root_audit"],
        "trusted_prior_proofs":["original all-state Bellman/flow safety owner",
             "T5 retained class aggregation and root independent audit",
             "captured-H word gate and its actual source/profile scope"],
        "recomputed_advantages":False,"new_DP":False,
        "no_old_target_labels_or_solver_duals_read":True}
    if count["reference_baseline_action_disagreements"]:
        return None,audit,"REFERENCE_BASELINE_ACTION_MISMATCH"
    provenance={"input_owner":pins["source_commits"],"input_identity_sha256":sha(canonical(pins)),
        "execution_context":binding["execution_context"],"fixed_radius_exact":"1/16",
        "reference":"exact captured-H dot original Q rows; retained A terminal words",
        "actual_numpy_policy_not_called":True,"prior_T5_objective_reused_not_remaximized":True,
        "risk_safety_not_inherited_from_mean_safety":True}
    problem=Problem(tuple(rows),classes,bias_words,F(1,16),provenance)
    validate(problem)
    return problem,audit,"READY_REFERENCE_ONLY"
