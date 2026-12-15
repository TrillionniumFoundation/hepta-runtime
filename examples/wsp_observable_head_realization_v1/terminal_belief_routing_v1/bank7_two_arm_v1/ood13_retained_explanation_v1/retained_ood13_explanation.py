"""Single retained-output ood_13 BANK7_T6 explanation. No model/DP/solver."""
from pathlib import Path
from fractions import Fraction as F
from collections import defaultdict
import gzip,hashlib,io,json,math,os,resource,shutil,signal,stat,struct,sys,time,traceback,zipfile
CONFIG=json.loads("{\"out\":\"/home/qian-qi/wsp_bank7_two_arm_20261215_5177_v1/ood13_retained_explanation_v1\",\"original_zip_path\":\"/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/originals/private/PRIVATE_ORIGINALS.zip\",\"original_zip\":{\"bytes\":26181794,\"sha256\":\"ab5c1ac70d83e25cd89929823b5d58bf17187dbae47578270d44c69757495a40\"},\"original_manifest_path\":\"/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/originals/source_v2/ORIGINAL_INPUT_MANIFEST.json\",\"original_manifest\":{\"bytes\":36040,\"sha256\":\"037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30\"},\"public_root\":\"/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/originals/public\",\"original_roles\":{\"private/ood_13/INPUTS.json\":{\"bytes\":406628,\"sha256\":\"4cea89db7cfdb6ceb678a95b515c68870db40850e45e5abb85d9fd451471ca8d\"},\"private/ood_13/FORWARD.json\":{\"bytes\":265354,\"sha256\":\"aa71c0b658ba45afa1ef1d52b909db4bbf143eb55caa013bdeab50e682f61c94\"},\"private/ood_13/learned_VALUES.json\":{\"bytes\":202602,\"sha256\":\"ad5baaecbb06455d11faaa14d62252f72d828d2a8639027126e11396724f5f8f\"},\"private/ood_13/independent_VALUES.json\":{\"bytes\":201959,\"sha256\":\"ec82715ba7dccb617d6c28bfeb5250e5e51c9d3e340acbf2703bf7a35c425546\"},\"worlds/ood_13.json\":{\"bytes\":180059,\"sha256\":\"c6624ed3195a01bd52bc0b0e356ba36cc1bbfb0ba2445aa16e05c54e5518ca90\"}},\"bank_run\":\"/home/qian-qi/wsp_bank7_two_arm_20261215_5177_v1/run_v1\",\"output_manifest\":{\"bytes\":64689,\"sha256\":\"6e709617ba58d2381a9600adf3570495091c41cec0212a29e9a68803499a510d\"},\"bank_roles\":{\"private/CAPTURE_ood_13.json.gz\":{\"bytes\":32322,\"gzip\":true,\"logical_bytes\":144867,\"logical_sha256\":\"93fad13531cf68b052c5e21f71b87d559c640cb2672e42553357325a5d8eeea6\",\"sha256\":\"5b6aefb3d7a55614771335ea109c4747511829c703d70201213c70cc195715d5\"},\"private/ROUTES_ood_13.json.gz\":{\"bytes\":36393,\"gzip\":true,\"logical_bytes\":115043,\"logical_sha256\":\"31c37360a05d8c29daec841db88629b7b05545e6f8f5e03ccfacd8bdfd5f57d4\",\"sha256\":\"ceea033342bd25e5677fa3279253243669cd15c31de478564bad06698a206e4d\"},\"private/ood_13_learned_BANK7_T6.json.gz\":{\"bytes\":66707,\"gzip\":true,\"logical_bytes\":556039,\"logical_sha256\":\"39ab9bd075e9d594afb4573e9b0ee4c3a66b2ca2f8267eaed881ae829b93a83f\",\"sha256\":\"a9841af1a65e9c02fcf3e420eb51e34cc12df161a6fc05133067c4c36815be71\"},\"private/ood_13_independent_BANK7_T6.json.gz\":{\"bytes\":66478,\"gzip\":true,\"logical_bytes\":556509,\"logical_sha256\":\"3b640acb4b7747dcbf092a72253442eb1117e09c71e4a8d3109c0d007b9c25ab\",\"sha256\":\"a61ad8d28cc6815e65d5d544fc2a39b7147980afd4fddab5d51e38f128acadce\"},\"private/BANK_CLASSES.json.gz\":{\"bytes\":321347,\"gzip\":true,\"logical_bytes\":1403293,\"logical_sha256\":\"bca1ba17d7ae15058f99f9c8bebab5cd03206a0fd088b693dee766221b270bbc\",\"sha256\":\"340676f1048d5580c0387a25a2c1e8b7f8e44e81bdd3b07dc7915e421c7b52d3\"},\"RESULTS.json\":{\"bytes\":88752,\"gzip\":false,\"logical_bytes\":88752,\"logical_sha256\":\"df25e6fb1591ebc324f7d207b09ebf8019861e95ed7b9fc518b898745d79b302\",\"sha256\":\"df25e6fb1591ebc324f7d207b09ebf8019861e95ed7b9fc518b898745d79b302\"}},\"parent_canonical_sha256\":\"a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2\"}")
T0=time.monotonic();C0=time.process_time()
COUNTS={"checks":0,"JSON_decodes":0,"original_private_members":0,"new_output_roles":0,
        "state_word_checks":0,"terminal_mixture_terms":0,"model":0,"DP":0,"solver":0,"candidates":0}
def need(ok,message):
    COUNTS["checks"]+=1
    if not ok:raise ValueError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(o):return json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False)
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON")
    COUNTS["JSON_decodes"]+=1
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def exact(x):
    need(type(x) is str and len(x)<=8192,"rational text")
    q=F(x);need(str(q)==x and max(q.numerator.bit_length(),q.denominator.bit_length())<=16384,"bounded canonical rational")
    return q
def word(x):
    need(type(x) in (int,float) and math.isfinite(float(x)),"finite F64")
    return struct.pack("<d",float(x))
def dyad(x):word(x);return F.from_float(float(x))
def sid(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def bounded_read(path,pin,cap=16777216):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"] and a.st_size<=cap,"regular bounded original")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(sid(a)==sid(os.fstat(fd)) and len(b)==pin["bytes"] and sha(b)==pin["sha256"],"original byte identity")
        return b
    finally:os.close(fd)
def save(name,obj):
    raw=(canon(obj)+"\n").encode();need(len(raw)<=8388608,"output file cap")
    p=OUT/name;p.parent.mkdir(mode=0o700,exist_ok=True)
    with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    FILES[name]={"bytes":len(raw),"sha256":sha(raw)}
def deadline(*_):raise TimeoutError("fixed12s")
def first(scores,mask):
    need(len(scores)==len(mask)==6 and all(type(x) is bool for x in mask) and any(mask),"mask extent")
    for v in scores:word(v)
    a=next(i for i in range(6) if mask[i])
    for j in range(a+1,6):
        if mask[j] and scores[j]>scores[a]:a=j
    return a
def belief_key(public,s):
    x=[s["tick"],[[k,[word(v).hex() for v in public[k]]] for k in ("duration","drive","reliability")],
       word(public["prior_distance"]).hex(),
       [[h["observation_tick"],h["observation"],word(h["reliability"]).hex()] for h in s["history"]]]
    return sha(canon(["fit53-nongru-belief-information-v1",CONFIG["parent_canonical_sha256"],6,x]).encode())
def atoms(action,posterior,charge):
    need(action in (0,4,5) and 0<=posterior<=1,"terminal action/posterior")
    if action==0:return {-charge:F(1)}
    p=posterior if action==5 else 1-posterior
    out={}
    if p:out[1-charge]=p
    if p!=1:out[-1-charge]=1-p
    return out
def negative(table):return sum((p for x,p in table.items() if x<0),F(0))
def rows(table):return [[str(x),str(p)] for x,p in sorted(table.items()) if p]
def metrics(table):
    table={x:p for x,p in table.items() if p}
    need(table and all(p>0 for p in table.values()) and sum(table.values(),F(0))==1,"normalized root mixture")
    items=sorted(table.items());mean=sum((x*p for x,p in items),F(0))
    left=F(1,20);tail=F(0);cut=None;below=F(0)
    for x,p in items:
        take=min(left,p);tail+=take*x;left-=take
        if left==0:cut={"payoff_exact":str(x),"mass_below_exact":str(below),
                        "boundary_total_mass_exact":str(p),"boundary_taken_exact":str(take)};break
        below+=p
    need(left==0,"complete tail")
    return {k:str(v) for k,v in {
       "mean":mean,"variance":sum((x*x*p for x,p in items),F(0))-mean*mean,
       "negative_probability":negative(table),
       "expected_shortfall_at_zero":sum((-x*p for x,p in items if x<0),F(0)),
       "lower_CVaR_5_percent":tail*20,"minimum":items[0][0],"maximum":items[-1][0]}.items()},cut
def fsd(new,old):
    cuts=[];cn=co=F(0)
    for x in sorted(set(new)|set(old)):
        cn+=new.get(x,F(0));co+=old.get(x,F(0))
        cuts.append({"payoff_exact":str(x),"new_CDF_exact":str(cn),"A_CDF_exact":str(co),
                     "new_minus_A_CDF_exact":str(cn-co)})
    return all(exact(r["new_minus_A_CDF_exact"])<=0 for r in cuts),cuts
def original_inputs():
    m=parse(bounded_read(CONFIG["original_manifest_path"],CONFIG["original_manifest"]))
    need(m["archives"]["PRIVATE_ORIGINALS.zip"]==CONFIG["original_zip"],"whole archive binding")
    for n,p in CONFIG["original_roles"].items():need(m["files"][n]==p,"original role bound")
    fd=os.open(CONFIG["original_zip_path"],os.O_RDONLY|os.O_NOFOLLOW)
    result={}
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_size==CONFIG["original_zip"]["bytes"],"whole ZIP size")
        hh=hashlib.sha256()
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                b=f.read(1048576)
                if not b:break
                hh.update(b)
        need(hh.hexdigest()==CONFIG["original_zip"]["sha256"],"whole ZIP SHA")
        with os.fdopen(os.dup(fd),"rb") as stream:
            stream.seek(0)
            with zipfile.ZipFile(stream) as z:
                need(len(z.namelist())==len(set(z.namelist()))==192,"original192 unique members")
                for n,p in CONFIG["original_roles"].items():
                    if n.startswith("private/"):
                        zi=z.getinfo(n);need(zi.file_size==p["bytes"]<=16777216,"member size")
                        b=z.read(n);need(len(b)==p["bytes"] and sha(b)==p["sha256"],"member SHA")
                        result[n]=parse(b);COUNTS["original_private_members"]+=1
        need(sid(s)==sid(os.fstat(fd)),"whole archive stable")
    finally:os.close(fd)
    for n,p in CONFIG["original_roles"].items():
        if not n.startswith("private/"):result[n]=parse(bounded_read(Path(CONFIG["public_root"])/n,p))
    return result
def retained_outputs():
    m=parse(bounded_read(Path(CONFIG["bank_run"])/"OUTPUT_MANIFEST.json",CONFIG["output_manifest"]))
    out={}
    for n,p in CONFIG["bank_roles"].items():
        need(m["files"][n]==p,"new role full manifest binding")
        b=bounded_read(Path(CONFIG["bank_run"])/n,p)
        if p["gzip"]:
            with gzip.GzipFile(fileobj=io.BytesIO(b)) as f:raw=f.read(p["logical_bytes"]+1)
        else:raw=b
        need(len(raw)==p["logical_bytes"]<=16777216 and sha(raw)==p["logical_sha256"],"logical SHA")
        out[n]=parse(raw);COUNTS["new_output_roles"]+=1
    return out

def analyze():
    old=original_inputs();new=retained_outputs();world="ood_13"
    x=old["private/"+world+"/INPUTS.json"];fw=old["private/"+world+"/FORWARD.json"]
    pub=old["worlds/"+world+".json"];cap=new["private/CAPTURE_"+world+".json.gz"]
    route=new["private/ROUTES_"+world+".json.gz"]["routes"]["BANK7_T6"]
    rr=new["RESULTS.json"]
    need(rr["A_original_word_gate_passed"] is True and rr["status"]=="COMPLETE_TWO_FIXED_ROUTING_MEASUREMENT","completed admitted original measurement")
    bad=[r for r in rr["root_records"] if r["arm"]=="BANK7_T6" and exact(r["delta_primary_exact"])<0]
    need(len(bad)==1 and (bad[0]["world"],bad[0]["law"])==("ood_13","independent"),"fixed sole root primary failure")
    badrisk=[r for r in rr["root_records"] if r["arm"]=="BANK7_T6" and exact(r["delta_negative_probability_exact"])>0]
    need(len(badrisk)==1 and badrisk[0]==bad[0],"fixed sole increased loss-probability root")
    n=len(x["states"]);need(0<n<=15066,"fixed world state cap")
    need(len(x["masks"])==n and cap["complete"] is True and cap["world"]==world,"world extent")
    A=fw["actions"]["A"];B=route["actions"]
    need(A==cap["actions"] and len(A)==len(B)==n,"retained admitted A actions")
    for k in ("scores","belief","neural_logit","bank9","ticks"):need(len(cap[k])==n,"capture vector extent")
    need(len(route["scores"])==len(route["belief"])==n,"routed extent")
    changes=[];class_by_member={};class_by_sha={}
    classes=new["private/BANK_CLASSES.json.gz"]["classes"]
    need(len(classes)==4986,"all retained CB classes")
    total_members=0
    for c in classes:
        key=c["CB_sha256"];need(key not in class_by_sha,"unique CB")
        class_by_sha[key]=c
        for w,i in c["members"]:
            total_members+=1
            if w==world:
                need(i not in class_by_member,"single original member");class_by_member[i]=key
    need(total_members==15066 and set(class_by_member)==set(range(n)),"complete CB ledger coverage")
    for i,s in enumerate(x["states"]):
        q=fw["scores"]["A"][i];mask=x["masks"][i]
        need([word(v) for v in q]==[word(v) for v in cap["scores"][i]],"admitted old scores")
        need(word(fw["returned_belief"]["A"][i])==word(cap["belief"][i]) and
             word(fw["returned_logit"]["A"][i])==word(cap["neural_logit"][i]),"admitted old neural words")
        need(A[i]==first(q,mask) and B[i]==first(route["scores"][i],mask),"original first-index actions")
        need([word(v) for v in route["scores"][i][:4]]==[word(v) for v in q[:4]],"Q and STOP unchanged")
        need(s["tick"]==cap["ticks"][i],"tick alignment")
        need(belief_key(x["public"],s)==class_by_member[i],"frozen legal information key")
        if s["tick"]!=6:
            need(A[i]==B[i] and [word(v) for v in route["scores"][i]]==[word(v) for v in q]
                 and word(route["belief"][i])==word(cap["belief"][i]),"T6 exact unchanged prefix")
        else:
            need(mask==[True,False,False,False,True,True] and
                 word(route["belief"][i])==word(cap["bank9"][i][7]),"deadline original route")
        if A[i]!=B[i]:
            need(s["tick"]==6 and A[i] in (0,4,5) and B[i] in (0,4,5),"only terminal changes")
            changes.append(i)
        COUNTS["state_word_checks"]+=1
    details=[]
    for i in changes:
        k=class_by_member[i];c=class_by_sha[k]
        need(c["distinct_bank7_words"]==1 and c["minimum_bank7_word"]==
             c["maximum_bank7_word"]==word(cap["bank9"][i][7]).hex(),"within-CB bank identity")
        details.append({"row":i,"CB_sha256":k,"CB_members":c["members"],"state":x["states"][i],
          "old_action":A[i],"new_action":B[i],
          "change_type":"CALL_PUT_DIRECTION_FLIP" if {A[i],B[i]}=={4,5} else "STOP_CHANGE",
          "neural_p_F64":cap["belief"][i],"neural_p_word":word(cap["belief"][i]).hex(),
          "neural_logit_F64":cap["neural_logit"][i],"neural_logit_word":word(cap["neural_logit"][i]).hex(),
          "bank7_F64":cap["bank9"][i][7],"bank7_word":word(cap["bank9"][i][7]).hex(),
          "old_scores_F64":cap["scores"][i],"routed_scores_F64":route["scores"][i],
          "charges_exact":str(dyad(x["states"][i]["charges"])),"laws":{}})
    detail_index={r["row"]:r for r in details}
    laws={};root_distributions={};by_class={}
    for law in ("learned","independent"):
        ov=old["private/"+world+"/"+law+"_VALUES.json"]
        nv=new["private/"+world+"_"+law+"_BANK7_T6.json.gz"]
        need(ov["actions"]["A"]==A and nv["world"]==world and nv["law"]==law and nv["arm"]=="BANK7_T6","law/policy identity")
        vA=list(map(exact,ov["values"]["normalized"]["A"]));d=list(map(exact,ov["occupancy"]["A"]))
        vB=list(map(exact,nv["values"]));dB=list(map(exact,nv["occupancy"]))
        need(len(vA)==len(vB)==len(d)==len(dB)==n and d==dB and d[0]==1 and all(0<=p<=1 for p in d),"unchanged retained incoming occupancy")
        pa=pub["laws"][law]["arms"]["A"]
        need(sha(canon(ov["values"]["normalized"]["A"]).encode())==pa["normalized_value"]["exact_vector_sha256"] and
             str(vA[0])==pa["normalized_value"]["root_exact"] and
             sha(canon(ov["occupancy"]["A"]).encode())==pa["occupancy"]["candidate_occupancy_sha256"],"retained public value and occupancy identities")
        oldmetric=pub["laws"][law]["secondary_risk"]["arms"]["A"]["root"]
        newmetric=nv["all_state_risk_metrics"][0]
        raw=x["raw"][law]
        need(len(raw["posterior"])==len(raw["terminal_rewards"])==n,"original law fields")
        distA=defaultdict(F);distB=defaultdict(F)
        for i,s in enumerate(x["states"]):
            if A[i] not in (0,4,5):
                need(B[i]==A[i],"same retained preterminal actions");continue
            need(B[i] in (0,4,5),"same set of terminal stopping states")
            post=dyad(raw["posterior"][i]);charge=dyad(s["charges"])
            aa=atoms(A[i],post,charge);bb=atoms(B[i],post,charge)
            for value,p in aa.items():distA[value]+=d[i]*p;COUNTS["terminal_mixture_terms"]+=1
            for value,p in bb.items():distB[value]+=d[i]*p;COUNTS["terminal_mixture_terms"]+=1
        distA={v:p for v,p in distA.items() if p};distB={v:p for v,p in distB.items() if p}
        listA=rows(distA);listB=rows(distB)
        need(sha(canon(listA).encode())==oldmetric["absolute_terminal_distribution_sha256"],"A retained root distribution hash")
        need(listB==nv["root_distribution"] and sha(canon(listB).encode())==newmetric["absolute_terminal_distribution_sha256"],"candidate retained root distribution exact")
        ma,ca=metrics(distA);mb,cb=metrics(distB)
        need(ma==oldmetric["absolute_terminal_charge"] and mb==newmetric["absolute_terminal_charge"],"all seven original root risk scalars")
        total_reward=F(0);total_neg=F(0);total_ideal=F(0);totalsigns={"negative":0,"zero":0,"positive":0}
        fsd_fail=positive_mass_fsd_fail=stop=0
        for i in changes:
            post=dyad(raw["posterior"][i]);charge=dyad(x["states"][i]["charges"])
            aa=atoms(A[i],post,charge);bb=atoms(B[i],post,charge)
            da=dyad(raw["terminal_rewards"][i][A[i]]);db=dyad(raw["terminal_rewards"][i][B[i]])
            delta=db-da;contribution=d[i]*delta
            neg=negative(bb)-negative(aa);ideal=sum((v*p for v,p in bb.items()),F(0))-sum((v*p for v,p in aa.items()),F(0))
            sufficient=None
            if {A[i],B[i]}=={4,5}:
                oldcorrect=post if A[i]==5 else 1-post
                newcorrect=post if B[i]==5 else 1-post
                sufficient=oldcorrect<=F(1,2)
                need(ideal==2*(newcorrect-oldcorrect),"two-point direction reward")
            else:oldcorrect=newcorrect=None;stop+=1
            local_fsd,cuts=fsd(bb,aa)
            if sufficient is not None:need(sufficient==local_fsd,"conditional FSD exact direction criterion")
            fsd_fail+=not local_fsd;positive_mass_fsd_fail+=(not local_fsd and d[i]>0)
            one={"posterior_F64":raw["posterior"][i],"posterior_word":word(raw["posterior"][i]).hex(),"posterior_exact":str(post),
                "A_occupancy_exact":str(d[i]),"old_correct_probability_exact":None if oldcorrect is None else str(oldcorrect),
                "new_correct_probability_exact":None if newcorrect is None else str(newcorrect),
                "old_stored_reward_exact":str(da),"new_stored_reward_exact":str(db),"stored_reward_delta_exact":str(delta),
                "root_stored_reward_contribution_exact":str(contribution),
                "old_atoms":rows(aa),"new_atoms":rows(bb),"local_negative_probability_delta_exact":str(neg),
                "root_negative_probability_contribution_exact":str(d[i]*neg),
                "root_ideal_Bernoulli_mean_contribution_exact":str(d[i]*ideal),
                "root_reward_roundoff_correction_delta_exact":str(d[i]*(ideal-delta)),
                "direction_flip_FSD_premise":sufficient,"local_FSD":local_fsd,"CDF_cuts":cuts}
            detail_index[i]["laws"][law]=one
            total_reward+=contribution;total_neg+=d[i]*neg;total_ideal+=d[i]*ideal
            totalsigns["positive" if contribution>0 else "negative" if contribution<0 else "zero"]+=1
            k=class_by_member[i]
            gr=by_class.setdefault(k,{"CB_sha256":k,"changed_rows":[],"laws":{}})
            if law=="learned":gr["changed_rows"].append(i)
            q=gr["laws"].setdefault(law,{"incoming_mass":F(0),"stored_reward":F(0),"negative_probability":F(0)})
            q["incoming_mass"]+=d[i];q["stored_reward"]+=contribution;q["negative_probability"]+=d[i]*neg
        target=next(r for r in rr["root_records"] if r["world"]==world and r["law"]==law and r["arm"]=="BANK7_T6")
        need(total_reward==vB[0]-vA[0]==exact(target["delta_primary_exact"])==exact(target["delta_reward_exact"]),"all terminal contribution value sum")
        need(total_neg==exact(mb["negative_probability"])-exact(ma["negative_probability"])==
             exact(target["delta_negative_probability_exact"]),"all terminal loss-probability sum")
        need(total_ideal==exact(mb["mean"])-exact(ma["mean"]),"all terminal Bernoulli mean sum")
        need(exact(target["delta_fee_exact"])==0 and
             nv["report"]["occupancy"]["expected_stored_fee_exact"]==pa["occupancy"]["expected_stored_fee_exact"],"same stored fees")
        need(exact(mb["lower_CVaR_5_percent"])-exact(ma["lower_CVaR_5_percent"])==exact(target["delta_CVaR5_exact"]),"root tail delta")
        root_fsd,root_cuts=fsd(distB,distA)
        laws[law]={"root_record":target,"changed_state_reward_signs":totalsigns,
            "changed_positive_occupancy":sum(d[i]>0 for i in changes),
            "conditional_FSD_failing_changed_states":fsd_fail,
            "conditional_FSD_failing_positive_occupancy_states":positive_mass_fsd_fail,
            "STOP_changes":stop,"root_FSD":root_fsd,
            "root_Bernoulli_mean_delta_exact":str(total_ideal),
            "root_reward_roundoff_correction_delta_exact":str(total_ideal-total_reward),
            "old_tail_boundary":ca,"new_tail_boundary":cb}
        root_distributions[law]={"A":listA,"BANK7_T6":listB,"CDF_cuts":root_cuts,"A_metrics":ma,"new_metrics":mb}
    for c in by_class.values():
        c["laws"]={law:{k+"_exact":str(v) for k,v in d.items()} for law,d in c["laws"].items()}
    save("private/CONTRIBUTIONS.json",{"world":world,"changed_rows":details,"by_CB":list(by_class.values()),
        "no_CVaR_additive_state_attribution":True})
    save("private/ROOT_DISTRIBUTIONS.json",root_distributions)
    result={"schema":"retained-bank7-ood13-terminal-explanation-v1","status":"COMPLETE_RETAINED_EXACT_SUBSTITUTION",
      "posthoc_exposed_development":True,"world":world,"states":n,"changed_terminal_states":len(changes),
      "changed_CB_classes":len(by_class),"changes":{"direction_flips":sum({A[i],B[i]}=={4,5} for i in changes),
      "STOP_changes":sum(0 in (A[i],B[i]) for i in changes)},"laws":laws,
      "input_roles":{"original_private":COUNTS["original_private_members"],"new_output":COUNTS["new_output_roles"]},
      "counts":COUNTS,"original_gates_changed":False,"new_candidate_or_teacher_gate":False,
      "interpretation":"Exact retained occupancy/reward/Bernoulli-mixture accounting, not a new DP, neural causal intervention, or unknown market-law claim.",
      "wall_seconds":time.monotonic()-T0,"CPU_seconds":time.process_time()-C0}
    save("RESULTS.json",result)
    save("INPUT_AUDIT.json",{"binding":CONFIG,"counts":COUNTS,"all_byte_pins_passed":True})
    save("OUTPUT_MANIFEST.json",{"files":dict(FILES),"no_original_files_modified":True})
    print(canon({k:result[k] for k in ("status","states","changed_terminal_states","changed_CB_classes","changes","wall_seconds","CPU_seconds")}),flush=True)
OUT=Path(CONFIG["out"]);FILES={}
def main():
    need(sys.version_info[:2]==(3,12),"fixed Python3.12")
    cpus=sorted(os.sched_getaffinity(0));chosen=next((c for c in cpus if c!=0),cpus[0])
    os.sched_setaffinity(0,{chosen})
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CPU,(8,8))
    signal.signal(signal.SIGALRM,deadline);signal.alarm(12)
    need(shutil.disk_usage(OUT.parent).free>=268435456,"256MiB output admission")
    need(not OUT.exists(),"unique diagnostic output")
    OUT.mkdir(mode=0o700,exist_ok=False)
    save("STARTED.json",{"world":"ood_13","arm":"BANK7_T6","affinity":[chosen],"CPU_cap":8,"alarm":12,"outer":15,
         "source_only_before_dispatch":True,"model":0,"DP":0,"solver":0})
    try:analyze()
    except BaseException as e:
        save("FAILURE.json",{"type":type(e).__name__,"message":str(e),"counts":COUNTS,
             "wall_seconds":time.monotonic()-T0,"CPU_seconds":time.process_time()-C0})
        traceback.print_exc();raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
