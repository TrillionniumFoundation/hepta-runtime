# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Independent dyadic/Fraction verifier of a complete native single-bias certificate.
No native library imports, no sigmoid reimplementation, no sampling, no training.
The fixed B49's stored baseline logits/scores remain externally pinned witnesses.
"""
import argparse, copy, functools, json, math, re, struct, sys, time
from fractions import Fraction as F
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import input_common as c
import joint_contract as contract
SIGN=1<<63; MASK=(1<<64)-1
MINKEY=0x0010000000000000; MAXKEY=0xffefffffffffffff
MODES=("UNRESTRICTED_UNION_KEEP","ALL_STATE_SAFE_UNION_KEEP")
WORK={"fraction_dp":0,"prefix48_calls":0,"prefix48_multiplications":0,
      "rounded_add_calls":0,"rounded_multiply_calls":0,
      "new_graphs":0,"hidden_forwards":0,"fresh_entropy_bytes":0}
def require(ok,reason):
    if not ok: raise ValueError(reason)
def hx(w): return format(w,"016x")
def parseword(s):
    require(type(s) is str and re.fullmatch("[0-9a-f]{16}",s) is not None,"canonical F64 word")
    w=int(s,16); require((w>>52)&2047!=2047,"finite F64 word"); return w
def parsekey(s):
    require(type(s) is str and re.fullmatch("[0-9a-f]{16}",s) is not None,"canonical ordered key")
    k=int(s,16);require(MINKEY<=k<=MAXKEY,"finite ordered key");return k
def key(w): return (~w)&MASK if w&SIGN else w^SIGN
def unkey(k):
    require(MINKEY<=k<=MAXKEY,"finite key")
    return (~k)&MASK if k<SIGN else k^SIGN
@functools.lru_cache(maxsize=200000)
def dyadic(w):
    e=(w>>52)&2047;m=w&((1<<52)-1)
    require(e!=2047,"nonfinite word")
    if e: m|=1<<52;power=e-1075
    else: power=-1074
    if w&SIGN: m=-m
    return F(m<<power,1) if power>=0 else F(m,1<<(-power))
def scaled(w):
    q=dyadic(w)*(1<<1074)
    require(q.denominator==1,"dyadic storage scale")
    return q.numerator
def rn(q,negative_zero=False):
    if not q: return SIGN if negative_zero else 0
    sign=SIGN if q<0 else 0;q=abs(q)
    require(q.denominator&(q.denominator-1)==0,"exact dyadic arithmetic")
    a=q.numerator;d=q.denominator.bit_length()-1
    e=a.bit_length()-1-d
    k=max(-1074,e-52);shift=d+k
    if shift<=0: m=a<<(-shift)
    else:
        m,r=divmod(a,1<<shift);half=1<<(shift-1)
        if r>half or (r==half and m&1): m+=1
    if not m: return sign
    bits=m.bit_length();out_e=bits-1+k
    require(out_e<=1023,"rounded arithmetic overflow")
    if out_e< -1022:
        return sign|(m<<(k+1074))
    significand=m<<(53-bits) if bits<=53 else m>>(bits-53)
    require((1<<52)<=significand<(1<<53),"normal significand")
    return sign|((out_e+1023)<<52)|(significand- (1<<52))
def add(a,b):
    WORK["rounded_add_calls"]+=1
    return rn(dyadic(a)+dyadic(b),a==SIGN and b==SIGN)
def mul(a,b):
    WORK["rounded_multiply_calls"]+=1
    return rn(dyadic(a)*dyadic(b),bool((a^b)&SIGN))
def bias_score(prefix,bias): return add(0,add(prefix,bias))
def prefix48(theta,H):
    require(len(theta)==48 and len(H)==49 and H[-1]==0x3ff0000000000000,"prefix extent/unit")
    products=[mul(a,b) for a,b in zip(theta,H)]
    lanes=products[:8]
    for off in range(8,48,8):
        for k in range(8): lanes[k]=add(lanes[k],products[off+k])
    WORK["prefix48_calls"]+=1;WORK["prefix48_multiplications"]+=48
    return add(add(add(lanes[0],lanes[1]),add(lanes[2],lanes[3])),
               add(add(lanes[4],lanes[5]),add(lanes[6],lanes[7])))
def scalar(q):
    if not q: return {"coefficient_hex":"0","exponent":0}
    require(q.denominator&(q.denominator-1)==0,"exact graph dyadic result")
    a=abs(q.numerator);low=(a&-a).bit_length()-1
    return {"coefficient_hex":("-" if q<0 else "")+format(a>>low,"x"),
            "exponent":low-(q.denominator.bit_length()-1)}
def first(scores,mask,excluded=None):
    available=[a for a in range(6) if mask[a] and a!=excluded]
    return max(available,key=lambda a:(dyadic(scores[a]),-a))
def nearest(lo,hi,center):
    k=max(lo,min(hi,center))
    if k==SIGN and center!=k and lo<=SIGN-1<=hi: k=SIGN-1
    return unkey(k)
class Graph:
    def __init__(self,g):
        self.g=g;self.n=len(g["states"]);self.root=g["initial"];self.order=g["order"]
        require(type(self.root) is int and 0<=self.root<self.n,"graph root")
        require(len(self.order)==self.n and all(type(x) is int for x in self.order)
                and sorted(self.order)==list(range(self.n)),"complete graph order")
        require(all(len(g[k])==self.n for k in ("masks","terminal","edges")),"graph row extents")
        pos={s:i for i,s in enumerate(self.order)}
        self.masks=g["masks"];self.term=[];self.edges=[]
        require(g["states"][self.root]["tick"]==0,"root tick zero")
        for i,s in enumerate(g["states"]):
            t=s["tick"];mask=self.masks[i]
            require(type(t) is int and 0<=t<=6,"source tick range")
            require(len(mask)==6 and all(type(x) is bool for x in mask) and all(mask[a] for a in (0,4,5)),"complete legal mask")
            require(len(g["terminal"][i])==6 and len(g["edges"][i])==3,"graph complete payoff/action row")
            term=[dyadic(c.word(x)) for x in g["terminal"][i]]
            require(all(-1<=term[a]<=1 for a in (0,4,5)),"terminal range")
            self.term.append(term);out=[]
            for a,es in enumerate(g["edges"][i],1):
                require(len(es)<=3 and (bool(es)==mask[a]) and not (t==6 and es),"source branches")
                ee=[]
                for p,j,fee in es:
                    require(type(j) is int and 0<=j<self.n and g["states"][j]["tick"]==t+1 and pos[j]>pos[i],"one-tick DAG")
                    p=dyadic(c.word(p));fee=dyadic(c.word(fee))
                    require(0<=p<2 and 0<=fee<F(1,4),"probability/fee range")
                    ee.append((p,j,fee))
                if es: require(abs(sum((x[0] for x in ee),F(0))-1)*50000000000<=1,"exact graph mass")
                out.append(ee)
            self.edges.append(out)
    def values(self,policy):
        require(len(policy)==self.n and all(type(a) is int and 0<=a<6 and self.masks[i][a] for i,a in enumerate(policy)),"complete legal policy")
        v=[F(0)]*self.n
        for i in reversed(self.order):
            a=policy[i]
            v[i]=self.q(i,a,v)
        WORK["fraction_dp"]+=1
        return v
    def q(self,i,a,values):
        if a in (0,4,5): return self.term[i][a]
        return sum((p*(values[j]-fee) for p,j,fee in self.edges[i][a-1]),F(0))
class Records:
    def __init__(self,raw):
        require(raw.endswith(b"\n") and len(raw)<=64*1024*1024,"complete bounded JSONL output")
        lines=raw.splitlines()
        require(len(lines)<=50000 and all(0<len(x)<=65536 for x in lines),"bounded complete records")
        self.records=[c.strict(x) for x in lines];self.i=0
    def peek(self):
        require(self.i<len(self.records),"missing native record")
        return self.records[self.i]
    def take(self,expected):
        actual=self.peek();self.i+=1
        require(c.canonical(actual)==c.canonical(expected),"certificate mismatch at record "+str(self.i)+" kind "+str(expected.get("kind")))
        return actual
    def finish(self): require(self.i==len(self.records),"unknown or trailing native records")
def selection(cand):
    return {"keep":cand["keep"],"action":None if cand["keep"] else cand["action"],
            "bias_word":None if cand["keep"] else hx(cand["word"]),
            "exact_edit_squared_scaled_hex":format(cand["cost"],"x"),
            "exact_root":scalar(cand["root"])}
def better(a,b):
    if a["root"]!=b["root"]: return a["root"]>b["root"]
    if a["keep"]!=b["keep"]: return a["keep"]
    if a["cost"]!=b["cost"]: return a["cost"]<b["cost"]
    if a["keep"]: return a["action"]<b["action"]
    return (key(a["word"]),a["action"])<(key(b["word"]),b["action"])
def allcells(lo,hi,cuts):
    starts=sorted({lo}|{k for k in cuts if type(k) is int and lo<k<=hi})
    return [(a,(starts[j+1]-1 if j+1<len(starts) else hi)) for j,a in enumerate(starts)]
def verify(case,d,raw):
    graph=Graph(d["graph"]);n=graph.n;head=d["head"];baseactions=d["actions"];refs=d["scores"]
    require(len(head)==196 and all(len(row)==6 and row[0]==0 for row in refs),"complete head/scores")
    for i in range(n):
        require(dyadic(refs[i][4])==-dyadic(refs[i][5]) and -1<=dyadic(refs[i][4])<=1,"fixed terminal scores")
        require(first(refs[i],graph.masks[i])==baseactions[i],"reference legal-first actions")
    # Independent neural arithmetic is charged: three Q rows, with exact rounding.
    prefixes=[]
    for i,H in enumerate(d["H"]):
        p=[]
        for a in range(3):
            pref=prefix48(head[a*49:a*49+48],H)
            require(bias_score(pref,head[a*49+48])==d["logits"][i][a]==refs[i][a+1],"independent original Q words")
            p.append(pref)
        prefixes.append(p)
    base=graph.values(baseactions);records=Records(raw)
    records.take({"kind":"baseline_verified","schema":"hepta-known-DAG-single-bias-adapter-v1",
        "states":n,"arithmetic_control":8064,"root":graph.root,"exact_root":scalar(base[graph.root]),
        "policy":"".join(map(str,baseactions)),"all_original_reference_words_equal":True})
    keep={"keep":True,"action":0,"word":head[48],"cost":0,"root":base[graph.root],"actions":baseactions}
    winners=[keep,keep];family_reports=[];native_regions=0;native_region_dp=0;native_safety_dp=0;derived_calls=0
    radius=sum((scaled(w)**2 for w in head[:147]),0)
    for a in (1,2,3):
        centerword=head[(a-1)*49+48];center=key(centerword);origin=scaled(centerword)
        def cost(w): return (scaled(w)-origin)**2
        family_record=next((x for x in records.records[records.i:] if x.get("kind")=="family_complete"),None)
        require(family_record is not None and family_record.get("family_action")==a,"complete ordered family")
        lo=parsekey(family_record["first_key"]);hi=parsekey(family_record["last_key"])
        require(lo<=center<=hi and 4*cost(unkey(lo))<=radius and 4*cost(unkey(hi))<=radius,"exact full budget interval")
        if lo>MINKEY: require(4*cost(unkey(lo-1))>radius,"minimal feasible bias endpoint")
        if hi<MAXKEY: require(4*cost(unkey(hi+1))>radius,"maximal feasible bias endpoint")
        others=[first(refs[i],graph.masks[i],a) for i in range(n)]
        flags=[]
        for i in range(n):
            if not graph.masks[i][a]:
                flag=(False,True)
                expected={"kind":"safety","family_action":a,"state":i,"edited_legal":False,"edited_safe":False,"other_safe":True}
            else:
                alt=others[i] if baseactions[i]==a else a
                advantage=graph.q(i,alt,base)-base[i];safe=advantage>=0
                flag=(True,safe) if baseactions[i]==a else (safe,True)
                expected={"kind":"safety","family_action":a,"state":i,"edited_legal":True,
                          "edited_safe":flag[0],"other_safe":flag[1],"alternative_action":alt,
                          "exact_alternative_advantage":scalar(advantage)}
                native_safety_dp+=1
            records.take(expected);flags.append(flag)
        def winner(i,k):
            score=dyadic(bias_score(prefixes[i][a-1],unkey(k)));other=others[i]
            wins=score>dyadic(refs[i][other]) or (score==dyadic(refs[i][other]) and a<other)
            return a if graph.masks[i][a] and wins else other
        cuts=[]
        for i in range(n):
            record=records.peek()
            c.exact_fields(record,("kind","family_action","state","cut"))
            cut=record["cut"];firstwin=winner(i,lo)==a;lastwin=winner(i,hi)==a
            if firstwin: require(cut=="ALWAYS","always witness");expectedcut="ALWAYS"
            elif not lastwin: require(cut=="NEVER","never witness");expectedcut="NEVER"
            else:
                k=parsekey(cut);require(lo<k<=hi and winner(i,k)==a and winner(i,k-1)!=a,"exact adjacent threshold witness")
                expectedcut=k
            require(winner(i,center)==baseactions[i],"KEEP belongs to certified policy family")
            records.take({"kind":"switch","family_action":a,"state":i,"cut":cut})
            cuts.append(expectedcut)
        safe_lo,safe_hi=lo,hi
        for i,((sa,sj),cut) in enumerate(zip(flags,cuts)):
            chosen_a=(cut=="ALWAYS" or type(cut) is int and center>=cut)
            require(sa if chosen_a else sj,"baseline must satisfy its own exact advantage")
            if sa and sj: continue
            if sa:
                require(cut!="NEVER","no edited feasible safety branch")
                if type(cut) is int: safe_lo=max(safe_lo,cut)
            elif sj:
                require(cut!="ALWAYS","no other feasible safety branch")
                if type(cut) is int: safe_hi=min(safe_hi,cut-1)
            else: raise ValueError("neither action safe contradicts fixed KEEP")
        require(safe_lo<=center<=safe_hi,"safe interval must contain untouched KEEP")
        def policy_at(k):
            return [a if cut=="ALWAYS" or type(cut) is int and k>=cut else others[i] for i,cut in enumerate(cuts)]
        def candidate(l,h,root,policy):
            w=nearest(l,h,center)
            return {"keep":w==centerword,"action":a,"word":w,"cost":cost(w),"root":root,"actions":policy}
        full=[];family_best=keep;family_safe=keep
        intervals=allcells(lo,hi,cuts)
        require(len(intervals)<=n+1,"finite-policy family bound")
        for j,(l,h) in enumerate(intervals):
            w=nearest(l,h,center);policy=policy_at(key(w))
            if policy==baseactions: root=base[graph.root]
            else: root=graph.values(policy)[graph.root];native_region_dp+=1
            cand=candidate(l,h,root,policy)
            records.take({"kind":"region","family_action":a,"index":j,"first_key":hx(l),"last_key":hx(h),
                "representative_word":hx(w),"exact_edit_squared_scaled_hex":format(cost(w),"x"),
                "policy":"".join(map(str,policy)),"exact_root":scalar(root)})
            if better(cand,family_best): family_best=cand
            full.append((l,h,root,policy))
        for j,(l,h) in enumerate(allcells(safe_lo,safe_hi,cuts)):
            w=nearest(l,h,center);k=key(w)
            matches=[(ix,item) for ix,item in enumerate(full) if item[0]<=k<=item[1]]
            require(len(matches)==1,"safe region belongs to unique complete family region")
            ix,item=matches[0];policy=policy_at(k);require(policy==item[3],"safe policy identity")
            cand=candidate(l,h,item[2],policy)
            records.take({"kind":"safe_region","family_action":a,"index":j,"full_region_index":ix,
                "first_key":hx(l),"last_key":hx(h),"representative_word":hx(w),
                "exact_edit_squared_scaled_hex":format(cost(w),"x"),"policy":"".join(map(str,policy)),
                "exact_root":scalar(cand["root"])})
            if better(cand,family_safe): family_safe=cand
        records.take({"kind":"family_complete","family_action":a,"first_key":hx(lo),"last_key":hx(hi),
            "safe_first_key":hx(safe_lo),"safe_last_key":hx(safe_hi),
            "radius_four_scaled_hex":format(radius,"x"),"all_regions":len(full),
            "unrestricted":selection(family_best),"all_state_safe":selection(family_safe)})
        for j,choice in enumerate((family_best,family_safe)):
            if better(choice,winners[j]): winners[j]=choice
        calls=3*n
        for cut in cuts:
            if type(cut) is int:
                l,h=lo,hi
                while l<h:
                    mid=(l+h)//2;calls+=1
                    if mid>=cut:h=mid
                    else:l=mid+1
                calls+=2
        derived_calls+=calls;native_regions+=len(full)
        family_reports.append({"action":a,"all_policy_regions":len(full),"switches":sum(type(x) is int for x in cuts),
            "unrestricted":selection(family_best),"all_state_safe":selection(family_safe),
            "budget_first_key":hx(lo),"budget_last_key":hx(hi),"safe_first_key":hx(safe_lo),"safe_last_key":hx(safe_hi)})
    selected={};unique_heads=[];models={};edited_final=0
    for mode,chosen in zip(MODES,winners):
        new=head.copy()
        if not chosen["keep"]:new[(chosen["action"]-1)*49+48]=chosen["word"]
        old=next((x for x in unique_heads if x["head"]==new),None)
        if old is not None:
            require(chosen["actions"]==old["policy"] and chosen["root"]==old["root"],"duplicate head semantic identity")
            if mode==MODES[1]:require(old["negative"]==0,"safe duplicate cannot degrade")
            records.take({"kind":"selected_alias","mode":mode,"same_stored_head_as_mode":old["mode"],
                          "negative_state_count":old["negative"],"selection":selection(chosen)})
            selected[mode]={**selection(chosen),"negative_state_count":old["negative"],"same_stored_head_as_mode":old["mode"]}
            models[mode]=models[old["mode"]]
            continue
        logits=[x.copy() for x in d["logits"]];scores=[x.copy() for x in refs]
        if new!=head:
            edited_final+=1;a=chosen["action"]
            for i in range(n):
                z=bias_score(prefixes[i][a-1],chosen["word"])
                logits[i][a-1]=z;scores[i][a]=z
        policy=[first(scores[i],graph.masks[i]) for i in range(n)]
        require(policy==chosen["actions"],"actual stored bias independent actions")
        values=base if new==head else graph.values(policy)
        require(values[graph.root]==chosen["root"] and values[graph.root]>=base[graph.root],"selected exact root and KEEP safeguard")
        negative=sum(v<b for v,b in zip(values,base))
        if mode==MODES[1]:require(negative==0,"all-state safe values")
        for i in range(n):
            records.take({"kind":"selected_state","mode":mode,"state":i,"logits4_words":list(map(hx,logits[i])),
                "scores6_words":list(map(hx,scores[i])),"action":policy[i],"exact_value":scalar(values[i]),
                "exact_gain":scalar(values[i]-base[i])})
        records.take({"kind":"selected_complete","mode":mode,"head196_words":list(map(hx,new)),
            "selection":selection(chosen),"negative_state_count":negative,
            "candidate_actions_from_actual_stored_head":True,"exact_fullhead_budget_checked":True,
            "other_195_words_and_B49_protected":True})
        distance=sum(((scaled(a)-scaled(b))**2 for a,b in zip(new,head)),0)
        require(4*distance<=radius and new[147:]==head[147:] and sum(a!=b for a,b in zip(new,head))<=1,
                "complete actual stored word budget and protected B")
        candidate=copy.deepcopy(d["model"])
        for a in range(4):
            row=[struct.unpack("<d",struct.pack("<Q",w))[0] for w in new[a*49:(a+1)*49]]
            candidate["network"]["w2"][a]=row[:48];candidate["network"]["b2"][a]=row[48]
        modelbytes=c.canonical(candidate);restored=c.strict(modelbytes)
        identity,rawhead=contract.model_identity(restored,case["fit"])
        require(contract.same_nonhead(d["identity"],identity) and c.words(rawhead)==new,
                "serialized full candidate numeric/nonhead identity")
        models[mode]=modelbytes
        selected[mode]={**selection(chosen),"negative_state_count":negative,
            "root_gain":scalar(values[graph.root]-base[graph.root]),
            "full_candidate_bytes":len(modelbytes),"full_candidate_sha256":c.sha(modelbytes),
            "head_f64_le_sha256":c.sha(rawhead),"changed_words":sum(a!=b for a,b in zip(new,head))}
        unique_heads.append({"head":new,"policy":policy,"root":chosen["root"],"mode":mode,"negative":negative})
    expected_work={"native_head_state_rows":n*(1+edited_final),"prefix48_calls":4*n*(1+edited_final),
        "prefix48_multiplications":192*n*(1+edited_final),"final_bias_score_calls":4*n*(1+edited_final),
        "sigmoid_calls":n*(1+edited_final),"preparation_bias_score_calls":3*n,
        "threshold_bias_score_calls_derived_from_successful_exact_cut_paths":derived_calls,
        "exact_dp_started":1+native_safety_dp+native_region_dp+edited_final,
        "exact_dp_completed":1+native_safety_dp+native_region_dp+edited_final,
        "full_policy_regions":native_regions,"hidden_forwards":0,"new_graphs":0,
        "new_entropy":0,"on_failure_completed_counters_are_lower_bounds":True}
    records.take({"kind":"COMPLETE","all_three_families_exhausted":True,
        "unrestricted":selection(winners[0]),"all_state_safe":selection(winners[1]),"work":expected_work})
    records.finish()
    return {"status":"PASS","fit":case["fit"],"old_GEN_world":case["old_GEN_world"],"states":n,
        "baseline_exact_root":scalar(base[graph.root]),"family_reports":family_reports,
        "selected":selected,"native_work_recomputed":expected_work,
        "reader_work":dict(WORK),"claim_scope":"Known complete stored-DAG instance-conditioned adaptation; not unknown-world fixed-head generalization.",
        "new_graphs":0,"new_entropy":0,"hidden_forwards":0},models
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--case",type=int,required=True);ap.add_argument("--native-output",required=True)
    ap.add_argument("--native-output-sha256",required=True);ap.add_argument("--destination",required=True);args=ap.parse_args()
    start=time.process_time();wall=time.monotonic()
    raw=c.read_file(args.protocol,1024*1024);require(c.sha(raw)==args.protocol_sha256,"frozen complete protocol")
    protocol=c.strict(raw);require(args.case in (0,1),"fixed two-case index");case=protocol["cases"][args.case]
    d=c.load_case(case,contract);wire=c.make_wire(d)
    require(len(wire)==case["native_input"]["bytes"] and c.sha(wire)==case["native_input"]["sha256"],"independent original inputs to wire binding")
    native=c.read_file(args.native_output,64*1024*1024)
    require(c.sha(native)==args.native_output_sha256,"complete observed native output pin")
    result,models=verify(case,d,native)
    dest=Path(args.destination);dest.mkdir(mode=0o700,exist_ok=False)
    pins={}
    for mode,data in models.items():pins[mode]=c.put(dest/(mode+".MODEL.json"),data)
    # Re-read all bound originals after verification; preserve inputs, never mutate anchors.
    d2=c.load_case(case,contract);require(c.make_wire(d2)==wire,"original inputs unchanged at completion")
    result.update({"schema":"hepta-single-bias-independent-Fraction-reader-v1",
        "protocol_sha256":args.protocol_sha256,"native_output_sha256":args.native_output_sha256,
        "candidate_full_models":pins,"cpu_seconds":time.process_time()-start,
        "wall_seconds":time.monotonic()-wall,"reader_neural_work_is_charged_not_zero":True})
    p=c.put(dest/"RESULT.json",c.canonical(result));print(json.dumps(p,sort_keys=True),flush=True)
if __name__=="__main__":main()
