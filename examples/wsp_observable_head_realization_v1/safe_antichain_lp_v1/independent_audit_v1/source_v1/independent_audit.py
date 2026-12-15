"""Independent safe-antichain certificate and necessity audit; stdlib, no producer imports."""
import argparse,collections,gzip,hashlib,io,json,math,os,resource,shutil,signal,stat,struct,sys,time,zipfile
from pathlib import Path
from fractions import Fraction as F
C=collections.Counter()
def need(ok,msg):
    C["checks_attempted"]+=1
    if not ok:raise ValueError(msg)
    C["checks_passed"]+=1
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def rec(b):return {"bytes":len(b),"sha256":sha(b)}
def parse(b):
    def pairs(xs):
        x={}
        for k,v in xs:
            need(k not in x,"duplicate JSON key");x[k]=v
        return x
    def bad(_):raise ValueError("nonfinite JSON")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def stable(s):return s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns
def raw_file(path,pin,cap=16*1024*1024):
    C["pinned_file_reads_started"]+=1
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_size==pin["bytes"]<=cap,"pinned extent")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        need(stable(st)==stable(os.fstat(fd)) and rec(b)==pin,"pinned stable bytes")
        C["pinned_file_reads_completed"]+=1;C["pinned_file_bytes"]+=len(b)
        return b
    finally:os.close(fd)
def fraction(x):
    need(type(x) is str and 0<len(x)<8192,"bounded rational text")
    f=F(x);need(str(f)==x and max(f.numerator.bit_length(),f.denominator.bit_length())<16384,"canonical rational")
    return f
def fword(x):
    need(type(x) in (float,int) and math.isfinite(float(x)),"finite source word")
    z=float(x)
    if type(x) is int:need(int(z)==x,"exact integer-to-F64")
    return F.from_float(z)
def word(x):return struct.pack("<d",float(x))
class Output:
    def __init__(self,path,cap):
        self.root=Path(path);self.root.mkdir(exist_ok=False);(self.root/"private").mkdir()
        self.files={};self.total=0;self.cap=cap
    def save(self,name,obj):
        b=(canon(obj)+"\n").encode()
        need(name not in self.files and self.total+len(b)<=self.cap,"bounded create-only evidence")
        fd=os.open(self.root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(os.dup(fd),"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
        finally:os.close(fd)
        self.files[name]=rec(b);self.total+=len(b);return self.files[name]
def bounded_gzip(packed,cap):
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as f:b=f.read(cap+1)
    need(len(b)<=cap,"bounded gzip decode")
    C["gzip_decodes"]+=1;C["gzip_uncompressed_bytes"]+=len(b)
    return b

def selected_rows(plan,pins,check):
    root=Path(plan["paths"]["LP_output"]);pp=pins["LP_output_files"]
    read=lambda n:parse(raw_file(root/n,pp[n]))
    result=read("RESULTS.json");manifest=read("OUTPUT_MANIFEST.json")
    assembly=read("ROW_ASSEMBLY.json")["report"]
    for n in ("RESULTS.json","ROW_ASSEMBLY.json","private/ORIGINAL_EXACT_DUAL.json",
              "private/ORIGINAL_FILTERED_ROWS.jsonl.gz","private/SOLVER_RETURN.json",
              "private/SAFE_ACTIONS.json.gz"):
        need(manifest["files"][n]==pp[n],"original output manifest chain")
    need(result["request_id"]==plan["LP_request_id"] and
         result["source_seal"]["sha256"]==plan["LP_source_seal"],"frozen LP owner")
    need(result["status"]=="CHOSEN_SAFE_WITNESS_CLOSED_COMPARISON_BOX_EXCLUDED" and
         result["encoding"] is None and result["accepted"] is False and
         result["counts"]["actual_HiGHS_h_run_attempts"]==1 and
         result["counts"]["candidate_encodings_started"]==
         result["counts"]["complete_original_Actor_calls"]==0,
         "original chosen-witness negative result preserved")
    need(assembly==result["row_assembly"] and assembly["rows"]==15645 and
         assembly["deleted_safe_rival_pairs"]==3376,"original filtered system")
    dual=read("private/ORIGINAL_EXACT_DUAL.json");solver=read("private/SOLVER_RETURN.json")
    need(result["exact_dual"]=={k:v for k,v in dual.items() if k not in ("q","support")},
         "original public/private dual chain")
    support=dual["support"];need(len(support)==38,"fixed38 support")
    rows=solver["row_dual"]
    need(len(rows)==15645 and all(type(v) in (int,float) and math.isfinite(float(v))
         for v in rows),"original raw dual proposal extent")
    positives=[i for i,v in enumerate(rows) if v>0]
    C["numeric_proposal_row_duals_inspected"]=len(rows)
    expected=sorted(positives,key=lambda i:(-float(rows[i]),i))[:1024]
    need([s["row"] for s in support]==expected and len(positives)==38,
         "original deterministic positive support")
    total=sum((F.from_float(float(rows[i])) for i in expected),F(0))
    need(total==fraction(dual["normalization_raw_sum_exact"]) and total>0,
         "independent raw normalization")
    for s in support:
        need(word(float.fromhex(s["solver_row_dual_word"]))==word(rows[s["row"]]),
             "raw multiplier word")
        need(fraction(s["mu_exact"])==F.from_float(float(rows[s["row"]]))/total>0,
             "exact positive normalized mu")
    need(sum((fraction(s["mu_exact"]) for s in support),F(0))==1 and
         dual["normalized_row_sum_exact"]=="1" and dual["cap_only_mass_exact"]=="0",
         "exact simplex mass")
    raw=raw_file(root/"private/ORIGINAL_FILTERED_ROWS.jsonl.gz",
                 pp["private/ORIGINAL_FILTERED_ROWS.jsonl.gz"])
    unpacked=bounded_gzip(raw,32*1024*1024)
    need(len(unpacked)==assembly["uncompressed_bytes"] and
         sha(unpacked)==assembly["uncompressed_sha256"],"original logical row table")
    lines=unpacked.splitlines();need(len(lines)==15645,"complete row-table extent")
    chosen={}
    for s in support:
        check();r=parse(lines[s["row"]]);C["selected_row_JSON_decodes"]+=1
        for k in ("row","flat","location","target","competitor","strict"):
            need(r[k]==s[k],"selected original row identity")
        need(fraction(r["m_exact"])==fraction(s["original_m_exact"]),
             "recorded margin identity")
        chosen[s["row"]]=r
    safe_raw=raw_file(root/"private/SAFE_ACTIONS.json.gz",pp["private/SAFE_ACTIONS.json.gz"])
    safe=parse(bounded_gzip(safe_raw,32*1024*1024))
    need(safe["schema"]=="fixed-tick5-common-safe-actions-v1" and
         safe["all_outside_T_actions_fixed_to_A"] is True and
         safe["safety_not_deployment_input"] is True and len(safe["worlds"])==32,
         "original safe-action contract")
    index={}
    for world in safe["worlds"]:
        need(world["world"] not in index,"unique safe-table world")
        items={}
        for r in world["rows"]:
            need(type(r["state"]) is int and r["state"] not in items and r["tick"]==5,
                 "unique safe-table tick5 state")
            items[r["state"]]=r;C["saved_safe_table_rows_indexed"]+=1
        index[world["world"]]=items
    need(C["saved_safe_table_rows_indexed"]==4529,"complete saved safe-table extent")
    return result,dual,support,chosen,index

def coefficient(h,a,b):
    q=[F(0)]*147
    for action,sign in ((a,1),(b,-1)):
        if action in (1,2,3):
            for k in range(49):q[(action-1)*49+k]+=sign*h[k]
    return q

def safe_state(inp,values,i,A,record,check):
    n=len(inp["states"]);mask=inp["masks"][i]
    need(inp["states"][i]["tick"]==5 and record["state"]==i and
         record["tick"]==5 and record["A_action"]==A,"selected safe record identity")
    advantages={};details={};occupancy={}
    for law in ("learned","independent"):
        check();raw=inp["raw"][law];saved=values[law]
        need(set(raw)=={"edges","terminal_rewards","posterior","probability_sum_error_max"} and
             all(len(raw[k])==n for k in ("edges","terminal_rewards","posterior")),
             "original four-key law extents")
        diagnostic=raw["probability_sum_error_max"]
        need(type(diagnostic) in (int,float) and math.isfinite(float(diagnostic)) and
             diagnostic>=0,"original mass diagnostic metadata")
        va=saved["values"]["normalized"]["A"];da=saved["occupancy"]["A"]
        need(len(va)==len(da)==len(saved["actions"]["A"])==n and
             saved["actions"]["A"][i]==A,"retained A value/action extent")
        vi=fraction(va[i]);di=fraction(da[i])
        need(0<=di<=1 and di==fraction(record["A_root_occupancy_exact"][law]),
             "selected retained occupancy word")
        occupancy[law]=di
        tr,er=raw["terminal_rewards"][i],raw["edges"][i]
        need(len(tr)==6 and len(er)==3 and fword(tr[0])==0,"original action storage")
        adv=[None]*6;proof=[]
        for a in range(6):
            check()
            if not mask[a]:
                if a in (1,2,3):need(not er[a-1],"illegal continuation empty")
                continue
            if a in (0,4,5):
                val=fword(tr[a])-vi
                evidence={"action":a,"terminal_reward_exact":str(fword(tr[a])),
                          "baseline_value_exact":str(vi),"advantage_exact":str(val)}
            else:
                edges=er[a-1];need(type(edges) is list and 0<len(edges)<=64,
                                    "bounded legal continuation")
                triples=[];mass=F(0)
                for edge in edges:
                    need(type(edge) in (list,tuple) and len(edge)==3,"original edge triple")
                    p,j,fee=edge
                    need(type(j) is int and i<j<n and
                         inp["states"][j]["tick"]==inp["states"][i]["tick"]+1,
                         "strict original one-tick edge")
                    pp,ff=fword(p),fword(fee)
                    need(pp>=0 and ff>=0,"nonnegative original probability and fee")
                    vj=fraction(va[j]);mass+=pp;triples.append((pp,j,ff,vj))
                    C["selected_source_edges_rationalized"]+=1
                    need(C["selected_source_edges_rationalized"]<=14592,"frozen edge cap")
                need(mass>0,"positive original row probability mass")
                # Independent combined expectation, not producer b + P*V implementation.
                val=sum((pp*(vj-fee) for pp,j,fee,vj in triples),F(0))/mass-vi
                C["selected_edge_value_fee_products"]+=len(triples)
                evidence={"action":a,"raw_probability_mass_exact":str(mass),
                   "baseline_value_exact":str(vi),"advantage_exact":str(val),
                   "edges":[{"raw_p_exact":str(pp),"successor":j,"fee_exact":str(fee),
                             "successor_A_value_exact":str(vj)}
                            for pp,j,fee,vj in triples]}
            adv[a]=val;proof.append(evidence);C["selected_one_step_advantage_rows"]+=1
            need(C["selected_one_step_advantage_rows"]<=456,"frozen advantage cap")
        need(adv[A]==0,"selected baseline Bellman residual zero")
        need([None if v is None else str(v) for v in adv]==record["advantages_exact"][law],
             "independently rebuilt every selected legal action advantage")
        C["selected_baseline_residuals_checked"]+=1
        advantages[law]=adv;details[law]=proof
    S=[a for a in range(6) if mask[a] and all(advantages[l][a]>=0 for l in advantages)]
    need([a in S for a in range(6)]==record["safe"] and A in S,
         "independent common safe intersection")
    C["selected_safe_states_rebuilt"]+=1
    return S,{"laws":details,"common_safe_actions":S,
              "retained_A_occupancy_exact":{l:str(v) for l,v in occupancy.items()}}
def rebuild(plan,pins,dual,support,table,saved_safe,check):
    ip=pins["original_inputs"];cb=pins["cache_binding"]
    base=Path(plan["paths"]["capture_root"])
    capture=parse(raw_file(base/"RESULTS.json",cb["RESULTS.json"]))
    cm=parse(raw_file(base/"OUTPUT_MANIFEST.json",cb["OUTPUT_MANIFEST.json"]))
    need(capture["request_id"]==cb["request_id"] and
         capture["source_seal"]["sha256"]==cb["source_seal_sha256"] and
         capture["status"]=="BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE" and
         capture["profile"]==cb["profile"],"successful fixed local capture owner")
    cc=capture["counts"]
    need(cc["complete_A_predict_calls_returned"]==cc["actual_word_gated_rows"]==
         cc["hidden_rows_copied"]==15066 and not capture["same_old_internal_H_claim"],
         "original complete baseline observational gate, not old hidden identity")
    reports={r["world"]:r for r in capture["worlds"]}
    offsets={};n=0
    for r in capture["worlds"]:offsets[r["world"]]=n;n+=r["states"]
    need(n==15066 and len(reports)==32,"complete capture state extent")
    raw_file(plan["paths"]["original_manifest"],ip["original_manifest"])
    witness=parse(raw_file(plan["paths"]["witness"],ip["witness"]))
    need(witness["action"]==1 and witness["fixed_tick"]==5 and
         len(witness["members"])==1 and witness["members"][0]["world"]=="iid_00" and
         witness["members"][0]["state_index"]==245,"same preselected single witness")
    pp=raw_file(plan["paths"]["parent_gzip"],ip["parent_gzip"])
    parent=parse(bounded_gzip(pp,2*1024*1024));C["parent_checkpoint_decodes"]+=1
    need(rec(canon(parent).encode())==ip["parent_canonical"],
         "original complete parent canonical identity")
    w,bias=parent["network"]["w2"],parent["network"]["b2"]
    need(len(w)==len(bias)==4 and all(len(x)==48 for x in w),
         "four48-weight rows with four separate biases")
    theta=[[fword(x) for x in w[r]]+[fword(bias[r])] for r in range(3)]
    C["parent_Q_words_rationalized"]=147
    byworld=collections.defaultdict(list)
    for s in support:
        world,i=s["location"]
        need(world in reports and type(i) is int and 0<=i<reports[world]["states"] and
             s["flat"]==offsets[world]+i,"support global/local state identity")
        byworld[world].append(s)
    states={};rows={};q=[F(0)]*147;beta=F(0);R=F(1,16)
    role_counts=collections.Counter();necessity_counts=collections.Counter()
    action_pairs=collections.Counter();split_counts=collections.Counter();tick_counts=collections.Counter()
    strict_count=0;strict_mass=F(0);unresolved={};singleton_states=dominated_states=0
    fd=os.open(plan["paths"]["private_zip"],os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_size==ip["private_zip"]["bytes"],
             "original ZIP extent")
        hh=hashlib.sha256()
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                check();v=f.read(1024*1024)
                if not v:break
                hh.update(v);C["original_ZIP_bytes_hashed"]+=len(v)
        need(hh.hexdigest()==ip["private_zip"]["sha256"],"original complete ZIP SHA")
        with os.fdopen(os.dup(fd),"rb") as fp:
            fp.seek(0)
            with zipfile.ZipFile(fp) as z:
                need(len(z.infolist())==192 and len(set(z.namelist()))==192,
                     "original unique192 members")
                def member(name):
                    pin=ip["selected_files"][name];info=z.getinfo(name)
                    need(info.file_size==pin["bytes"]<=16*1024*1024 and not info.is_dir(),
                         "bounded selected original member")
                    with z.open(name) as f:raw=f.read(pin["bytes"]+1)
                    need(rec(raw)==pin,"selected original member SHA")
                    C["original_member_decompressions"]+=1
                    C["original_member_bytes"]+=len(raw)
                    need(C["original_member_decompressions"]<=128 and
                         C["original_member_bytes"]<=41092689,"frozen original input cap")
                    return parse(raw)
                for world,selected in byworld.items():
                    check();report=reports[world];n=report["states"]
                    hn,yn=f"private/{world}.H49.f64",f"private/{world}.target.i64"
                    need(cb["files"][hn]==cm["files"][hn]==report["H"] and
                         cb["files"][yn]==cm["files"][yn]==report["target"],
                         "capture H and target identity chains")
                    hr=raw_file(base/hn,cb["files"][hn]);yr=raw_file(base/yn,cb["files"][yn])
                    need(len(hr)==n*49*8 and len(yr)==n*8,"fixed raw cache extents")
                    inp=member(f"private/{world}/INPUTS.json")
                    old=member(f"private/{world}/FORWARD.json")
                    C["retained_INPUTS_JSON_decodes"]+=1
                    C["retained_FORWARD_JSON_decodes"]+=1
                    C["incidental_raw_graph_JSON_objects_decoded"]+=2
                    need(set(inp["raw"])=={"learned","independent"} and
                         len(inp["states"])==len(inp["masks"])==len(inp["state_keys"])==
                         len(old["scores"]["A"])==len(old["actions"]["A"])==n,
                         "same original state and graph extents")
                    need(sha(canon(inp["state_keys"]).encode())==report["state_order_sha256"],
                         "H row order linked to original states")
                    # Only worlds with a selected tick5 row need retained VALUES.
                    selected_indices=sorted({s["location"][1] for s in selected})
                    need(len(selected_indices)<=38,"fixed support state cap")
                    values={}
                    if any(inp["states"][i]["tick"]==5 for i in selected_indices):
                        for law in ("learned","independent"):
                            values[law]=member(f"private/{world}/{law}_VALUES.json")
                            C["retained_VALUES_JSON_decodes"]+=1
                    C["selected_worlds"]+=1
                    for i in selected_indices:
                        check();state=inp["states"][i];mask=inp["masks"][i]
                        need(canon(state)==inp["state_keys"][i] and
                             type(state["tick"]) is int and 0<=state["tick"]<=6 and
                             len(mask)==6 and all(type(v) is bool for v in mask),
                             "selected original state, tick, and typed legal mask")
                        A=old["actions"]["A"][i];stored=old["scores"]["A"][i]
                        need(type(A) is int and 0<=A<6 and mask[A] and len(stored)==6 and
                             all(type(v) in (int,float) and math.isfinite(float(v)) for v in stored),
                             "selected original A action and six score words")
                        winner=None
                        for a in range(6):
                            if mask[a] and (winner is None or float(stored[a])>float(stored[winner])):
                                winner=a
                        need(winner==A,"original recorded first-index action")
                        fixed=world=="iid_00" and i==245
                        label=struct.unpack_from("<q",yr,8*i)[0];C["target_words_decoded"]+=1
                        need(label==(1 if fixed else A),"unchanged frozen single-target labels")
                        if fixed:
                            need(A==3 and state["tick"]==5 and
                                 sha(inp["state_keys"][i].encode())==
                                 witness["members"][0]["state_key_sha256"],"fixed target original identity")
                        hraw=hr[i*49*8:(i+1)*49*8];hv=struct.unpack("<49d",hraw)
                        need(all(math.isfinite(v) and abs(v)<=1 for v in hv[:48]) and
                             word(hv[48])==word(1.0),"finite captured hidden plus exact bias1")
                        h=[F.from_float(v) for v in hv]
                        C["H_rows_decoded"]+=1;C["H_words_decoded"]+=49
                        need(C["H_rows_decoded"]<=38,"fixed H decoding cap")
                        scores=[None]*6
                        for a in range(6):
                            if not mask[a]:continue
                            if a in (0,4,5):scores[a]=fword(stored[a])
                            else:
                                total=F(0)
                                for k in range(48):
                                    total+=theta[a-1][k]*h[k]
                                    C["independent_parent_products"]+=1
                                scores[a]=total+theta[a-1][48]
                                C["independent_parent_readouts"]+=1
                        role="target" if fixed else "outside_T" if state["tick"]!=5 else "non_target_T"
                        S=None;safeproof=None;dominance=[];undominated=[]
                        if state["tick"]==5:
                            need(i in saved_safe[world],"selected original tick5 record")
                            S,safeproof=safe_state(inp,values,i,A,saved_safe[world][i],check)
                            if fixed:
                                need(1 in S,"fixed target common-safe WAIT")
                                for law in ("learned","independent"):
                                    av=fraction(saved_safe[world][i]["advantages_exact"][law][1])
                                    ov=fraction(saved_safe[world][i]["A_root_occupancy_exact"][law])
                                    need(av>0 and ov>0 and
                                         av==fraction(witness["members"][0]["laws"][law]["advantage_exact"]) and
                                         ov==fraction(witness["members"][0]["laws"][law]["baseline_root_occupancy_exact"]),
                                         "same fixed positive witness contribution")
                        if role=="non_target_T":
                            for a in S:
                                if a==A:continue
                                coeff=coefficient(h,A,a)
                                norm=sum(map(abs,coeff),F(0));m=scores[A]-scores[a]
                                lo,hi=m-R*norm,m+R*norm
                                closed=lo>=0
                                first=lo>0 if a<A else lo>=0
                                item={"alternative_safe_action":a,"A_minus_safe_parent_margin_exact":str(m),
                                      "coefficient_L1_exact":str(norm),"box_min_exact":str(lo),
                                      "box_max_exact":str(hi),"nominal_radius_exact":str(R),
                                      "A_score_weakly_dominates_whole_box":closed,
                                      "A_first_index_beats_alternative_whole_box":first}
                                dominance.append(item)
                                if not closed:undominated.append(a)
                                C["safe_alternative_box_bounds"]+=1
                                need(C["safe_alternative_box_bounds"]<=190,"fixed alternative bound cap")
                            if len(S)==1:
                                classification="SINGLETON_SAFE_A_NECESSARY_CLOSED";singleton_states+=1
                            elif not undominated:
                                classification="A_SCORE_DOMINATES_ALL_SAFE_NECESSARY_CLOSED";dominated_states+=1
                            else:classification="NECESSITY_UNRESOLVED_MULTIPLE_SAFE_NOT_A_DOMINATED"
                        elif role=="target":classification="TARGET_FIXED_WAIT_NECESSARY_CLOSED"
                        else:classification="OUTSIDE_T_FIXED_A_NECESSARY_CLOSED"
                        necessary=not classification.startswith("NECESSITY_UNRESOLVED")
                        key=world+":"+str(i)
                        states[key]={"world":world,"state_index":i,"flat":offsets[world]+i,
                           "original_state":state,"state_key_sha256":sha(inp["state_keys"][i].encode()),
                           "original_mask":mask,"A_action":A,"frozen_target_label":label,
                           "role":role,"H49_words_hex":hraw.hex(),"H_source":cb["files"][hn],
                           "target_source":cb["files"][yn],"original_machine_scores_hex":[float(v).hex() for v in stored],
                           "reference_legal_scores_exact":[None if v is None else str(v) for v in scores],
                           "common_safe_actions":S,"safe_set_reconstruction":safeproof,
                           "safe_alternative_box_bounds":dominance,
                           "not_certified_A_dominated_safe_alternatives":undominated,
                           "necessity_class":classification,"closed_row_necessity_proven":necessary,
                           "alternative_feasibility_proven":False,
                           "all_safe_alternatives_first_index_dominated":(
                               all(x["A_first_index_beats_alternative_whole_box"] for x in dominance)
                               if role=="non_target_T" else None)}
                        if not necessary:
                            unresolved[key]={"world":world,"state_index":i,"A_action":A,
                               "safe_actions":S,"not_certified_A_dominated_safe_alternatives":undominated,
                               "safe_action_count":len(S),"not_certified_dominated_count":len(undominated),
                               "supported_rows":[],"alternative_global_feasibility_proven":False}
                        for s in (x for x in selected if x["location"][1]==i):
                            row=table[s["row"]];y,j=s["target"],s["competitor"]
                            need(type(y) is int and type(j) is int and 0<=y<6 and 0<=j<6 and
                                 y!=j and mask[y] and mask[j] and
                                 (y in (1,2,3) or j in (1,2,3)),"original legal variable comparison")
                            need(y==label and s["strict"] is (j<y) and row["strict"] is (j<y),
                                 "frozen witness and first-index strict flag")
                            expectedrole=("safe-A-witness-versus-unsafe" if role=="non_target_T"
                                          else "full-target-or-outside")
                            need(row["role"]==expectedrole,"original filter role")
                            if role=="non_target_T":
                                need(y==A and A in S and j not in S,"A safe witness versus unsafe action")
                            m=scores[y]-scores[j];mu=fraction(s["mu_exact"])
                            need(m==fraction(s["original_m_exact"])==fraction(row["m_exact"]),
                                 "independently rebuilt original margin")
                            coeff=coefficient(h,y,j);beta+=mu*m
                            for k,v in enumerate(coeff):
                                if v:
                                    q[k]+=mu*v;C["independent_dual_nonzero_products"]+=1
                            rows[s["row"]]={"original_support":s,"state_key":key,
                               "independent_target_score_exact":str(scores[y]),
                               "independent_competitor_score_exact":str(scores[j]),
                               "original_m_exact":str(m),"mu_exact":str(mu),"first_index_strict":j<y,
                               "role":role,"necessity_class":classification,
                               "closed_row_necessity_proven":necessary}
                            role_counts[role]+=1;necessity_counts[classification]+=1
                            action_pairs[str(y)+"->"+str(j)]+=1;split_counts[world.split("_")[0]]+=1
                            tick_counts[str(state["tick"])]+=1
                            strict_count+=int(j<y);strict_mass+=mu if j<y else F(0)
                            if not necessary:unresolved[key]["supported_rows"].append(s["row"])
                            C["supported_constraints_rebuilt"]+=1
                    del inp,old,values,hr,yr
        need(stable(st)==stable(os.fstat(fd)),"original ZIP stable through whole audit")
    finally:os.close(fd)
    need(C["supported_constraints_rebuilt"]==len(rows)==38 and
         C["independent_parent_products"]<=5472 and
         C["independent_dual_nonzero_products"]<=3724,"fixed sparse arithmetic caps")
    norm=sum(map(abs,q),F(0))
    need(len(dual["q"])==147 and q==[fraction(x) for x in dual["q"]],
         "independent from-zero complete147 q")
    need(beta==fraction(dual["weighted_original_rhs_exact"]) and
         norm==fraction(dual["residual_L1_exact"]),"independent beta and residual norm")
    radii={"work":F(134217727,2147483648),"actual":F(268435455,4294967296),"nominal":R}
    bounds={}
    for name,radius in radii.items():
        need(radius==fraction(dual["R_"+name+"_exact"]),"frozen radius "+name)
        u=beta+radius*norm;bounds[name]=str(u)
        need(min(F(1),u)==fraction(dual["upper_"+name+"_exact"]),
             "exact original upper "+name)
        if name!="nominal":
            need(u==fraction(dual["upper_"+name+"_uncapped_exact"]),"uncapped original upper")
    U=beta+R*norm;need(U<0,"original chosen-witness closed-comparison negative certificate")
    allnecessary=not unresolved
    option_count=sum(r["safe_action_count"] for r in unresolved.values())
    alternative_count=sum(r["not_certified_dominated_count"] for r in unresolved.values())
    branch_product=1
    for r in unresolved.values():branch_product*=r["safe_action_count"]
    public={"supported_rows":38,"unique_supported_states":len(states),"selected_worlds":len(byworld),
      "role_support_counts":dict(role_counts),"necessity_support_counts":dict(necessity_counts),
      "split_support_counts":dict(split_counts),"tick_support_counts":dict(tick_counts),
      "target_to_competitor_index_counts":dict(action_pairs),"strict_support_rows":strict_count,
      "strict_support_mass_exact":str(strict_mass),"beta_exact":str(beta),
      "residual_L1_exact":str(norm),"q_nonzero_coordinates":sum(x!=0 for x in q),
      "uncapped_upper_by_radius_exact":bounds,"R_nominal_exact":str(R),
      "U_nominal_exact":str(U),"U_nominal_float_display":float(U),
      "all_positive_support_closed_rows_necessary_for_fixed_target_safe_OR":allnecessary,
      "fixed_target_safe_OR_reference_box_excluded":allnecessary,
      "chosen_A_witness_reference_closed_domain_excluded":True,
      "singleton_safe_non_target_supported_states":singleton_states,
      "multiple_safe_all_A_score_dominated_supported_states":dominated_states,
      "unresolved_supported_state_count":len(unresolved),
      "unresolved_supported_row_count":sum(len(x["supported_rows"]) for x in unresolved.values()),
      "unresolved_state_safe_action_options_sum":option_count,
      "not_certified_A_dominated_safe_alternatives_sum":alternative_count,
      "unresolved_state_local_option_cartesian_count":branch_product if unresolved else 0,
      "cartesian_count_is_not_global_feasible_policy_or_model_count":True,
      "remaining_branch_feasibility_proven":False,
      "scope":"Same fixed WAIT target, A outside tick5, common safe OR at other tick5 states; fixed local H and terminal scores, nominal Q147 box only.",
      "all159_other_positive_targets_excluded":False,
      "all_safe_policies_without_fixed_target_excluded":False,
      "whole_F64_program_exclusion":False,"old_ROG_H_identity":False,
      "original_baseline_V_correctness_recomputed_by_DP":False,
      "baseline_value_trust":"Pinned original V_A arrays; independently checked selected tick5 A Bellman residuals only; earlier full producer audit retained separately.",
      "no_new_candidate_or_parameter":True}
    private={"q":list(map(str,q)),"beta":str(beta),"support_rows":list(rows.values()),
      "selected_states":list(states.values()),"unresolved_safe_action_branches":list(unresolved.values()),
      "public_summary":public}
    return public,private
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--source-sha256",required=True);ap.add_argument("--plan-sha256",required=True)
    args=ap.parse_args();here=Path(__file__).resolve().parent
    started=time.perf_counter();cpu=time.process_time();out=None;error=None;summary=None
    status="FAILED_OR_UNRESOLVED_NO_RETRY";input_started=False
    need(sha(Path(__file__).read_bytes())==args.source_sha256,"frozen independent audit source")
    raw=(here/"PLAN.json").read_bytes();need(sha(raw)==args.plan_sha256,"frozen audit plan")
    plan=parse(raw);limits=plan["limits"]
    available=sorted(os.sched_getaffinity(0));need(bool(available),"one CPU available")
    os.sched_setaffinity(0,{available[0]})
    resource.setrlimit(resource.RLIMIT_AS,(limits["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(limits["CPU_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(limits["output_bytes"],)*2)
    def timeout(_s,_f):raise TimeoutError("frozen independent audit deadline")
    signal.signal(signal.SIGALRM,timeout);signal.alarm(limits["inner_wall_seconds"])
    deadline=started+limits["inner_wall_seconds"]
    def check():
        need(time.perf_counter()<deadline-3 and
             time.process_time()-cpu<limits["scientific_CPU_seconds"],"scientific reserve")
    try:
        root=Path(plan["paths"]["output"])
        need(root.parent.is_dir() and
             shutil.disk_usage(root.parent).free>=limits["minimum_free_disk_bytes"],"output admission")
        out=Output(root,limits["output_bytes"])
        out.save("STARTED.json",{"request_id":plan["request_id"],"source_sha256":args.source_sha256,
            "plan_sha256":args.plan_sha256,"one_attempt":True,"new_solver_model_DP_candidate":0,
            "counts":dict(C)})
        pins=parse(raw_file(here/"INPUT_PINS.json",plan["input_pins"]))
        input_started=True
        result,dual,support,table,safe=selected_rows(plan,pins,check)
        summary,private=rebuild(plan,pins,dual,support,table,safe,check)
        pin=out.save("private/INDEPENDENT_RECONSTRUCTION.json",private)
        summary["private_reconstruction"]=pin
        status=("PASS_FIXED_TARGET_SAFE_OR_REFERENCE_BOX_EXCLUDED"
                if summary["fixed_target_safe_OR_reference_box_excluded"]
                else "PASS_CHOSEN_WITNESS_CERTIFICATE_SAFE_OR_NECESSITY_UNRESOLVED")
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)[:1200]}
    finally:
        signal.alarm(0)
        final={"schema":"safe-antichain-independent-certificate-necessity-audit-v1",
            "request_id":plan["request_id"],"source_sha256":args.source_sha256,
            "plan_sha256":args.plan_sha256,"status":status,"error":error,
            "input_audit_dispatch_started":input_started,"counts":dict(C),"summary":summary,
            "new_LP_QP_calls":0,"new_model_forwards":0,"new_DP_calls":0,"new_candidates":0,
            "new_H_capture_calls":0,"producer_science_functions_imported":False,
            "numpy_scipy_imported":False,"source_and_original_inputs_modified":False,
            "wall_seconds":time.perf_counter()-started,"CPU_seconds":time.process_time()-cpu,
            "original_negative_result_unchanged":True}
        try:
            if out is not None:
                out.save("RESULTS.json",final)
                out.save("OUTPUT_MANIFEST.json",{"files":dict(out.files),"private_rows_remain_private":True})
            else:print(canon(final))
        except BaseException as exc:
            print(canon({"failure_to_save_final":type(exc).__name__+":"+str(exc),
                         "partial_results":final}))
            return 2
    return 0 if status.startswith("PASS_") else 1
if __name__=="__main__":raise SystemExit(main())
