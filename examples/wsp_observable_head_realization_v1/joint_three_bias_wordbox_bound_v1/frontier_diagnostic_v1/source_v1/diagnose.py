"""Independent read-only aggregation of existing box certificates; no Bellman recursion."""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
from itertools import combinations
import hashlib
from common import need,rat,canonical,identity,safe_relative
from limits import WORLD_ORDER,LAWS,BATCHES,TOTAL_STATES
MIN_KEY=0x0010000000000000
MAX_KEY=0xffefffffffffffff
SIGN=1<<63
MASK=(1<<64)-1
def box(raw):
    need(type(raw) is list and len(raw)==3,"three word intervals")
    out=[]
    for row in raw:
        need(type(row) is list and len(row)==2,"interval shape")
        ks=[]
        for v in row:
            need(type(v) is str and v.isascii() and v.isdecimal() and str(int(v))==v,
                 "exact canonical integer keys, never JSON float")
            k=int(v);need(MIN_KEY<=k<=MAX_KEY,"finite binary64 key");ks.append(k)
        need(ks[0]<=ks[1],"nonempty box");out.append(tuple(ks))
    return tuple(out)
def key_value(k,c):
    """Metadata endpoint decode only. This performs no score addition or RNE."""
    c["metadata_word_decodes"]+=1;need(c["metadata_word_decodes"]<=1024,"word metadata cap")
    w=(~k&MASK) if k<SIGN else k^SIGN
    e,m=(w>>52)&2047,w&((1<<52)-1)
    need(e!=2047,"finite bound")
    if e:m+=1<<52
    power=-1074 if e==0 else e-1075
    v=F(m<<power) if power>=0 else F(m,1<<-power)
    return -v if w&SIGN else v
def sig(b):return hashlib.sha256(b).hexdigest()
def avg(xs):
    return sum(xs,F(0))/len(xs)
def subset(a,b):return all((x&~y)==0 for x,y in zip(a,b)) and len(a)==len(b)
def counts(masks,wl,wi):
    hist=[0]*7;actions=[0]*6;pairs=Counter();disagree=Counter();examples=[]
    for i,m in enumerate(masks):
        aa=[a for a in range(6) if m>>a&1];hist[len(aa)]+=1
        for a in aa:actions[a]+=1
        if len(aa)>1:
            for a,b in combinations(aa,2):pairs[f"{a}/{b}"]+=1
            if wl[i]!=wi[i]:
                k="/".join(map(str,sorted((wl[i],wi[i]))));disagree[k]+=1
                if len(examples)<4:examples.append({"state_index":i,"possible_actions":aa,
                   "learned_relaxed_witness":wl[i],"independent_relaxed_witness":wi[i]})
    return {"rows":len(masks),"uncertain_rows":len(masks)-hist[1],
            "possible_set_cardinality_histogram":hist,"action_occurrences":actions,
            "uncertain_action_pair_counts":dict(sorted(pairs.items())),
            "two_law_relaxed_witness_disagreement_rows":sum(disagree.values()),
            "two_law_relaxed_witness_pair_counts":dict(sorted(disagree.items())),
            "first_disagreeing_uncertain_rows":examples}
def source_member(reader,root,manifest,name,**kwargs):
    safe_relative(name);need(name in manifest["files"],"member in immutable original manifest")
    return reader.take(str(root/name),manifest["files"][name],**kwargs)
def case_read(reader,root,manifest,name,batch,node,bb,w,law,c):
    o=source_member(reader,root,manifest,name,gz=True)
    need(o["schema"]=="captured-box-relaxed-Bellman-certificate-v1" and
         o["batch"]==batch and o["node"]==node and o["world"]==w and o["law"]==law
         and box(o["box"])==bb and o["deployment_or_weight_candidate"] is False,
         "same original complete box case")
    allowed=o["allowed_actions"];v=o["oracle"]["values_exact"]
    witness=o["oracle"]["relaxed_witness_actions"];n=len(allowed)
    need(1<=n<=1024 and len(v)==len(witness)==n,"complete retained row vector extents")
    masks=[]
    for aa,vs,a in zip(allowed,v,witness):
        need(type(aa) is list and aa and all(type(x) is int and 0<=x<6 for x in aa)
             and aa==sorted(set(aa)),"canonical possible legal action list")
        need(type(a) is int and a in aa,"retained relaxed witness belongs to outer action set")
        need(type(vs) is str and 0<len(vs)<=32768,"bounded stored value string")
        masks.append(sum(1<<x for x in aa))
    root_value=rat(o["oracle"]["root_exact"])
    need(str(root_value)==v[0]==o["verification"]["root"],"retained root/vector/verifier equality")
    need(o["oracle"]["witness_actions_are_deployable_weights"] is False
         and o["verification"]["new_DP"]==0,"original provenance is relaxed proof")
    need(o["verification"]["substitution_rows"]==n and
         o["verification"]["inequalities"]==sum(len(x) for x in allowed),
         "retained row and action counts match explicit action vector")
    ep=o["verification"]["edge_products"]
    need(type(ep) is int and ep>=0,"retained edge-product count")
    c["case_roots_read"]+=1;c["retained_rows_read"]+=n
    c["retained_possible_action_entries"]+=sum(len(x) for x in allowed)
    c["retained_reported_edge_products"]+=ep
    tag={"state_order_sha256":o["state_order_sha256"],"mask_sha256":o["mask_sha256"],
         "source_roles":o["source_roles"]}
    need(set(tag["source_roles"])=={"INPUTS","FORWARD","SUMMARY","POINTS"},
         "original immutable full source-role binding")
    return {"root":root_value,"masks":bytes(masks),"witness":bytes(witness),
            "tag":canonical(tag),"values_digest":identity(canonical(v)),
            "case_identity":manifest["files"][name]}

def check_cover(cover,result,summary,low):
    """Integer-box coverage and retained scalar substitution only, no DP or RNE."""
    need(cover["schema"]=="captured-three-bias-complete-cover-v1","final complete cover schema")
    tree=cover["tree"];need(set(tree)=={"root","nodes"},"complete tree")
    nodes=tree["nodes"];need(len(nodes)==63 and tree["root"]=="0","fixed63-node final cover")
    checked=cover["checked_bounds"];need(set(checked)=={"prior_headfree",*summary},"all retained bounds")
    need(rat(checked["prior_headfree"]["upper_exact"])==rat(result["prior_upper_exact"]),
         "same retained prior global upper")
    domain=box(cover["root_domain"])
    need(box(checked["prior_headfree"]["box"])==domain and rat(cover["lower_exact"])==low,
         "fixed domain and incumbent")
    for bid,z in summary.items():
        t=checked[bid]
        need(box(t["box"])==z["box"] and rat(t["upper_exact"])==z["upper"]
             and t["evidence"]=={"path":f"private/{bid}_SUMMARY.json","identity":z["pin"]},
             "summary/cover exact bound identity")
    stack=[("0",domain,None,None,None)];seen=set();parent={};effective={};front=[]
    while stack:
        nid,bb,pu,psrc,pid=stack.pop();need(nid not in seen and nid in nodes,"complete acyclic tree")
        seen.add(nid);n=nodes[nid];kind=n["kind"]
        fields={"box","upper","bound","kind"}|({"axis","cut","children"} if kind=="split" else set())
        need(set(n)==fields and kind in ("split","frontier","pruned") and box(n["box"])==bb,
             "exact declared node partition")
        parent[nid]=pid;ref=n["bound"]
        if ref==["parent"]:
            need(pu is not None,"parent source exists");u,src=pu,psrc
        else:
            need(type(ref) is list and len(ref)==2 and ref[0]=="certificate" and ref[1] in checked,
                 "known complete scalar certificate")
            src=ref[1];t=checked[src];need(box(t["box"])==bb,"certificate same box")
            u=rat(t["upper_exact"])
            if pu is not None:
                need(u<=pu,"committed subset upper no larger than parent")
        need(rat(n["upper"])==u,"exact retained upper")
        effective[nid]=(u,src)
        if kind=="split":
            j=n["axis"];cut=n["cut"];children=n["children"]
            need(type(j) is int and 0<=j<3 and type(cut) is str and str(int(cut))==cut,
                 "exact integer split metadata")
            cut=int(cut);lo,hi=bb[j]
            need(lo<=cut<hi and type(children) is list and len(children)==2 and
                 all(type(x) is str for x in children) and children[0]!=children[1],
                 "two nonempty disjoint children")
            left,right=list(bb),list(bb);left[j]=(lo,cut);right[j]=(cut+1,hi)
            stack.extend(((children[1],tuple(right),u,src,nid),(children[0],tuple(left),u,src,nid)))
        elif kind=="pruned":need(u<=low,"no over-incumbent pruning")
        else:front.append(nid)
    need(seen==set(nodes) and len(front)==32,"all63 nodes,32 retained frontier leaves")
    upper=max([low,*[effective[k][0] for k in front]])
    need(upper==rat(result["upper_exact"]) and upper-low==rat(result["gap_exact"]),
         "global bound from complete frontier")
    old=cover["verified_partition"]
    need(old["nodes"]==63 and old["frontier"]==32 and rat(old["upper"])==upper and
         rat(old["lower"])==low and rat(old["gap"])==upper-low,"old partition scalar receipt")
    return nodes,parent,effective,sorted(front,key=int),upper

def analyze(pins,reader,ev,c,check):
    root=Path(pins["original_evidence_root"]);roles=pins["roles"]
    meta={}
    for role in ("manifest","results","complete","owner","point_authority"):
        q=roles[role];meta[role]=reader.take(q["path"],{k:q[k] for k in ("bytes","sha256")})
    manifest,result,complete,owner,authority=(meta[x] for x in
        ("manifest","results","complete","owner","point_authority"))
    need(len(manifest["files"])==pins["original_manifest_entries"] and
         manifest["stored_bytes"]==pins["original_manifest_stored_bytes"],"whole original member inventory")
    need(result["status"]==complete["status"]=="COMPLETE_BOUNDED_CAPTURED_PREFIX_CERTIFICATE"
         and result["stop_reason"]=="FIXED_31_BATCH_CAP_REACHED"
         and result["source_seal"]==pins["original_source_seal"]
         and result["request"]==pins["original_request"]
         and result["counts"]==pins["expected_original_counts"],"original fixed complete31 identity")
    need(complete["results"]==manifest["files"]["RESULTS.json"]==
         {k:roles["results"][k] for k in ("bytes","sha256")} and
         complete["manifest"]=={k:roles["manifest"][k] for k in ("bytes","sha256")}
         and complete["counts"]==result["counts"],"original COMPLETE crosslinks")
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["exit_code"]==0 and owner["reaped"] is True
         and owner["error"] is None and owner["request"]==pins["original_request"]
         and owner["child_evidence_directory"]==str(root),"original owner provenance, not a new run")
    need(result["new_candidate_or_production_adoption"] is False
         and result["whole_network_or_Actor_box_optimum_claimed"] is False,"original scope preserved")
    need(authority["schema"]=="captured-t4-existing-point-authority-v1" and
         authority["all_Actor_box_invariance_proved"] is False and
         authority["new_risk_distribution_computation"] is False,"same existing point authority")
    keys=[w+"/"+law for w in WORLD_ORDER for law in LAWS]
    need(set(authority["AXIS1_roots_exact"])==set(keys),"existing incumbent64 root roles")
    lowroots={k:rat(authority["AXIS1_roots_exact"][k]) for k in keys}
    low=avg(list(lowroots.values()))
    need(low==rat(authority["AXIS1_equal64_exact"])==rat(result["lower_exact"]),"same fixed incumbent")
    cp=pins["coverage"];need(manifest["files"][cp["path"]]=={k:cp[k] for k in ("bytes","sha256")}
       and result["bounded_search"]["last_committed_cover"]["identity"]==manifest["files"][cp["path"]]
       and result["bounded_search"]["last_committed_cover"]["path"]==cp["path"],"final committed cover pin")
    cover=source_member(reader,root,manifest,cp["path"])
    expected_cases={f"private/batch_{b:03d}_{w}_{law}.json.gz" for b in range(1,BATCHES+1)
                    for w in WORLD_ORDER for law in LAWS}
    actual_cases={p for p in manifest["files"] if p.startswith("private/batch_") and p.endswith(".json.gz")}
    expected_summaries={f"private/batch_{b:03d}_SUMMARY.json" for b in range(1,BATCHES+1)}
    actual_summaries={p for p in manifest["files"] if p.startswith("private/batch_") and p.endswith("_SUMMARY.json")}
    need(actual_cases==expected_cases and actual_summaries==expected_summaries,"exact1984+31 original role set")
    need(sum(manifest["files"][p]["bytes"] for p in expected_cases)==pins["compressed_certificate_bytes"]
         and sum(manifest["files"][p]["bytes"] for p in expected_summaries)==pins["summary_bytes"],
         "predeclared read-byte sums")
    summaries={};worldtags={};worldsizes={};worldseen={w:{} for w in WORLD_ORDER}
    worldrows={w:[] for w in WORLD_ORDER};globalseen={};values_seen={};case_repeats=0
    data={};global_summary=[]
    for b in range(1,BATCHES+1):
        check();bid=f"batch_{b:03d}"
        ev.save(f"private/INTENT_{b:03d}.json",{"batch":b,"maximum_reads":65,
            "maximum_gzip_reads":64,"counts_before":dict(c),"only_existing_outputs":True})
        sp=f"private/{bid}_SUMMARY.json";s=source_member(reader,root,manifest,sp)
        bb=box(s["box"]);node=s["node"]
        need(s["original_64_order"]==keys and set(s["case_pins"])==set(keys) and
             s["full_rows"]==30132 and s["new_oracle_DP"]==64
             and s["nonrecursive_verifier_second_DP"]==0,"original full64 summary")
        roots={};dm={};dw={};worldstats={};rows=0
        for w in WORLD_ORDER:
            check();cases={}
            for law in LAWS:
                name=f"private/{bid}_{w}_{law}.json.gz"
                need(s["case_pins"][w+"/"+law]==manifest["files"][name],"case-summary original whole SHA")
                z=case_read(reader,root,manifest,name,b,node,bb,w,law,c);cases[law]=z
                k=w+"/"+law;roots[k]=z["root"]
                rep=(w,law,z["masks"]);old=values_seen.get(rep)
                obs=(z["values_digest"],str(z["root"]),sig(z["witness"]))
                if old is not None:
                    need(obs==old,"identical outer action masks yield same retained value/witness digests")
                    case_repeats+=1
                else:values_seen[rep]=obs
            l,i=cases["learned"],cases["independent"]
            need(l["masks"]==i["masks"] and l["tag"]==i["tag"],"same box actions across fixed laws")
            if w in worldtags:need(worldtags[w]==l["tag"],"same original graph/order/support across batches")
            else:worldtags[w]=l["tag"];worldsizes[w]=len(l["masks"])
            need(len(l["masks"])==worldsizes[w],"fixed world extents")
            dm[w]=l["masks"];dw[w]={law:cases[law]["witness"] for law in LAWS}
            st=counts(dm[w],dw[w]["learned"],dw[w]["independent"])
            first=worldseen[w].setdefault(dm[w],b)
            st.update(possible_action_signature_sha256=sig(dm[w]),
                      duplicate_of_earlier_batch=None if first==b else first)
            worldstats[w]=st;worldrows[w].append({"batch":b,"node":node,**st})
            rows+=len(dm[w])
        need(rows==TOTAL_STATES,"15066 states per batch, both laws reused")
        u=avg(list(roots.values()));need(u==rat(s["upper_exact"]),"independent exact64 root reaggregation")
        group={f"{split}/{law}":str(avg([roots[w+"/"+law] for w in WORLD_ORDER
                 if w.startswith(split+"_")])) for split in ("iid","ood") for law in LAWS}
        payload=b"".join(len(dm[w]).to_bytes(4,"little")+dm[w] for w in WORLD_ORDER)
        first_global=globalseen.setdefault(payload,b)
        row={"batch":b,"node":node,"box":s["box"],"upper_exact":str(u),
             "group_root_upper_exact":group,"roots_exact":{k:str(roots[k]) for k in keys},
             "global_possible_action_signature_sha256":sig(payload),
             "signature_encoding":"fixed world order, u32le n then one six-bit action mask per state",
             "duplicate_of_earlier_global_batch":None if first_global==b else first_global,
             "uncertain_state_rows":sum(x["uncertain_rows"] for x in worldstats.values()),
             "two_law_relaxed_witness_disagreements":sum(x["two_law_relaxed_witness_disagreement_rows"]
                                                        for x in worldstats.values()),
             "worlds":worldstats,"no_deployable_witness_claim":True}
        ev.save(f"private/BATCH_{b:03d}.json",row)
        summaries[bid]={"box":bb,"upper":u,"pin":manifest["files"][sp],"node":node}
        data[bid]={"masks":dm,"witness":dw,"roots":roots,"stats":worldstats,"upper":u}
        global_summary.append({k:v for k,v in row.items() if k not in ("worlds","roots_exact","box")})
        c["batches_complete"]+=1;c["equal64_root_reaggregations"]+=1
    nodes,parent,effective,front,upper=check_cover(cover,result,summaries,low)
    # Replay only scalar coverage bookkeeping using stored complete roots.
    # No state value recurrence, optimization or new oracle certificate is made.
    live={"0":rat(result["prior_upper_exact"])};trace=[]
    for b in range(1,BATCHES+1):
        bid=f"batch_{b:03d}";nid=summaries[bid]["node"]
        need(nid in live,"original evaluation is a live frontier node")
        chosen=min(live,key=lambda k:(-live[k],int(k)))
        need(chosen==nid,"original max-upper/min-node deterministic selection")
        before=max([low,*live.values()]);u=summaries[bid]["upper"];need(u<=live[nid],"scalar subset bound")
        n=nodes[nid];del live[nid]
        if n["kind"]=="split":
            for child in n["children"]:live[child]=u
        elif n["kind"]=="frontier":live[nid]=u
        else:need(u<=low,"recorded pruning is bounded")
        after=max([low,*live.values()])
        trace.append({"batch":b,"node":nid,"node_upper_exact":str(u),
            "global_upper_before_exact":str(before),"global_upper_after_exact":str(after),
            "global_bound_drop_exact":str(before-after),"frontier_count":len(live),
            "split_axis":n.get("axis"),"cut_key":n.get("cut")})
    need(set(live)==set(front) and all(live[k]==effective[k][0] for k in live),
         "scalar history ends at pinned complete cover")
    ev.save("private/BOUND_TRACE.json",{"trace":trace,"value_DP_replay":False,
         "only_retained_root_scalar_and_integer_partition_bookkeeping":True})
    by_node={z["node"]:bid for bid,z in summaries.items()}
    need(len(by_node)==31,"31 unique originally evaluated nodes")
    split_rows=[];axis_rows={j:[] for j in range(3)}
    for nid,bid in sorted(by_node.items(),key=lambda x:int(x[0])):
        pid=parent[nid]
        if pid is None:continue
        need(pid in by_node,"an evaluated child has an evaluated split parent")
        pb=by_node[pid];j=nodes[pid]["axis"];child=data[bid];par=data[pb]
        removed=[0]*6;affected=0;witness_changes=0;perworld=[]
        for w in WORLD_ORDER:
            cm,pm=child["masks"][w],par["masks"][w]
            need(subset(cm,pm),"retained possible actions contract on child box")
            changed=sum(x!=y for x,y in zip(cm,pm));affected+=changed
            for x,y in zip(cm,pm):
                for a in range(6):removed[a]+=bool((y&~x)>>a&1)
            wc=sum(a!=z for law in LAWS for a,z in zip(child["witness"][w][law],par["witness"][w][law]))
            witness_changes+=wc
            for law in LAWS:
                k=w+"/"+law;need(child["roots"][k]<=par["roots"][k],"retained per-case upper monotonicity")
            if changed or wc:perworld.append({"world":w,"action_set_contracted_rows":changed,
                                              "relaxed_witness_changed_rows_law_sum":wc})
        drop=par["upper"]-child["upper"]
        row={"parent_node":pid,"child_node":nid,"parent_batch":pb,"child_batch":bid,"split_axis":j,
             "parent_cut_key":nodes[pid]["cut"],"child_is_left":nodes[pid]["children"][0]==nid,
             "action_set_contracted_rows":affected,"removed_action_occurrences":removed,
             "relaxed_witness_changed_rows_law_sum":witness_changes,
             "conditional_child_bound_drop_exact":str(drop),"worlds":perworld,
             "not_additive_global_gap_attribution":True}
        split_rows.append(row);axis_rows[j].append((drop,affected,sum(removed)))
    frontier=[];u_hist=Counter();src_hist=Counter()
    for nid in front:
        u,src=effective[nid];need(src in data,"current frontier inherits a complete original64 batch")
        bb=box(nodes[nid]["box"]);d=data[src];u_hist[str(u)]+=1;src_hist[src]+=1
        excess={k:(d["roots"][k]-lowroots[k])/64 for k in keys}
        need(sum(excess.values(),F(0))==u-low,"signed root excess decomposition of inherited scalar")
        widths=[key_value(hi,c)-key_value(lo,c) for lo,hi in bb]
        ordered=sorted(keys,key=lambda k:(-excess[k],k))
        critical=[]
        # Recorded original witnesses only; no claim that a witness is realizable,
        # reachable from every root, or necessary for all co-maximizers.
        for k in ordered:
            if excess[k]<=0:continue
            w=k.split("/")[0];st=d["stats"][w]
            if st["uncertain_rows"]:
                critical.append({"world_law":k,"inherited_root_excess_contribution_exact":str(excess[k]),
                    "inherited_uncertain_rows":st["uncertain_rows"],
                    "possible_pair_counts":st["uncertain_action_pair_counts"],
                    "first_two_law_witness_disagreements":st["first_disagreeing_uncertain_rows"]})
            if len(critical)>=8:break
        frontier.append({"node":nid,"box":nodes[nid]["box"],"numeric_width_exact":list(map(str,widths)),
             "inherited_bound_batch":src,"inherited_bound_box":nodes[summaries[src]["node"]]["box"],
             "upper_exact":str(u),"gap_to_fixed_incumbent_exact":str(u-low),
             "is_global_max_frontier":u==upper,
             "inherited_uncertain_rows":sum(z["uncertain_rows"] for z in d["stats"].values()),
             "inherited_root_excess_contributions_exact":{k:str(excess[k]) for k in keys},
             "critical_pair_observations":critical,
             "child_possible_actions_recomputed":False,
             "ancestor_action_set_is_only_a_superset_for_this_leaf":True})
    axis=[]
    for j,rr in axis_rows.items():
        axis.append({"axis":j,"original_action":j+1,"evaluated_child_edges":len(rr),
          "sum_action_set_contracted_rows_over_overlapping_edges":sum(r[1] for r in rr),
          "sum_removed_action_occurrences_over_overlapping_edges":sum(r[2] for r in rr),
          "minimum_conditional_bound_drop_exact":None if not rr else str(min(r[0] for r in rr)),
          "maximum_conditional_bound_drop_exact":None if not rr else str(max(r[0] for r in rr)),
          "these_conditional_drops_are_not_an_additive_global_gain":True})
    world_report={w:{"state_rows":worldsizes[w],"unique_possible_action_signatures":len(worldseen[w]),
       "repeated_contexts":BATCHES-len(worldseen[w]),"batches":worldrows[w]} for w in WORLD_ORDER}
    ev.save("private/WORLD_SIGNATURES.json",world_report)
    ev.save("private/OBSERVED_SPLIT_CONTRACTIONS.json",{"axes":axis,"evaluated_edges":split_rows})
    ev.save("private/FRONTIER.json",{"frontier":frontier,"fixed_lower_exact":str(low),
        "current_upper_exact":str(upper),"gap_exact":str(upper-low),
        "upper_multiplicity":dict(u_hist),"inherited_source_multiplicity":dict(src_hist),
        "no_current_leaf_oracle_reexecution":True})
    ev.save("private/READ_LEDGER.json",{"inputs":reader.ledger,"whole_sha_bound":True})
    need(c["input_reads_completed"]==pins["planned_file_reads"] and
         c["input_bytes_hashed"]==pins["planned_input_bytes"] and c["gzip_completed"]==1984,
         "all and only fixed original roles consumed once")
    need(c["retained_rows_read"]==934092 and c["case_roots_read"]==1984 and
         c["retained_possible_action_entries"]==result["counts"]["action_intents"] and
         c["retained_reported_edge_products"]==result["counts"]["edge_intents"],
         "whole retained case/count census")
    return {"status":"COMPLETE_READONLY_FRONTIER_DIAGNOSTIC",
        "input_binding":{"manifest":{k:roles["manifest"][k] for k in ("bytes","sha256")},
                         "results":{k:roles["results"][k] for k in ("bytes","sha256")},
                         "coverage":cp,"original_job":pins["original_job"]},
        "fixed_lower_exact":str(low),"existing_upper_exact":str(upper),"existing_gap_exact":str(upper-low),
        "new_upper_or_candidate_published":False,
        "retained_prior_upper_exact":result["prior_upper_exact"],
        "existing_upper_reduction_exact":str(rat(result["prior_upper_exact"])-upper),
        "scalar_history_batches_verified":len(trace),
        "global_possible_action_signatures":{"contexts":31,"unique":len(globalseen),
             "repeated":31-len(globalseen),"repeat_rate_exact":str(F(31-len(globalseen),31))},
        "world_possible_action_signatures":{"contexts":992,"unique":sum(len(z) for z in worldseen.values()),
             "repeated":992-sum(len(z) for z in worldseen.values())},
        "law_certificates_with_repeated_same_world_action_sets":case_repeats,
        "all_repeated_value_vector_and_first_witness_digests_match":True,
        "two_law_shared_action_set_contexts_checked":992,
        "batch_summaries":global_summary,"axes_observed":axis,
        "current_frontier":{"leaves":32,"distinct_inherited_batches":len(src_hist),
             "upper_multiplicity":dict(u_hist),"inheritance_not_child_recomputation":True},
        "trust_boundary":"Pins and original completed certificate history are trusted; this pass checks stored roots/masks, signatures, scalar aggregates and partition. It does not reconstruct graphs or recheck Bellman inequalities.",
        "causality_boundary":"Observed contractions are associated with original single-axis parent-child restrictions; their overlapping drops are not additive gap attribution. A recorded witness does not exhaust co-optimal policies.",
        "next_split_boundary":"Exact critical score thresholds need a separately frozen read of captured POINTS and bounded RNE arithmetic; no such threshold or new bound is computed here.",
        "risk_boundary":"No new risk evaluation. Existing AXIS1 feasibility is inherited; upper remains a primary-objective relaxation.",
        "scope":"same finite captured-prefix model, radius1/16, 32 exposed worlds and two fixed laws; not original Actor whole-box or general NDU"}
