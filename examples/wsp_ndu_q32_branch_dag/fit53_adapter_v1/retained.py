"""Read only the pinned graph/value members; no checkpoint, NPZ, model or DP."""
from fractions import Fraction as F
import io,struct,zipfile
from common import need,sha,digest,canonical,parse,gzip_json,bound_file,rational,word_fraction,state_number

ARMS=("A","Q26","B35","Q26_B35")
LAWS=("learned","independent")

def action_hash(values):
    return sha(struct.pack("<"+"q"*len(values),*values))

def selected_archive(spec):
    raw=bound_file(spec["path"],spec)
    selected=spec["selected_members"];answer={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        need(len(names)==len(set(names)) and set(names)==set(spec["exact_archive_member_names"]),"exact retained archive member set")
        for info in z.infolist():
            need(not info.is_dir() and info.file_size<=8388608 and info.compress_type in (0,8)
                 and not info.flag_bits&1,"bounded unencrypted regular archive member")
        for name,wanted in selected.items():
            value=z.read(name)
            need(len(value)<=8388608,"selected member bound")
            if wanted is not None:
                need({"bytes":len(value),"sha256":sha(value)}==wanted,"selected member exact identity")
            answer[name]=value
        central={x.filename:{"bytes":x.file_size,"crc32":x.CRC} for x in z.infolist()}
    return answer,{"bytes":len(raw),"sha256":sha(raw),"selected_members":{k:{"bytes":len(v),"sha256":sha(v)} for k,v in answer.items()},
                   "unselected_members_decoded":0,"central_directory":central}

def metadata(data,name,cost):
    cost.add("metadata_decodes")
    return parse(data[name])

def linked_manifest(data,prefix,record,central):
    need(type(record["files"]) is dict,"linked manifest files")
    for name,wanted in record["files"].items():
        full=prefix+name
        need(full in central and central[full]["bytes"]==wanted["bytes"],"linked manifest central extent")
        if full in data:
            raw=data[full]
            need({"bytes":len(raw),"sha256":sha(raw)}==wanted,"selected linked manifest content")
    # Unselected bytes are covered by the exact whole ZIP hash; not materialized.

def completion(archives,audits,p,cost):
    c30,c32,c4=(archives[k] for k in ("snapshot","Q26_cache","four_arm"))
    r30=metadata(c30,"run/RESULTS.json",cost)
    done30=metadata(c30,"run/COMPLETE.json",cost)
    pm=metadata(c30,"private/SNAPSHOT_MANIFEST.json",cost)
    man30=metadata(c30,"run/MANIFEST.json",cost)
    prior=p["retained"]
    need(r30["status"]=="observations_complete" and r30["failure"] is None
         and r30["protocol_sha256"]==prior["snapshot"]["protocol_sha256"],"snapshot completed provenance")
    need(done30=={"status":"observations_complete","results_sha256":sha(c30["run/RESULTS.json"])},"snapshot complete binding")
    need(pm["successfully_completed"] and not pm["frozen_scientific_inputs_replaced"]
         and pm["baseline_canonical_sha256"]==prior["baseline_canonical_sha256"]
         and pm["world_ids"]==prior["world_ids"]
         and pm["protocol_sha256"]==r30["protocol_sha256"],"snapshot private manifest provenance")
    need(r30["private_snapshot_manifest_sha256"]==sha(c30["private/SNAPSHOT_MANIFEST.json"])
         and r30["numeric_profile_sha256"]==man30["files"]["NUMERIC_PROFILE.json"]["sha256"],"retained snapshot profile chain")
    linked_manifest(c30,"private/",pm,audits["snapshot"]["central_directory"])
    linked_manifest(c30,"run/",man30,audits["snapshot"]["central_directory"])
    observations=[metadata(c30,"run/WORLD_"+str(wi)+".json",cost) for wi in range(2)]
    r32=metadata(c32,"run/RESULTS.json",cost)
    f32=metadata(c32,"run/COMPLETE_FORWARD.json",cost)
    done32=metadata(c32,"run/COMPLETE.json",cost)
    t32=metadata(c32,"HOST_TRANSPORT_RECEIPT.json",cost)
    need(r32["protocol_sha256"]==prior["Q26"]["protocol_sha256"] and r32["all_declared_gates_pass"]
         and r32["snapshot_archive_sha256"]==prior["snapshot"]["archive_sha256"]
         and f32["all_execution_gates_pass"] and t32["scientific_process_return_code"]==0
         and t32["all_declared_scientific_gates_pass"]
         and done32["status"]=="completed_all_declared_gates_pass"
         and done32["original_wsp28_failure_unchanged"],"Q26 retained completion")
    r4=metadata(c4,"evidence/RESULTS.json",cost)
    done4=metadata(c4,"evidence/COMPLETE.json",cost)
    man4=metadata(c4,"evidence/MANIFEST.json",cost)
    f4=metadata(c4,"evidence/COMPLETE_FORWARD.json",cost)
    cache=metadata(c4,"evidence/CACHE_BINDING.json",cost)
    edits=metadata(c4,"evidence/STORED_WORD_EDITS.json",cost)
    t4=metadata(c4,"HOST_TRANSPORT_RECEIPT.json",cost)
    claim4=metadata(c4,"ATTEMPT_CLAIM.json",cost)
    need(r4["protocol_sha256"]==p["retained_four_arm_protocol_sha256"]
         and r4["status"]=="measurement_complete" and r4["structural_execution_gates_pass"]
         and r4["source_checkpoint_unchanged"] and r4["frozen_archives_unchanged"]
         and t4["child_returncode"]==0 and t4["completed_measurement"]
         and t4["protocol_sha256"]==r4["protocol_sha256"],"four-arm retained completion")
    need(done4["status"]=="measurement_complete"
         and done4["results_sha256"]==sha(c4["evidence/RESULTS.json"])
         and done4["public_manifest_sha256"]==sha(c4["evidence/MANIFEST.json"]),"four-arm complete hash")
    linked_manifest(c4,"evidence/",man4,audits["four_arm"]["central_directory"])
    need(r4["numeric_profile_before"]["all_declared_profile_gates_pass"]
         and r4["numeric_profile_before"]==r4["numeric_profile_after"],"retained profile completion")
    need(cache["states"]==1004 and cache["baseline_or_Q26_predict_calls"]==0
         and cache["snapshot_archive_sha256"]==p["archives"]["snapshot"]["sha256"]
         and cache["Q26_forward_archive_sha256"]==p["archives"]["Q26_cache"]["sha256"]
         and cache["fixed_source_state_mask_profile_word_chain_required"],"cached source binding")
    need(f32["full_original_numpy_predict"] and f32["candidate_predict_calls"]==1004
         and f32["additional_single_layer_hidden_audits"]==1004
         and f4["full_original_predict"] and f4["new_full_predict_calls"]==2008
         and f4["independent_hidden_audits"]==2008,"retained full-forward evidence")
    return observations,f32,f4,{"snapshot_protocol_sha256":r30["protocol_sha256"],
        "Q26_protocol_sha256":r32["protocol_sha256"],"four_arm_protocol_sha256":r4["protocol_sha256"],
        "retained_profile":r4["numeric_profile_before"],
        "profile_and_parameter_claims_are_pinned_historical_evidence_not_new_model_validation":True,
        "new_profile_array_decodes":0,"new_checkpoint_decodes":0,
        "four_arm_claim":claim4,"stored_word_edits":edits}

def graph_hash(point):
    encoded=[]
    for row in point:
        encoded.append([[str(r["reward"]),str(r["reward"]),
             [[ch,str(prob),str(prob),str(fee)] for prob,ch,fee in r["edges"]]] for r in row])
    return digest(encoded)

def point_graph(record,legal,states,summary,expected_counts,cost):
    n=len(states);point=record["normalized_point_graph"];raw=record["raw_edges"]
    need(len(point)==n and len(raw)==n,"point graph population")
    answer=[];etas=[];eps=F(0);edges_count=continuations=0
    for i,(row,ids) in enumerate(zip(point,legal,strict=True)):
        cost.check()
        need(len(row)==len(ids) and len(raw[i])==3,"action graph layout")
        parsed=[]
        for a,item in zip(ids,row,strict=True):
            reward=rational(item["reward_lower"])
            need(reward==rational(item["reward_upper"]) and abs(reward)<=1,"bounded point reward")
            ee=[]
            for edge in item["edges"]:
                prob=rational(edge["lower"]);child=edge["child"];fee=rational(edge["fee"])
                need(prob==rational(edge["upper"]) and 0<=prob<=1
                     and F(0)<=fee<=F(1,4) and type(child) is int and i<child<n,"bounded forward edge")
                need(states[child]["tick"]==states[i]["tick"]+1,"one-tick successor")
                ee.append((prob,child,fee))
                etas.append(fee-(state_number(states[child]["charges"])-state_number(states[i]["charges"])))
            if a in (0,4,5):
                need(not ee,"STOP and submits have no outgoing edges")
                if a==0:need(reward==0,"STOP environment reward is zero")
            else:
                need(reward==0 and 1<=len(ee)<=3 and sum((x[0] for x in ee),F(0))==1,"normalized continuation")
                literal=[]
                for triple in raw[i][a-1]:
                    need(type(triple) is list and len(triple)==3 and type(triple[1]) is int,"literal edge schema")
                    pp,ch,ff=word_fraction(triple[0]),triple[1],word_fraction(triple[2])
                    need(pp>=0 and ff>=0,"literal edge nonnegative")
                    literal.append((pp,ch,ff))
                total=sum((x[0] for x in literal),F(0))
                need(total>0 and ee==[(pp/total,ch,ff) for pp,ch,ff in literal],"original word normalization, same order/duplicates")
                eps=max(eps,abs(total-1));continuations+=1
            edges_count+=len(ee)
            parsed.append({"action":a,"reward":reward,"edges":ee})
        need(not any(raw[i][a-1] for a in (1,2,3) if a not in ids),"illegal continuation has no retained edges")
        answer.append(parsed)
    eta=max(map(abs,etas),default=F(0))
    need((n,sum(map(len,legal)),edges_count,continuations)==tuple(expected_counts),"fixed source structural counts")
    gv=summary["graph_validation"]
    need(gv["topological_graph"] and gv["continuation_rows"]==continuations and gv["edges"]==edges_count
         and rational(gv["fee_roundoff_eta_max_absolute_exact"])==eta
         and gv["fee_roundoff_eta_nonzero"]==sum(x!=0 for x in etas)
         and gv["fee_roundoff_eta_sha256"]==digest(list(map(str,etas)))
         and rational(gv["raw_row_mass_deviation_max_exact"])==eps,"original structural summary exact linkage")
    cost.add("source_graphs")
    return answer,{"states":n,"actions":sum(map(len,legal)),"edges":edges_count,"continuation_rows":continuations,
                   "eta_max":eta,"epsilon_max":eps,"eta_sha256":digest(list(map(str,etas)))}

def load(p,cost):
    archives={};audits={}
    for key in ("snapshot","Q26_cache","four_arm"):
        cost.check();archives[key],audits[key]=selected_archive(p["archives"][key])
    obs,f32,f4,chain=completion(archives,audits,p,cost)
    worlds=[];groups=[]
    for wi,expected in enumerate(p["retained"]["world_identity"]):
        cost.add("graph_decodes")
        graph=gzip_json(archives["snapshot"]["private/GRAPH_"+str(wi)+".json.gz"])
        state,legal=graph["states"],graph["action_map"];n=expected["states"];ob=obs[wi]
        need(graph["schema"]=="wsp30-private-world-graph-observations-v1"
             and graph["world_id"]==expected["world_id"] and graph["public"]["id"]==expected["world_id"]
             and ob["world_id"]==expected["world_id"] and ob["states"]==n
             and len(state)==n and len(legal)==n and set(graph["graphs"])==set(LAWS),"fixed world population")
        need(ob["H"]["native_bytes_sha256"]==expected["snapshot_H_sha256"]
             and ob["H"]["expected_sha256"]==expected["original_frozen_H_sha256"]
             and not ob["matches"]["H"] and all(v for k,v in ob["matches"].items() if k!="H"),"preserve original H mismatch and current snapshot identity")
        need(digest([canonical(s) for s in state])==ob["state_order_observed_sha256"]
             and digest(state[0])==ob["root_observed_sha256"]
             and digest(legal)==ob["action_map_observed_sha256"],"frozen state/root/action order")
        for si,(s,ids) in enumerate(zip(state,legal,strict=True)):
            need(type(s["tick"]) is int and 0<=s["tick"]<=6 and state_number(s["charges"])>=0,"tick and charge domain")
            need(ids==sorted(set(ids)) and {0,4,5}<=set(ids)
                 and all(type(a) is int and 0<=a<6 for a in ids),"first-index legal action IDs")
            if s["tick"]==6:need(ids==[0,4,5],"horizon has no continuation")
        need(state[0]["tick"]==0 and state_number(state[0]["charges"])==0,"root tick/charge zero")
        need(sha(bytes(int(a in ids) for ids in legal for a in range(6)))==ob["masks"]["native_bytes_sha256"],"retained legal masks")
        cf,nf=f32["worlds"][wi],f4["worlds"][wi]
        need(cf["world_id"]==expected["world_id"] and nf["world_id"]==expected["world_id"]
             and cf["hidden_audit_sha256"]==expected["snapshot_H_sha256"]
             and cf["actual_action_sha256"]==expected["fixed_target_action_sha256"],"Q26 retained world/action/H")
        wanted_actions={"A":ob["baseline_actions"]["native_bytes_sha256"],"Q26":cf["actual_action_sha256"]}
        for arm in ("B35","Q26_B35"):
            rr=nf["arms"][arm]
            need(rr["fixed_H_words_unchanged"] and rr["original_masked_argmax_first_index_ties"]
                 and rr["outside_B_continuation_and_STOP_words_unchanged"]
                 and rr["hidden_audit_sha256"]==expected["snapshot_H_sha256"],"retained B candidate source/action semantics")
            wanted_actions[arm]=rr["actual_action_sha256"]
        prior_actions=None
        for law in LAWS:
            name="WORLD_"+str(wi)+"_"+law
            report=metadata(archives["four_arm"],"evidence/"+name+".json",cost)
            cost.add("value_decodes")
            cache=gzip_json(archives["four_arm"]["private/VALUES_"+str(wi)+"_"+law+".json.gz"])
            need(cache["world_id"]==expected["world_id"] and report["world_id"]==expected["world_id"]
                 and cache["law"]==law and report["law"]==law and report["states"]==n,"cached fixed world/law")
            values={};actions={}
            for arm in ARMS:
                v=list(map(rational,cache["values"]["normalized"][arm]));aa=cache["actions"][arm]
                need(len(v)==n and len(aa)==n and all(abs(x)<=F(5,2) for x in v),"cached exact normalized population/bound")
                need(all(type(a) is int and a in ids for a,ids in zip(aa,legal,strict=True)),"cached legal fixed policy")
                need(action_hash(aa)==wanted_actions[arm],"retained original full-forward action hash")
                rr=report["arms"][arm]["normalized_value"]
                need(rr["count"]==n and digest(list(map(str,v)))==rr["exact_vector_sha256"]
                     and rational(rr["root_exact"])==v[0],"retained exact all-state vector")
                if arm=="Q26":need(rr["exact_vector_sha256"]==expected["exact_value_sha256"][law],"Q26 independent original retained value binding")
                values[arm]=v;actions[arm]=aa
            need(prior_actions is None or prior_actions==actions,"one shared stored policy across the two laws")
            prior_actions=actions
            parsed,stats=point_graph(graph["graphs"][law],legal,state,report,p["structure"][str(wi)],cost)
            gh=graph_hash(parsed)
            need(gh==expected["known_graph_sha256"][law]==ob["graphs"][law]["observed_sha256"],"fixed normalized graph identity")
            groups.append({"world_index":wi,"world_id":expected["world_id"],"law":law,"legal":legal,"states":state,
                "graph":parsed,"stats":stats,"values":values,"actions":actions,"report":report,"graph_sha256":gh,
                "state_order_sha256":ob["state_order_observed_sha256"]})
        worlds.append({"world_id":expected["world_id"],"states":n,"state_order_sha256":ob["state_order_observed_sha256"],
                       "action_map_sha256":ob["action_map_observed_sha256"],"actual_action_sha256":wanted_actions,
                       "current_H_sha256_from_retained_evidence":expected["snapshot_H_sha256"],
                       "historical_H_sha256":expected["original_frozen_H_sha256"],"historical_H_mismatch_preserved":True})
    need(cost.counts["metadata_decodes"]==22 and cost.counts["graph_decodes"]==2
         and cost.counts["value_decodes"]==4 and cost.counts["source_graphs"]==4,"exact selective input counters")
    return groups,{"archives":audits,"completion_chain":chain,"worlds":worlds,
                   "source_protection":"all 2008 world-law state entries, including zero-occupancy states",
                   "new_checkpoint_NPZ_feature_score_array_decodes":0,"new_reference_DP_calls":0}
