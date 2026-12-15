"""One exact uniform scale; no fitted reward, score surrogate, search or DP."""
from fractions import Fraction as F
from common import S,need,digest

MODES=("A","Q26","B35","Q26_B35","RELAXED_MAX")

def nearest_even(value):
    need(isinstance(value,F),"exact rational rounding input")
    quotient,remainder=divmod(value.numerator,value.denominator)
    twice=2*remainder
    return quotient+int(twice>value.denominator or (twice==value.denominator and quotient%2!=0))

def weights(probabilities):
    need(1<=len(probabilities)<=3 and all(isinstance(p,F) and p>=0 for p in probabilities)
         and sum(probabilities,F(0))==1,"exact normalized probability row")
    scaled=[p*S for p in probabilities]
    base=[v.numerator//v.denominator for v in scaled]
    rem=[v-b for v,b in zip(scaled,base,strict=True)]
    deficit=S-sum(base)
    need(0<=deficit<len(base),"largest-remainder deficit")
    order=sorted(range(len(base)),key=lambda j:(-rem[j],j))
    chosen=set(order[:deficit])
    answer=[b+int(j in chosen) for j,b in enumerate(base)]
    error=sum((abs(F(g,S)-p) for g,p in zip(answer,probabilities,strict=True)),F(0))
    need(sum(answer)==S and all(0<=g<=S for g in answer)
         and error<=F(len(base),S),"mass-preserving Q32 and exact L1 bound")
    return answer,{"floor":base,"remainders_scaled_exact":list(map(str,rem)),
                   "round_up_original_edge_indices":order[:deficit],"coefficient_L1_error_exact":str(error)}

def prepare(group,api,cost):
    native_rows=[];witness=[];flat_action_ids=[];row_first=[];first=0
    largest_probability_error=largest_scaled_reward_error=F(0)
    for i,(row,legal) in enumerate(zip(group["graph"],group["legal"],strict=True)):
        cost.check();state_rows=[];state_witness=[];row_first.append(first)
        for a,entry in zip(legal,row,strict=True):
            ee=entry["edges"]
            # Fees are collapsed with ORIGINAL normalized p, not quantized g/S.
            b=entry["reward"]-sum((p*fee for p,ch,fee in ee),F(0))
            need(abs(b)<=1,"source terminal or fee-collapsed reward domain")
            rounded=nearest_even(F(S,4)*b)
            scaled_error=abs(F(rounded,S)-b/4)
            need(-(1<<30)<=rounded<=(1<<30) and scaled_error<=F(1,2*S),"Q32 reward magnitude/nearest-even bound")
            if ee:
                ww,ww_proof=weights([e[0] for e in ee])
                largest_probability_error=max(largest_probability_error,F(ww_proof["coefficient_L1_error_exact"]))
            else:
                ww=[];ww_proof={"coefficient_L1_error_exact":"0","round_up_original_edge_indices":[],"floor":[],"remainders_scaled_exact":[]}
            largest_scaled_reward_error=max(largest_scaled_reward_error,scaled_error)
            edges=tuple(api.Edge(ch,w) for (_,ch,_),w in zip(ee,ww,strict=True))
            state_rows.append((a,rounded,edges))
            state_witness.append({"action":a,"flattened_row":first,
                "source_reward_exact":str(entry["reward"]),"collapsed_original_reward_exact":str(b),
                "scale_exact":"1/4","stored_reward_raw":rounded,"scaled_reward_error_exact":str(scaled_error),
                "edges":[{"ordinal":j,"child":ch,"original_normalized_probability_exact":str(p),
                    "stored_weight_raw":w,"original_fee_exact":str(fee)}
                    for j,((p,ch,fee),w) in enumerate(zip(ee,ww,strict=True))],
                "probability_rounding":ww_proof})
            flat_action_ids.append(a);first+=1
        native_rows.append(state_rows);witness.append(state_witness)
    need(first==group["stats"]["actions"],"exact flattened row count")
    jobs=[]
    for mode in MODES:
        cost.check()
        states=[]
        for i,row in enumerate(native_rows):
            actions=tuple(api.Action(int(mode=="RELAXED_MAX" or a==group["actions"][mode][i]),r,e) for a,r,e in row)
            states.append(api.State(0,0,actions))
        graph=api.Graph(tuple(states))
        cost.add("encoded_packets")
        packet=api.encode_graph(graph)
        counts=api.validate_graph(graph)
        need(counts==(group["stats"]["states"],group["stats"]["actions"],group["stats"]["edges"]),"kernel graph count identity")
        need(len(packet)==48+32*counts[0]+32*counts[1]+16*counts[2],"packet extent")
        jobs.append({"mode":mode,"graph":graph,"packet":packet,"output_extent":api.output_bytes(counts[0]),
                     "group":group,"flat_action_ids":flat_action_ids,"row_first":row_first})
    proof={"world_id":group["world_id"],"law":group["law"],"graph_sha256":group["graph_sha256"],
        "counts":group["stats"]|{"eta_max":str(group["stats"]["eta_max"]),"epsilon_max":str(group["stats"]["epsilon_max"])},
        "scale_exact":"1/4","rounding":"nearest-even reward; largest remainder weights, original edge ordinal tie",
        "probability_mass_each_continuation_raw":S,"maximum_row_L1_error_exact":str(largest_probability_error),
        "maximum_scaled_reward_error_exact":str(largest_scaled_reward_error),
        "same_rows_and_words_all_modes":True,"fixed_modes_change_only_legal_mask":True,
        "all_original_source_states_and_legal_rows_retained":True,
        "zero_edges_duplicates_and_row_order_preserved":True,
        "source_Q_scores_used_as_rewards":False,
        "joint_law_weight_feasibility_claim":False,
        "all_state_uniform_original_unit_error_exact":str(F(95,S)),"rows":witness}
    proof["rows_sha256"]=digest(witness)
    return jobs,proof
