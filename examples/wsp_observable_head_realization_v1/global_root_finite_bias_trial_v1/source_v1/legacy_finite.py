"""Exact finite-DAG accounting for the four predeclared Q/B arms.

Only a frozen finite graph is evaluated. Raw stored probabilities, normalized
point-law probabilities and the original binary64 DP are different objects.
"""
from fractions import Fraction as F
import hashlib
import json

TERMINAL = (0, 4, 5)
ARMS = ("A", "Q26", "B35", "Q26_B35")
CONTRASTS = (("Q26","A"), ("B35","A"), ("Q26_B35","A"),
             ("Q26_B35","Q26"), ("Q26_B35","B35"))

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def exact_vector(values):
    return [str(x) for x in values]

def vector_report(values):
    return dict(count=len(values), minimum_exact=str(min(values)),
                maximum_exact=str(max(values)), root_exact=str(values[0]),
                negative=sum(v<0 for v in values), zero=sum(v==0 for v in values),
                positive=sum(v>0 for v in values),
                exact_vector_sha256=digest(exact_vector(values)))

def validate_graph(world, law):
    n = len(world["states"]); masks = world["masks"]
    raw = world["raw"][law]
    if len(raw["edges"]) != n or len(raw["terminal_rewards"]) != n:
        raise ValueError("graph extent")
    row_errors, etas = [], []
    for i, state in enumerate(world["states"]):
        if len(raw["edges"][i]) != 3 or len(masks[i]) != 6:
            raise ValueError("six-action graph schema")
        for a in (1,2,3):
            outgoing = raw["edges"][i][a-1]
            if not masks[i][a]:
                if outgoing: raise ValueError("illegal continuation has edges")
                continue
            if not outgoing: raise ValueError("legal continuation lacks edges")
            total = F(0)
            for probability, child, fee in outgoing:
                pp, ff = F(float(probability)), F(float(fee))
                if pp < 0 or ff < 0 or not i < child < n:
                    raise ValueError("probability, fee or topological child")
                if world["states"][child]["tick"] != state["tick"]+1:
                    raise ValueError("fixed one-tick transition schema")
                total += pp
                etas.append(ff-(F(float(world["states"][child]["charges"]))
                                  -F(float(state["charges"]))))
            if total <= 0: raise ValueError("empty positive transition mass")
            row_errors.append(total-1)
    return dict(continuation_rows=len(row_errors),
        raw_row_mass_deviation_max_exact=str(max(map(abs,row_errors),default=F(0))),
        fee_roundoff_eta_nonzero=sum(e!=0 for e in etas),
        fee_roundoff_eta_max_absolute_exact=str(max(map(abs,etas),default=F(0))),
        fee_roundoff_eta_sha256=digest(exact_vector(etas)),
        fee_rule="F(stored fee)=F(child charges)-F(parent charges)+eta",
        edges=len(etas),topological_graph=True)

def outgoing(world, law, i, a, mode):
    raw = world["raw"][law]["edges"][i][a-1]
    values = [(F(float(p)), int(child), F(float(fee))) for p,child,fee in raw]
    if mode == "normalized":
        total = sum((p for p,_,_ in values),F(0))
        if total <= 0: raise ValueError("normalization mass")
        return tuple((p/total,child,fee) for p,child,fee in values)
    if mode != "raw_words": raise ValueError("graph mode")
    return tuple(values)

def values(world, law, actions, mode):
    n = len(world["states"])
    if len(actions)!=n: raise ValueError("policy extent")
    answer = [F(0)]*n
    for i in reversed(range(n)):
        a = int(actions[i])
        if not 0<=a<6 or not world["masks"][i][a]:
            raise ValueError("illegal policy action")
        if a in TERMINAL:
            answer[i]=F(float(world["raw"][law]["terminal_rewards"][i,a]))
        else:
            answer[i]=sum((p*(answer[child]-fee)
                           for p,child,fee in outgoing(world,law,i,a,mode)),F(0))
    return answer

def occupancy(world, law, actions, baseline_values, policy_values):
    n = len(world["states"]); d=[F(0)]*n; d[0]=F(1)
    terminal_mass=terminal_charges=reward=fee_total=charge_difference_total=eta_total=advantage_total=F(0)
    action_occupancy=[F(0)]*6; advantage=[F(0)]*n
    for i in range(n):
        a=int(actions[i]); action_occupancy[a]+=d[i]
        if a in TERMINAL:
            r=F(float(world["raw"][law]["terminal_rewards"][i,a]))
            terminal_mass+=d[i];reward+=d[i]*r
            terminal_charges+=d[i]*F(float(world["states"][i]["charges"]))
            advantage[i]=r-baseline_values[i]
        else:
            transitions=outgoing(world,law,i,a,"normalized")
            advantage[i]=sum((p*(baseline_values[child]-fee)
                               for p,child,fee in transitions),F(0))-baseline_values[i]
            for p,child,fee in transitions:
                mass=d[i]*p;d[child]+=mass
                exact_charge=F(float(world["states"][child]["charges"]))-F(float(world["states"][i]["charges"]))
                fee_total+=mass*fee;charge_difference_total+=mass*exact_charge
                eta_total+=mass*(fee-exact_charge)
        advantage_total+=d[i]*advantage[i]
    if terminal_mass!=1:raise ValueError("normalized terminal occupancy mass")
    if reward-fee_total!=policy_values[0]:raise ValueError("reward-cost/root value identity")
    if fee_total!=charge_difference_total+eta_total:raise ValueError("fee eta accounting")
    if charge_difference_total!=terminal_charges-F(float(world["states"][0]["charges"])):
        raise ValueError("normalized charge telescoping identity")
    if advantage_total!=policy_values[0]-baseline_values[0]:
        raise ValueError("candidate-occupancy performance-difference identity")
    report=dict(root_value_exact=str(policy_values[0]),terminal_mass_exact=str(terminal_mass),
        expected_terminal_reward_exact=str(reward),expected_stored_fee_exact=str(fee_total),
        expected_charge_difference_exact=str(charge_difference_total),
        expected_terminal_charges_exact=str(terminal_charges),charge_telescoping_identity_exact=True,
        expected_fee_roundoff_eta_exact=str(eta_total),
        expected_state_visits_exact=str(sum(d,F(0))),
        by_action_expected_visits_exact={str(a):str(v) for a,v in enumerate(action_occupancy)},
        candidate_occupancy_sha256=digest(exact_vector(d)),
        baseline_relative_advantage_sha256=digest(exact_vector(advantage)),
        root_delta_via_candidate_occupancy_exact=str(advantage_total),
        performance_difference_identity_exact=True,
        reward_minus_cost_identity_exact=True,zero_occupancy_states_retained=True)
    return report,d,advantage

def weighted_mean(values, weights):
    if len(values)!=len(weights):raise ValueError("metric weight extent")
    total=sum(weights,F(0))
    if total<=0:raise ValueError("metric nonpositive weight")
    return sum((v*w for v,w in zip(values,weights,strict=True)),F(0))/total

def bernoulli_losses(probability, truth):
    """Single positive-class expected Brier for Y~Bernoulli(truth)."""
    if not probability or len(probability)!=len(truth):
        raise ValueError("calibration probability/truth extent")
    if any(p<0 or p>1 for p in probability):
        raise ValueError("score-implied probability domain")
    if any(y<0 or y>1 for y in truth):
        raise ValueError("law posterior domain")
    soft=[(p-y)**2 for p,y in zip(probability,truth,strict=True)]
    expected=[s+y*(1-y) for s,y in zip(soft,truth,strict=True)]
    return soft,expected

def calibration(world, law, scores, own_occupancy, baseline_occupancy):
    n=len(world["states"])
    probability=[(F(float(row[5]))+1)/2 for row in scores]
    truth=[F(float(x)) for x in world["raw"][law]["posterior"]]
    if len(probability)!=n or len(truth)!=n:
        raise ValueError("calibration state extent")
    squared,expected=bernoulli_losses(probability,truth)
    bins=[]
    for b in range(10):
        lo,hi=F(b,10),F(b+1,10)
        ids=[i for i,p in enumerate(probability) if lo<=p and (p<hi or b==9 and p==hi)]
        if ids:
            bins.append(dict(lower_exact=str(lo),upper_exact=str(hi),right_closed=b==9,
                states=len(ids),mean_score_probability_exact=str(sum((probability[i] for i in ids),F(0))/len(ids)),
                mean_law_posterior_exact=str(sum((truth[i] for i in ids),F(0))/len(ids))))
        else:bins.append(dict(lower_exact=str(lo),upper_exact=str(hi),right_closed=b==9,states=0))
    return dict(definition="score-implied rational p=(F(stored q5)+1)/2; not reconstructed historical returned belief",
        legacy_brier_named_fields_are_soft_target_squared_error=True,
        soft_target_squared_error_definition="(p-y)^2",
        expected_bernoulli_brier_definition="E[(p-Y)^2|state]=(p-y)^2+y*(1-y), Y~Bernoulli(y); single-class convention; two-class sum is twice this",
        all_state_mean_brier_exact=str(sum(squared,F(0))/n),
        root_brier_exact=str(squared[0]),
        fixed_baseline_occupancy_brier_exact=str(weighted_mean(squared,baseline_occupancy)),
        own_policy_occupancy_brier_exact=str(weighted_mean(squared,own_occupancy)),
        all_state_mean_soft_target_squared_error_exact=str(sum(squared,F(0))/n),
        root_soft_target_squared_error_exact=str(squared[0]),
        fixed_baseline_occupancy_soft_target_squared_error_exact=str(weighted_mean(squared,baseline_occupancy)),
        own_policy_occupancy_soft_target_squared_error_exact=str(weighted_mean(squared,own_occupancy)),
        all_state_mean_expected_bernoulli_brier_exact=str(sum(expected,F(0))/n),
        root_expected_bernoulli_brier_exact=str(expected[0]),
        fixed_baseline_occupancy_expected_bernoulli_brier_exact=str(weighted_mean(expected,baseline_occupancy)),
        own_policy_occupancy_expected_bernoulli_brier_exact=str(weighted_mean(expected,own_occupancy)),
        mean_score_implied_probability_exact=str(sum(probability,F(0))/n),
        score_implied_probability_sha256=digest(exact_vector(probability)),
        per_state_brier_sha256=digest(exact_vector(squared)),
        per_state_soft_target_squared_error_sha256=digest(exact_vector(squared)),
        per_state_expected_bernoulli_brier_sha256=digest(exact_vector(expected)),bins=bins)

def transitions(before,after):
    if len(before)!=len(after):raise ValueError("action contrast extent")
    counts=[[0]*6 for _ in range(6)]
    for x,y in zip(before,after,strict=True):counts[int(x)][int(y)]+=1
    return dict(counts=counts,changed=sum(int(x)!=int(y) for x,y in zip(before,after,strict=True)),
        continuation_to_terminal=sum(counts[a][b] for a in (1,2,3) for b in TERMINAL),
        terminal_to_continuation=sum(counts[a][b] for a in TERMINAL for b in (1,2,3)),
        submit_direction_flips=counts[4][5]+counts[5][4])

def compare(world, law, actions, scores, float_dp, progress):
    if tuple(actions)!=ARMS or tuple(scores)!=ARMS:raise ValueError("frozen four-arm order")
    valid=validate_graph(world,law)
    tables={mode:{} for mode in ("normalized","raw_words")}
    floating={};occ={};reports={}
    for arm in ARMS:
        for mode in tables:
            progress["exact_"+mode+"_value_world_passes"]+=1
            tables[mode][arm]=values(world,law,actions[arm],mode)
        progress["original_binary64_DP_world_passes"]+=1
        floating[arm]=float_dp(list(range(len(world["states"]))),actions[arm],
            world["raw"][law]["terminal_rewards"],world["raw"][law]["edges"])
    baseline=tables["normalized"]["A"]
    for arm in ARMS:
        progress["exact_normalized_root_occupancy_world_passes"]+=1
        occ_report,d,adv=occupancy(world,law,actions[arm],baseline,tables["normalized"][arm])
        occ[arm]=d
        raw_delta=[x-y for x,y in zip(tables["raw_words"][arm],tables["raw_words"]["A"],strict=True)]
        norm_delta=[x-y for x,y in zip(tables["normalized"][arm],baseline,strict=True)]
        machine=[F(float(x)) for x in floating[arm]]
        reports[arm]=dict(
            normalized_value=vector_report(tables["normalized"][arm]),
            normalized_delta_from_A=vector_report(norm_delta),
            literal_raw_word_value=vector_report(tables["raw_words"][arm]),
            literal_raw_word_delta_from_A=vector_report(raw_delta),
            original_binary64_root_value=float(floating[arm][0]),
            original_binary64_root_delta=float(floating[arm][0]-floating["A"][0]),
            original_binary64_value_sha256=hashlib.sha256(floating[arm].astype("<f8").tobytes()).hexdigest(),
            raw_word_vs_normalized_max_exact=str(max(abs(a-b) for a,b in zip(tables["raw_words"][arm],tables["normalized"][arm],strict=True))),
            original_binary64_vs_exact_raw_max_exact=str(max(abs(a-b) for a,b in zip(machine,tables["raw_words"][arm],strict=True))),
            occupancy=occ_report)
    for arm in ARMS:
        reports[arm]["calibration"]=calibration(world,law,scores[arm],occ[arm],occ["A"])
    contrasts={}
    for new,old in CONTRASTS:
        name=new+"-"+old
        contrasts[name]=dict(
            normalized_delta=vector_report([a-b for a,b in zip(tables["normalized"][new],tables["normalized"][old],strict=True)]),
            literal_raw_delta=vector_report([a-b for a,b in zip(tables["raw_words"][new],tables["raw_words"][old],strict=True)]),
            action_changes=transitions(actions[old],actions[new]))
    interaction={mode:[q_b-q-b+a for q_b,q,b,a in zip(tables[mode]["Q26_B35"],
        tables[mode]["Q26"],tables[mode]["B35"],tables[mode]["A"],strict=True)] for mode in tables}
    public=dict(law=law,states=len(world["states"]),graph_validation=valid,arms=reports,contrasts=contrasts,
        interaction={k:vector_report(v) for k,v in interaction.items()},
        primary_scope="exact frozen normalized finite point-law graph",
        raw_weights_are_not_assumed_normalized=True,general_NDU_or_profit_proof=False)
    private=dict(values={mode:{arm:exact_vector(v) for arm,v in row.items()} for mode,row in tables.items()},
        occupancy={arm:exact_vector(v) for arm,v in occ.items()},
        actions={arm:[int(a) for a in v] for arm,v in actions.items()},
        interaction={k:exact_vector(v) for k,v in interaction.items()})
    return public,private
