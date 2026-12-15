"""No value DP: retained-value residual bounds and fixed-label native comparisons."""
from fractions import Fraction as F
from common import K,VALUE_SCALE,need,bump,bounded_fraction,qmul
def selected(graph,i):
    rows=[a for a in graph.states[i].actions if a.legal]
    need(len(rows)==1,"fixed policy exactly one native legal row")
    return rows[0]
def prepare_A_bounds(p,c,check):
    v=p["values"];ticks=p["ticks"];g=p["A_graph"]
    delta=[];nu=[];has_positive=[]
    for i in range(len(v)):
        if i%64==0:check()
        a=selected(g,i)
        di=F(a.reward,K)+sum((F(e.weight,K)*v[e.successor]/VALUE_SCALE
                            for e in a.edges),F(0))-v[i]/VALUE_SCALE
        delta.append(bounded_fraction(di))
        nu.append(F(sum(0<e.weight<K for e in a.edges),2*K))
        has_positive.append(any(e.weight>0 for e in a.edges))
        bump(c,"retained_value_delta_rows")
    lower_layer=[F(0)]*7;upper_layer=[F(0)]*7;round_layer=[F(0)]*7
    for t,di,ni in zip(ticks,delta,nu,strict=True):
        lower_layer[t]=min(lower_layer[t],di)
        upper_layer[t]=max(upper_layer[t],di)
        round_layer[t]=max(round_layer[t],ni)
    bounds=[]
    for i,t in enumerate(ticks):
        if has_positive[i]:
            lo=delta[i]+sum(lower_layer[t+1:],F(0))
            hi=delta[i]+sum(upper_layer[t+1:],F(0))
            kr=min(F(1,131072),nu[i]+sum(round_layer[t+1:],F(0)))
        else:lo=hi=delta[i];kr=F(0)
        need(lo<=hi and 0<=kr<=F(1,131072),"no-DP error envelope")
        bounds.append((delta[i],lo,hi,kr))
    bump(c,"retained_baseline_states",len(v))
    return tuple(bounds)

def baseline_certificate(p,decoded,c,check):
    W=decoded["values_raw"];n=len(W);intervals=[];rows=[]
    need(n==len(p["values"]),"full baseline output states")
    for i in range(n):
        if i%64==0:check()
        di,lo,hi,kr=p["bounds"][i];value=p["values"][i]
        L=VALUE_SCALE*(F(W[i],K)-hi-kr)
        U=VALUE_SCALE*(F(W[i],K)-lo+kr)
        need(L<=value<=U,"full-state retained A containment")
        intervals.append((L,U))
        rows.append([str(value),str(di),str(lo),str(hi),str(kr),str(L),str(U)])
        bump(c,"all_state_A_containment_checks")
    return {"intervals":tuple(intervals),"private":{
      "schema":"q32-fixed-A-residual-certificate-v1",
      "columns":["retained_V","delta_scaled","input_lower_scaled","input_upper_scaled",
                 "kernel_abs_bound_scaled","original_value_lower","original_value_upper"],
      "states":rows,"all_retained_A_values_contained":True,
      "same_packet_kernel_bound_scaled":"1/131072",
      "generic_input_bound_scaled":str(7*max(abs(z[0]) for z in p["bounds"])),
      "bound_derivation":"signed seven-layer residual; no quantized occupancy or value DP",
      "normalization_scope":"stored P normalized exactly; fee folded with original P",
      "baseline_residual_ledger":p["residual_ledger"],
      "source_rows_ledger":p["source_rows_ledger"]}}
def universal_candidate_bound(p,i):
    a=selected(p["label_graph"],i);h=6-p["ticks"][i]
    if not a.edges:
        b=p["rows"][i][p["label_actions"][i]][0]
        return VALUE_SCALE*abs(F(a.reward,K)-b/VALUE_SCALE)
    # Distinguish input quantization from RN-even kernel propagation.
    input_scaled=F(h+1,2*K)+F(63*h*(h+1),8*K)
    native_scaled=F(64*h,2*K)
    return VALUE_SCALE*(input_scaled+native_scaled)

def interval_class(lo,hi):
    need(lo<=hi,"ordered comparison interval")
    if lo>0:return "STRICT_POSITIVE"
    if lo==0:return "NONNEGATIVE"
    if hi<0:return "STRICT_NEGATIVE"
    return "UNRESOLVED_OVERLAP_ZERO"

def changed_certificate(p,base,changed,A_cert,c,check):
    W0=base["values_raw"];W1=changed["values_raw"];n=len(W0)
    need(p["changed"] and len(W1)==n and p["world"]=="iid_00","fixed changed graph")
    a=selected(p["label_graph"],245)
    local=a.reward
    for e in a.edges:
        local+=qmul(e.weight,W0[e.successor]);bump(c,"local_integer_products")
    local-=W0[245];bump(c,"local_changed_integer_checks")
    need(all(W0[i]==W1[i] for i,t in enumerate(p["ticks"]) if t>5),
         "all strict descendants unchanged under fixed single-node switch")
    need(W1[245]-W0[245]==local,"antichain changed-node exact integer advantage")
    monotone=local>=0
    all_nonnegative=True;strict=0;intervals=[];rows=[];classes={}
    for i in range(n):
        if i%64==0:check()
        diff=W1[i]-W0[i];all_nonnegative &= diff>=0;strict+=int(diff>0)
        bump(c,"all_state_integer_comparisons")
        bnd=universal_candidate_bound(p,i)
        L=VALUE_SCALE*F(W1[i],K)-bnd;U=VALUE_SCALE*F(W1[i],K)+bnd
        # Necessary consequence of the separately reverified source antichain theorem.
        need(U>=p["values"][i],"candidate upper cannot contradict source non-drop theorem")
        al,au=A_cert["intervals"][i];pl,pu=L-au,U-al
        cls=interval_class(pl,pu);classes[cls]=classes.get(cls,0)+1
        rows.append([str(bnd),str(L),str(U),str(pl),str(pu),diff])
        intervals.append((L,U));bump(c,"changed_state_interval_rows")
    if monotone:need(all_nonnegative,"monotone RN-even induction and all-state readback")
    root_exact=F(p["source_change"]["candidate_root_exact"])
    need(intervals[0][0]<=root_exact<=intervals[0][1],
         "source scalar candidate root within no-full-V bound")
    bump(c,"root_candidate_scalar_derivations")
    paired=(intervals[0][0]-A_cert["intervals"][0][1],
            intervals[0][1]-A_cert["intervals"][0][0])
    return {"root_interval":intervals[0],"paired_root_interval":paired,
      "integer_root_difference":W1[0]-W0[0],
      "private":{"schema":"q32-fixed-label-no-full-V-certificate-v1",
        "columns":["candidate_abs_bound_original","candidate_lower","candidate_upper",
                   "paired_lower","paired_upper","signed_integer_delta"],
        "states":rows,"source_change":p["source_change"],
        "candidate_complete_exact_V_available":False,
        "candidate_complete_V_containment_claim":False,
        "universal_h6_original_abs_bound":"2105/1073741824",
        "input_and_kernel_rounding_are_separate_in_formula":True,
        "local_changed_integer_advantage":local,"integer_monotonic_premise":monotone,
        "all_state_integer_non_drop_observed":all_nonnegative,
        "strictly_positive_integer_state_count":strict,
        "integer_root_difference":W1[0]-W0[0],
        "strict_root_from_positive_local_only_claim":False,
        "paired_interval_classes":classes,
        "paired_root_interval_original":[str(x) for x in paired],
        "paired_root_class":interval_class(*paired),
        "source_antichain_root_exact":str(root_exact),
        "source_antichain_all_state_non_drop_reverified":True,
        "Q147_realization_risk_production_evaluation":False}}
