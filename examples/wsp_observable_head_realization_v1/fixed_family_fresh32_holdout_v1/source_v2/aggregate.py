"""All fixed arms reported; holdout never chooses or changes a candidate."""
from fractions import Fraction as F
from collections import defaultdict
from common import need
from limits import ARM_ORDER,SPLITS,LAWS,MAX_ROOT_MIXTURE_INPUT_TERMS
from legacy_risk import distribution_metrics
def exact(v):
    need(type(v) is str and str(F(v))==v,"canonical exact Fraction")
    return F(v)
def pool(distributions,cost):
    need(len(distributions)==16,"exactly16 equally mixed complete root laws")
    table=defaultdict(F)
    for dist in distributions:
        parsed=[(exact(v),exact(m)) for v,m in dist]
        need(parsed and all(m>0 for v,m in parsed) and sum((m for v,m in parsed),F(0))==1
             and len({v for v,m in parsed})==len(parsed),"complete root atom law")
        for value,mass in parsed:
            cost["root_mixture_input_terms"]=cost.get("root_mixture_input_terms",0)+1
            need(cost["root_mixture_input_terms"]<=MAX_ROOT_MIXTURE_INPUT_TERMS,"fixed pooled risk input budget")
            table[value]+=mass/16
    return table
def gate(candidate,baseline):
    delta=candidate["mean"]-baseline["mean"]
    groups=candidate["groups"];old=baseline["groups"]
    gates={"evidence_complete":True,"strict_equal64_mean_gain":delta>0,
        "four_group_primary_mean_non_drop":all(groups[g]["primary"]>=old[g]["primary"] for g in groups),
        "four_group_mixture_CVaR_non_drop":all(groups[g]["risk"]["lower_CVaR_5_percent"]>=old[g]["risk"]["lower_CVaR_5_percent"] for g in groups),
        "four_group_mixture_ES0_non_increase":all(groups[g]["risk"]["expected_shortfall_at_zero"]<=old[g]["risk"]["expected_shortfall_at_zero"] for g in groups)}
    return gates
def summarize(worlds,risks,cost):
    need(len(worlds)==32 and len({r["world"] for r in worlds})==32,"all32 retained; no failed-world dropping")
    values={};mixtures={}
    for arm in ARM_ORDER:
        if arm=="PG_ACCEPTED_A":continue
        groups={};all_roots=[]
        for split in SPLITS:
            selected=[r for r in worlds if r["split"]==split]
            need(len(selected)==16,"each split exactly16")
            for law in LAWS:
                name=split+"/"+law
                rs=[exact(r["roots"][law][arm]) for r in selected];all_roots+=rs
                table=pool([risks[r["world"]][law][arm] for r in selected],cost)
                risk=distribution_metrics(table.items())
                groups[name]={"primary":sum(rs,F(0))/16,"risk":risk,
                              "root_values":rs,"mixture_atoms":len(table)}
                mixtures[name+"/"+arm]=[[str(v),str(m)] for v,m in sorted(table.items())]
        values[arm]={"mean":sum(all_roots,F(0))/64,"groups":groups}
    values["PG_ACCEPTED_A"]=values["A"]
    output={}
    base=values["A"]
    for arm in ARM_ORDER:
        row=values[arm];g=gate(row,base);groups={}
        for name,data in row["groups"].items():
            previous=base["groups"][name];deltas=[a-b for a,b in zip(data["root_values"],previous["root_values"],strict=True)]
            groups[name]={"primary_mean_exact":str(data["primary"]),"primary_delta_exact":str(data["primary"]-previous["primary"]),
                "mixture_risk":{k:str(v) for k,v in data["risk"].items()},
                "mixture_risk_delta":{k:str(v-previous["risk"][k]) for k,v in data["risk"].items()},
                "paired_root_deltas_exact":list(map(str,deltas)),"negative_individual_roots":sum(v<0 for v in deltas),
                "individual_root_non_drop_is_gate":False}
        output[arm]={"equal64_primary_mean_exact":str(row["mean"]),"equal64_primary_delta_exact":str(row["mean"]-base["mean"]),
            "groups":groups,"five_frozen_gates":g,"finite_cohort_gate_pass":all(g.values()),
            "classification":"BASELINE_OR_FIXED_ALIAS" if arm in ("A","PG_ACCEPTED_A") else
                ("FROZEN_HOLDOUT_GATES_PASS" if all(g.values()) else "FROZEN_HOLDOUT_GATES_FAIL"),
            "accepted_for_production":False}
    contrasts={}
    for left,right in (("B4","PG_ACCEPTED_A"),("B4","PG4_RAW"),("AXIS0","PG4_RAW"),("AXIS1","PG4_RAW"),("AXIS1","B4")):
        contrasts[left+"-"+right]={"equal64_primary_difference_exact":str(values[left]["mean"]-values[right]["mean"]),
           "group_primary_difference_exact":{g:str(values[left]["groups"][g]["primary"]-values[right]["groups"][g]["primary"]) for g in values[left]["groups"]},
           "group_CVaR_difference_exact":{g:str(values[left]["groups"][g]["risk"]["lower_CVaR_5_percent"]-values[right]["groups"][g]["risk"]["lower_CVaR_5_percent"]) for g in values[left]["groups"]},
           "group_ES0_difference_exact":{g:str(values[left]["groups"][g]["risk"]["expected_shortfall_at_zero"]-values[right]["groups"][g]["risk"]["expected_shortfall_at_zero"]) for g in values[left]["groups"]}}
    return output,contrasts,mixtures
