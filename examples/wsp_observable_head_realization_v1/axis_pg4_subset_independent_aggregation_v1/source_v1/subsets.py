"""All eight fixed interventions; new six are checked, not reselected."""
from fractions import Fraction as F
from audit_io import need,equal,COUNTS
from exact import ROOT,GROUP,METRICS,q,roots,risk_policy,root_order,verify_gate,lattice,string_map
def run(data,risk,pg_risk,axis_values,axis_laws):
    r=data["SUBSETS_RESULTS.json"];pg=data["PG3_RESULTS.json"]
    equal(set(risk),{"A",*map(str,range(1,7))},"seven newly retained subset risk arms")
    equal(set(pg_risk),{"A","4","5"},"complete original PG3 risk container, ordinal5 not used as endpoint")
    equal(set(r["root_values_exact"]),set(map(str,range(8))),"all eight root outcome corners")
    values={m:roots(r["root_values_exact"][str(m)]) for m in range(8)}
    pg_values={"A":roots(pg["baseline_roots_exact"]),"4":roots(pg["candidate_evaluations"]["4"]["root_values_exact"])}
    equal(values[0],pg_values["A"],"original0=A roots")
    equal(values[7],pg_values["4"],"original7=PG4 roots")
    equal(values[0],axis_values["A"],"same physical A baseline across studies")
    old_pools={};old_individual={};old_laws={}
    for k in ("A","4"):
        old_pools[k],old_individual[k],old_laws[k]=risk_policy(pg_risk[k],pg["root_mixture_risk_metrics"][k])
    pools={7:old_pools["4"]};individual={7:old_individual["4"]};laws={7:old_laws["4"]}
    for m in range(7):
        name="A" if m==0 else str(m)
        pools[m],individual[m],laws[m]=risk_policy(risk[name],r["root_mixture_risk_metrics"][str(m)])
    equal(laws[0],old_laws["A"],"same original A root distributions PG4/subsets")
    equal(laws[0],axis_laws["A"],"same original A root distributions axis/subsets")
    for g in GROUP:
        for metric in METRICS:
            equal(pools[7][g][metric],q(r["root_mixture_risk_metrics"]["7"][g][metric]),"reused full endpoint pooled risk")
    reports={}
    for m in range(1,7):
        reports[str(m)]=verify_gate(r["candidate_evaluations"][str(m)],values[m],values[0],pools[m],pools[0],True)
    old=verify_gate(r["full_endpoint_original_gates"],values[7],values[0],pools[7],pools[0],True)
    for key in ("status","gates","delta_J_exact","group_primary_delta_exact","group_legacy_CVaR_delta_exact","group_legacy_shortfall_delta_exact"):
        equal(r["full_endpoint_original_gates"][key],pg["candidate_evaluations"]["4"][key],"unchanged full PG4 gate "+key)
    table=data["SUBSETS_TABLES.json"];original=data["SUBSETS_FACTORIAL.json"]
    equal(set(table),{"root_values","expected_stored_fees","expected_stored_terminal_rewards","per_root_risk","mixture_risk"},"complete retained eight-corner tables")
    fees={};reward={}
    for m in range(8):
        k=str(m);equal(table["root_values"][k],r["root_values_exact"][k],"full original root table")
        equal(set(table["expected_stored_fees"][k]),set(ROOT),"all64 fee records")
        equal(set(table["expected_stored_terminal_rewards"][k]),set(ROOT),"all64 reward records")
        equal(set(table["per_root_risk"][k]),set(ROOT),"all64 individual risk records")
        fees[m]={key:q(v) for key,v in table["expected_stored_fees"][k].items()}
        reward[m]={key:q(v) for key,v in table["expected_stored_terminal_rewards"][k].items()}
        for key in ROOT:
            equal(values[m][0][key],reward[m][key]-fees[m][key],"512 retained reward-fee arithmetic identities")
            need(fees[m][key]>=0 and abs(reward[m][key])<=1,"finite retained reward/fee ranges")
            for metric in METRICS:
                equal(individual[m][key][metric],q(table["per_root_risk"][k][key][metric]),"complete independently computed root risk metric")
        for g in GROUP:
            for metric in METRICS:equal(pools[m][g][metric],q(table["mixture_risk"][k][g][metric]),"retained pooled risk table")

    out={"primary_equal64":lattice({m:values[m][2] for m in range(8)},original["primary_equal64"]),
         "groups":{},"root_primary":{},"root_risk":{}}
    equal(set(original["root_primary"]),set(ROOT),"all original root primary contrast tables")
    equal(set(original["root_risk"]),set(ROOT),"all original root risk contrast tables")
    for key in ROOT:
        out["root_primary"][key]=lattice({m:values[m][0][key] for m in range(8)},original["root_primary"][key])
        out["root_risk"][key]={metric:lattice({m:individual[m][key][metric] for m in range(8)},original["root_risk"][key][metric])
            for metric in ("mean","lower_CVaR_5_percent","expected_shortfall_at_zero")}
    equal(set(original["groups"]),set(GROUP),"all original group contrast tables")
    for g in GROUP:
        keys=root_order(g);old_group=original["groups"][g]
        entry={"primary":lattice({m:values[m][1][g] for m in range(8)},old_group["primary"]),
            "stored_fee":lattice({m:sum((fees[m][key] for key in keys),F(0))/16 for m in range(8)},old_group["stored_fee"]),
            "stored_terminal_reward":lattice({m:sum((reward[m][key] for key in keys),F(0))/16 for m in range(8)},old_group["stored_terminal_reward"])}
        for metric in METRICS:entry["mixture_"+metric]=lattice({m:pools[m][g][metric] for m in range(8)},old_group["mixture_"+metric])
        out["groups"][g]=entry
    equal(COUNTS["factorial_tables"],289,"complete original factorial coverage")
    equal(COUNTS["conditional_effects"],3468,"289 times12 conditional effects")
    equal(COUNTS["Mobius_terms"],2023,"289 times7 Mobius interactions")
    need(original["new_policy_selection"] is False,"no posthoc selection")
    public={"six_candidate_audits":reports,"original_full_PG4_audit":old,
       "primary_equal64_factorial":out["primary_equal64"],
       "group_primary_and_risk_factorials":{g:{k:v for k,v in row.items() if k in ("primary","mixture_lower_CVaR_5_percent","mixture_expected_shortfall_at_zero")} for g,row in out["groups"].items()},
       "full_factorial_table_count":289,"all_new_subsets_reported_no_choice":True,
       "fee_reward_scope":"Retained fee/reward table arithmetic and ranges verified; graph/path extraction of fees not independently repeated",
       "risk_contrasts_scope":"Mix16 original roots first; nonlinear CVaR contrasted afterwards; finite parameter intervention, no population or circuit-semantic inference"}
    return public,out
