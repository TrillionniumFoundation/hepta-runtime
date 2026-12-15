"""Single future cohort; all fixed endpoints, no training or new selection."""
from pathlib import Path
from fractions import Fraction as F
from common import need,read,parse,identity,canonical,gunzip
from phase_links import freeze,previous,approved_review
from limits import ARM_ORDER,LAWS
import original,generator,catalogue,models,world,aggregate

def run(request,here,evidence,cost,check):
    fr,frozen,inputs,freeze_root=freeze(request["freeze_binding"],request["source_seal"])
    er,entropy_root=previous(request["entropy_binding"],"ENTROPY","COMPLETE_ONE_ENTROPY_NO_GENERATION",request["source_seal"])
    entropy=parse(read(str(entropy_root/"ENTROPY_RECEIPT.json"),er["entropy_receipt"],1024*1024))
    expected={"source_seal":request["source_seal"],"protocol":request["protocol"],
       "freeze_result":request["freeze_binding"]["RESULTS"],"model_freeze":fr["model_freeze"],
       "input_binding":fr["input_binding"]}
    need(entropy["prior_bindings"]==expected and entropy["draw_calls"]==1 and entropy["generator_calls"]==0,
         "one actual entropy after this exact model freeze")
    seed=int(entropy["seed_unsigned128_decimal"])
    need(type(entropy["seed_unsigned128_decimal"]) is str and str(seed)==entropy["seed_unsigned128_decimal"]
         and 0<=seed<1<<128 and int(entropy["entropy_hex"],16)==seed,"complete128-bit seed")
    expected["entropy_result"]=request["entropy_binding"]["RESULTS"];expected["entropy_receipt"]=er["entropy_receipt"]
    approved_review(request["root_review_path"],request["root_review"],"PUBLISHED_SINGLE_ENTROPY_BEFORE_GENERATOR",expected)
    # No scientific value calls precede all identities, qualification, and profile.
    import numpy as np
    need(np.__version__=="2.3.5","frozen original RNG/library version")
    profile=original.numeric_profile(np,request["runtime_binding"])
    need(inputs["runtime_binding"]==request["runtime_binding"],"runtime selected before entropy")
    evidence.save("NUMERIC_PROFILE_BEFORE.json",profile)
    frozen_models={}
    for arm in ARM_ORDER:
        if arm=="PG_ACCEPTED_A":continue
        item=frozen["models"][arm]
        raw=read(str(freeze_root/("private/models/"+arm+".json.gz")),item["gzip"],1024*1024)
        obj=parse(gunzip(raw,1024*1024))
        need(identity(canonical(obj))==item["canonical"],"same pre-entropy complete model")
        frozen_models[arm]=obj
        evidence.raw("private/frozen_models/"+arm+".json.gz",raw)
    cost["frozen_model_gzip_reads"]=11
    for arm,obj in frozen_models.items():
        need(models.support(obj,frozen_models["A"])==frozen["models"][arm]["support"],"frozen same three-word support")
    ep=parse((here/"EXPOSURE_PINS.json").read_bytes())
    paths={k:str(freeze_root/("private/catalogue/"+k+".original")) for k in ep["files"]}
    known,proof=catalogue.load_catalogue(paths,ep,cost)
    need(proof==inputs["catalogue"],"same full catalogue before entropy")
    ctx,Actor,planning,law_graph,gen_source=original.load_context(np,freeze_root/"private/original_sources",inputs["source_files"],cost)
    protocol=parse((here/"PROTOCOL_FROZEN.json").read_bytes())
    schedule=dict(protocol["schedule"]);schedule["seed"]=seed
    # This call occurs once. It retains every drawn public row before collision
    # validation; a collision/cap/failure never redraws or replaces a world.
    rows,generation=generator.generate(gen_source,ctx,known,schedule,evidence,cost,check)
    sp=evidence.save("FRESH_SCHEDULES.json",rows);evidence.save("GENERATION_RECEIPT.json",generation)
    reports=[];risks={}
    for i,item in enumerate(rows):
        check()
        report,root_risk=world.evaluate(np,ctx,Actor,planning,law_graph,frozen_models,item,i,evidence,cost,check)
        reports.append(report);risks[report["world"]]=root_risk
    need(cost["worlds_completed"]==32 and cost["world_enumerations_started"]==32 and
         cost["law_graph_calls_started"]==cost["law_graph_calls_returned"]==64 and
         cost["actual_predict_started"]==cost["actual_predict_returned"]==11*cost["states_enumerated"] and
         cost["fresh_value_passes"]==cost["risk_distribution_passes"]==704 and
         cost["fresh_baseline_value_passes"]==cost["fresh_baseline_risk_passes"]==64 and
         cost["fresh_candidate_value_passes"]==cost["fresh_candidate_risk_passes"]==640,
         "complete all fixed arms/cohort/laws and declared new baseline work")
    arms,contrasts,mixtures=aggregate.summarize(reports,risks,cost)
    evidence.zipped("private/ROOT_RISK_DISTRIBUTIONS.json.gz",risks)
    evidence.zipped("private/GROUP_RISK_MIXTURES.json.gz",mixtures)
    evidence.save("GRAPH_ARITHMETIC_AUDIT.json",dict(ctx.arithmetic_audit))
    after=original.numeric_profile(np,request["runtime_binding"])
    need(after==profile,"same complete profile after all fresh evaluation")
    evidence.save("NUMERIC_PROFILE_AFTER.json",after)
    check()
    return {"status":"COMPLETE_FIXED_FRESH32_TWELVE_LABEL_EVALUATION","source_seal":request["source_seal"],
       "protocol":request["protocol"],"source_model_freeze":fr["model_freeze"],
       "source_entropy_receipt":er["entropy_receipt"],"catalogue_binding":proof,
       "schedules":sp,"arms":arms,"predeclared_contrasts":contrasts,"counts":cost,
       "model_selection_on_holdout":False,"new_candidate_on_holdout":False,"production_adoption":False,
       "aliases":{"PG_ACCEPTED_A":"A"},"new_baseline_DP_is_explicit":True,
       "freshness_scope":"disjoint from3376 pinned physical signatures, not unknown external history",
       "law_scope":"each original evaluator law fixed over a whole trajectory; no new unknown-law or market evidence",
       "statistical_unit":"32 worlds; two evaluator laws are correlated repeated measurements",
       "population_significance_claim":False,"this_cohort_exposed_after_execution":True}
