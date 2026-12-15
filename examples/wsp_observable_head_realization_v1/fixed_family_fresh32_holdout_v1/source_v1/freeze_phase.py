"""Original bytes and six prescribed subset artifacts frozen before seed."""
from pathlib import Path
from common import need,parse,read,identity,canonical
import models,catalogue,original
def run(request,here,evidence,cost,check):
    pins=parse((here/"MODEL_INPUT_PINS.json").read_bytes())
    ep=parse((here/"EXPOSURE_PINS.json").read_bytes())
    sp=parse((here/"ORIGINAL_SOURCE_PINS.json").read_bytes())
    model=models.freeze(request["original_model_paths"],pins,request["prior_report_paths"],evidence,cost)
    known,proof=catalogue.load_catalogue(request["exposure_paths"],ep,cost)
    # Keep exact original catalogue bytes and the original producer receipts.
    for role,pin in ep["files"].items():
        b=read(request["exposure_paths"][role],pin,4*1024*1024)
        evidence.raw("private/catalogue/"+role+".original",b)
    cost["catalogue_original_copy_reads"]=3
    src=original.original_inputs(request["original_source_paths"],sp,evidence,cost)
    model["source_seal"]=request["source_seal"];model["protocol"]=request["protocol"]
    mp=evidence.save("MODEL_FREEZE.json",model)
    binding={"schema":"fresh-holdout-pre-entropy-input-binding-v1","source_seal":request["source_seal"],
        "protocol":request["protocol"],"model_freeze":mp,"catalogue":proof,"source_files":src,
        "original_model_pins":pins["inputs"],"prior_reports":pins["prior_reports"],
        "evaluator_truth_scope":"same pinned original learned/independent laws; no newly fitted law",
        "runtime_binding":request["runtime_binding"],"numerical_profile_newly_observed_by_this_phase":False,
        "entropy_draws":0,"new_worlds":0,"new_forward":0,"DP":0,"six_subset_words_from_original_PG4_only":True}
    ip=evidence.save("INPUT_BINDING.json",binding);check()
    return {"status":"COMPLETE_PRE_ENTROPY_FREEZE","source_seal":request["source_seal"],
      "protocol":request["protocol"],"model_freeze":mp,"input_binding":ip,"counts":cost,
      "complete_fixed_models":12,"unique_artifacts":11,"generation_authorized_by_this_receipt":False}
