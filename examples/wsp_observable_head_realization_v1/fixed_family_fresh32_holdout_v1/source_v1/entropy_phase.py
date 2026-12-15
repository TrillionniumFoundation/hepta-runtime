"""One128-bit entropy receipt after root-reviewed model freeze; no generation."""
import secrets
from common import need
from phase_links import freeze,approved_review
def run(request,here,evidence,cost,check):
    fr,models,inputs,root=freeze(request["freeze_binding"],request["source_seal"])
    expected={"source_seal":request["source_seal"],"protocol":request["protocol"],
              "freeze_result":request["freeze_binding"]["RESULTS"],
              "model_freeze":fr["model_freeze"],"input_binding":fr["input_binding"]}
    approved_review(request["root_review_path"],request["root_review"],"FREEZE_BEFORE_SINGLE_ENTROPY",expected)
    check()
    evidence.save("ENTROPY_INTENT.json",{"maximum_draws":1,"minimum_draws_started":0,
         "could_have_drawn_if_process_dies":True,"before_new_worlds":True,**expected})
    cost["entropy_draws_started"]=1
    raw=secrets.token_bytes(16)
    need(len(raw)==16,"exact128-bit entropy")
    cost["entropy_draws_returned"]=1
    seed=int.from_bytes(raw,"big")
    receipt={"schema":"fresh-holdout-one-entropy-receipt-v1","seed_unsigned128_decimal":str(seed),
       "entropy_hex":raw.hex(),"draw_calls":1,"source":"secrets.token_bytes(16)",
       "prior_bindings":expected,"root_review":request["root_review"],
       "generator_calls":0,"new_worlds":0,"new_model_calls":0,"second_seed_allowed":False}
    ep=evidence.save("ENTROPY_RECEIPT.json",receipt);check()
    return {"status":"COMPLETE_ONE_ENTROPY_NO_GENERATION","source_seal":request["source_seal"],
            "protocol":request["protocol"],"entropy_receipt":ep,"counts":cost,
            "generation_requires_separately_bound_receipt_and_root_GO":True}
