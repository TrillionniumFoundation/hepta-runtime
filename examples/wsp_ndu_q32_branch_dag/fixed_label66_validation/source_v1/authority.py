"""Read exact pre-existing qualification receipts; do not rerun qualification."""
from common import need,regular_bytes,parse,bump,record
IMAGE={"bytes":48544,"sha256":"318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5"}
ENTRY="wspndu_q32dag_f10"
AUTHORITY={
 "RESULT.json":{"bytes":42500,"sha256":"bd4c464a1d8cc338e040a07c8801972ae58137cba61051a93ce90673d9af8011"},
 "COMPLETE.json":{"bytes":588,"sha256":"6e34f2c3251c51342c9a915cafe211ee2d5d3e3a880ead189531b287c2adf0c5"}}
def verify_authority(paths,c):
    need(set(paths)==set(AUTHORITY),"exact two original authority receipts")
    data={}
    for name in ("RESULT.json","COMPLETE.json"):
        raw=regular_bytes(paths[name],AUTHORITY[name])
        bump(c,"kernel_authority_reads");data[name]=parse(raw)
    r=data["RESULT.json"];q=data["COMPLETE.json"]
    need(r["schema"]=="wsp-ndu-q32-branch-dag-qualification-v1" and
         q["schema"]=="wsp-ndu-q32-branch-dag-qualification-complete-v1",
         "original qualification schema")
    need(r["status"]==q["status"]=="PASS_FIXED_SYNTHETIC_MATRIX" and
         r["native_image_sha256"]==IMAGE["sha256"] and
         q["result"]==AUTHORITY["RESULT.json"],"original image qualification link")
    need(q["source_protocol_sha256"]==r["source_protocol_sha256"]==
         "c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2"
         and q["build_binding_sha256"]==r["build_binding_sha256"],
         "original frozen scientific source and build binding")
    for k in ("native_call_intents","native_wrapper_attempted_calls",
              "native_calls_returned","completed_operations"):
        need(r[k]==78,"old78 native count")
    need(r["reference_dp_intents"]==r["reference_dp_calls_returned"]==
         q["reference_dp_calls_returned"]==66 and q["native_calls_returned"]==78
         and len(r["host_refusals"])==10 and len(r["cases"])==78,
         "original78 native versus66 reference and10 host refusal distinction")
    need({kind:sum(x["kind"]==kind for x in r["cases"]) for kind in ("valid","invalid","alias")}
         =={"valid":33,"invalid":43,"alias":2},"original native matrix categories")
    need(r["uniform_same_stored_input_error_bound_physical"]=="1/131072" and
         r["uniform_same_stored_input_error_bound_raw"]==32768 and
         r["ideal_action_identity_claim"] is False and
         q["accepted_before_cooperative_deadline"] is True,"original numerical bound scope")
    return {"receipts":AUTHORITY,"image":IMAGE,"entry":ENTRY,
       "source_protocol_sha256":r["source_protocol_sha256"],
       "build_binding_sha256":r["build_binding_sha256"],
       "old78_native_and66_reference_and10_host_not_repeated":True,
       "trust_boundary":"exact retained authoritative receipts and original compiler theorem;"
                        "no independent rerun of original native matrix or machine-code proof"}
