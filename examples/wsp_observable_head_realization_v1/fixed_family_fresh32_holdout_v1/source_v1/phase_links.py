"""Byte identity and completed-owner links; no authority from a missing record."""
from pathlib import Path
from common import need,read,parse,identity,canonical
def previous(binding,stage,status,seal):
    root=Path(binding["directory"]);need(root.is_absolute(),"previous absolute evidence path")
    c=parse(read(str(root/"COMPLETE.json"),binding["COMPLETE"],1024*1024))
    result=parse(read(str(root/"RESULTS.json"),c["results"],8*1024*1024))
    owner=parse(read(binding["owner_path"],binding["OWNER"],1024*1024))
    need(c["status"]==result["status"]==status and result["source_seal"]==seal,
         "same-source previous phase complete and expected status")
    need(owner["status"]=="CHILD_SUCCEEDED" and owner["stage"]==stage and
         owner["reaped"] is True and owner["exit_code"]==0 and
         owner["child_evidence_directory"]==str(root),"same-phase authoritative completed owner")
    need(binding["RESULTS"]==c["results"],"explicit result pin matches COMPLETE")
    return result,root
def qualification(binding,seal):
    q,_=previous(binding,"QUALIFY","PASS_FRESH_HOLDOUT_PURE_LINKS",seal)
    need(q["counts"]["checks"]==18 and q["counts"]["real_model"]==0 and
         q["counts"]["world_generation"]==0 and q["counts"]["entropy_draws"]==0,"fixed18 pure checks only")
    return binding
def freeze(binding,seal):
    result,root=previous(binding,"FREEZE","COMPLETE_PRE_ENTROPY_FREEZE",seal)
    m=parse(read(str(root/"MODEL_FREEZE.json"),result["model_freeze"],2*1024*1024))
    i=parse(read(str(root/"INPUT_BINDING.json"),result["input_binding"],2*1024*1024))
    need(m["source_seal"]==i["source_seal"]==seal and m["entropy_draws"]==0 and m["new_worlds"]==0,
         "same-source complete freeze precedes entropy")
    return result,m,i,root
def approved_review(path,pin,scope,expected):
    r=parse(read(path,pin,1024*1024))
    need(r["schema"]=="fresh-holdout-root-phase-review-v1" and r["scope"]==scope and
         r["production_adoption"] is False and r["complete_byte_readback"] is True,"explicit root phase review")
    need(r["binding"]==expected,"root review binds exact preceding bytes")
    return identity(canonical(r))
