"""One successful same-source pure qualification is a prerequisite, never inferred."""
from pathlib import Path
from common import need,read,parse
def qualification_link(binding,seal):
    p=Path(binding["directory"])
    c=parse(read(str(p/"COMPLETE.json"),binding["complete"],1024*1024))
    r=parse(read(str(p/"RESULTS.json"),c["results"],1024*1024))
    need(c["status"]==r["status"]=="PASS_PG4_SUBSET_PURE_MATRIX" and
         r["source_seal"]==seal and r["counts"]["checks"]==14 and
         r["counts"]["toy_JSON_materializations"]==8 and r["counts"]["expected_rejections"]==10 and
         r["counts"]["real_Hepta_input_decodes"]==0 and r["counts"]["actual_Actor_calls"]==0,
         "same-source complete fixed subset qualification")
    owner=parse(read(binding["owner_result_path"],binding["owner_result"],1024*1024))
    need(owner["stage"]=="QUALIFY" and owner["status"]=="CHILD_SUCCEEDED" and
         owner["exit_code"]==0 and owner["reaped"] is True and
         owner["child_evidence_directory"]==binding["directory"],"successful original qualification owner")
    return {"COMPLETE":binding["complete"],"RESULTS":c["results"],"OWNER_RESULT":binding["owner_result"]}
