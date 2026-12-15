# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Join retained actual owner/GO/H/source identities; no provider or scientific call."""
from pathlib import Path
from common import need,parse,record
from lpm_support import checked

ROOT="/home/qian-qi/wsp_axis_union_actual_20261215_5177_v1"
JOB="1a27ae6211a-10ced-1e343"
KEY="wsp-axis-union-actual-validate-20261215-5177-v1"

def verify(here):
    raw={n:(here/n).read_bytes() for n in (
        "AXIS_H_TERMINAL.original.json","AXIS_OWNER_RESULT.original.json",
        "AXIS_ACTUAL_REQUEST.original.json","AXIS_ROOT_GO.original.json",
        "AXIS_SOURCE_SEAL.original.json")}
    hs=parse(raw["AXIS_H_TERMINAL.original.json"])
    owner=parse(raw["AXIS_OWNER_RESULT.original.json"])
    req=parse(raw["AXIS_ACTUAL_REQUEST.original.json"])
    go=parse(raw["AXIS_ROOT_GO.original.json"])
    seal=parse(raw["AXIS_SOURCE_SEAL.original.json"])
    rp=record(raw["AXIS_ACTUAL_REQUEST.original.json"])
    sp=record(raw["AXIS_SOURCE_SEAL.original.json"])
    need(hs["job_id"]==JOB and hs["state"]=="succeeded"
         and type(hs["exit_code"]) is int and hs["exit_code"]==0
         and hs["output_complete"] is True and hs["output_durable"] is True
         and hs["terminal_publication_confirmed"] is True
         and hs["timed_out"] is False and hs["cancelled"] is False
         and hs["automatic_retry"] is False,"authoritative original actual H terminal")
    need(owner["status"]=="CHILD_SUCCEEDED" and type(owner["exit_code"]) is int
         and owner["exit_code"]==0 and owner["reaped"] is True
         and owner["child_started"] is True and type(owner["child_pid"]) is int
         and owner["child_pid"]>0 and owner["new_key_retry"] is False
         and owner["error"] is None and owner["request"]==rp,
         "original unique actual child reaped and request-bound")
    need(req["stage"]==owner["stage"]=="VALIDATE"
         and req["source_directory"]==ROOT+"/source_v1"
         and req["run_root"]==ROOT+"/validate_attempt_v1"
         and req["evidence_directory"]==owner["child_evidence_directory"]==
             ROOT+"/validate_attempt_v1/evidence"
         and req["execution_context"]==owner["execution_context"],
         "one complete actual scientific namespace")
    need(go["decision"]=="GO_ONCE_TWO_FIXED_CANDIDATES" and go["request"]==rp
         and go["source_seal"]==req["source_seal"]==sp
         and go["protocol"]==req["protocol"]==seal["files"]["PROTOCOL_FROZEN.json"]
         and go["locked_words"]==["bf83adbf316f892d","bf8480383956717e"],
         "original two locked words and concrete root publication authority")
    h=go["h_request"]
    need(h["host"]=="rog" and h["idempotency_key"]==KEY
         and h["executable"]==req["python"]["path"]
         and h["stdin"].encode()==raw["AXIS_ACTUAL_REQUEST.original.json"]
         and parse(h["args"][-1].encode())==rp,
         "exact original H dispatch payload, not a new request")
    qh=go["qualification_terminal"]
    need(qh["job_id"]==go["qualification_job"] and qh["state"]=="succeeded"
         and qh["exit_code"]==0 and qh["output_complete"] is True
         and qh["output_durable"] is True and qh["terminal_publication_confirmed"] is True
         and go["new_pure_checks_passed"]==13,"actual old13 source qualification; never rerun")
    source=Path(req["source_directory"])
    checked(source/"SOURCE_SEAL.json",sp,1<<20)
    need(len(seal["files"])==31,"whole original31-file scientific source closure")
    total=0
    for name,pin in seal["files"].items():
        need(Path(name).name==name and name not in (".",".."),"sealed source basename")
        total+=len(checked(source/name,pin,1<<20))
    checked(Path(req["run_root"])/"OWNER_RESULT.json",
            record(raw["AXIS_OWNER_RESULT.original.json"]),1<<20)
    return {"original_job":JOB,"original_request":rp,"original_source_seal":sp,
        "original_protocol":go["protocol"],"original_owner":record(raw["AXIS_OWNER_RESULT.original.json"]),
        "source_files_reauthenticated":32,"source_payload_bytes_excluding_seal":total,
        "original_profile":req["numeric_profile"]["numerical_contract"],
        "original_execution_context":req["execution_context"],
        "actual_reference_disagreement_is_not_an_acceptance_gate":True,
        "new_model_native_DP_solver_training_calls":0,
        "scope":"Root/H retained original executor remains trusted; hashes are not signatures."}
