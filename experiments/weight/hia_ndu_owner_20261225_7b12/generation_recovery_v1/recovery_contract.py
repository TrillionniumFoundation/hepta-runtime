# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen profile and exact complete-content restoration helpers."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"maxaffine_generation_v1"))
from manifest_contract import *

PROTOCOL_SHA="4c98e305afd4adb90f753f0c62903a19a2ce4452427c835044d5d9bbab21aafb"
MAX_GENERATIONS=128


def tensor_sha(bodies):
    # The complete layout fixes each extent; this framing additionally separates
    # tensors so the content identity does not depend on concatenation ambiguity.
    data=b"HEPTA-WSP-COMPLETE-TENSORS-V1\0"
    for body in bodies:data+=struct.pack("<Q",len(body))+body
    return sha(data)


def profile(value,base_contract):
    require(type(value) is dict and set(value)=={"schema","scope","protocol_sha256","base_contract_sha256",
        "source_certificate_sha256","source_tensor_sha256","trigger_validator_sha256","trigger_policy"},
        "E_RECOVERY_PROFILE","complete recovery profile required")
    require(value["schema"]=="hepta.wsp.published-recovery-profile.v1"
        and value["scope"]=="isolated-synthetic-recovery"
        and base_contract["scope"]=="isolated-synthetic-qualification"
        and value["protocol_sha256"]==PROTOCOL_SHA and value["base_contract_sha256"]==sha(canonical(base_contract)),
        "E_RECOVERY_SCOPE","recovery is limited to this frozen isolated profile")
    for key in ("source_certificate_sha256","source_tensor_sha256","trigger_validator_sha256"):
        require(digest(value[key]),"E_RECOVERY_PROFILE","canonical recovery identity required")
    policy=value["trigger_policy"]
    require(type(policy) is dict and set(policy)=={"schema","known_failure_tensor_sha256","evaluator_sha256",
        "dataset_sha256","reason"} and policy["schema"]=="hepta.wsp.synthetic-post-publication-failure-policy.v1"
        and policy["reason"]=="post-publication-regression",
        "E_RECOVERY_PROFILE","complete frozen failure policy required")
    require(all(digest(policy[key]) for key in ("known_failure_tensor_sha256","evaluator_sha256","dataset_sha256")),
        "E_RECOVERY_PROFILE","failure source identities required")
    return deepcopy(value)


def initial_certificate(certificate,recovery_profile,base_contract,bodies):
    require(type(certificate) is dict and set(certificate)=={"schema","scope","source_document_sha256",
        "evaluator_sha256","dataset_sha256","quality_contract_sha256","tensor_sha256"},
        "E_RECOVERY_SOURCE","complete initial source certificate required")
    require(certificate["schema"]=="hepta.wsp.synthetic-verified-source.v1"
        and certificate["scope"]=="isolated-synthetic-qualification"
        and all(digest(certificate[key]) for key in ("source_document_sha256","evaluator_sha256",
            "dataset_sha256","quality_contract_sha256","tensor_sha256")),
        "E_RECOVERY_SOURCE","typed source and quality identities required")
    require(sha(canonical(certificate))==recovery_profile["source_certificate_sha256"]
        and certificate["tensor_sha256"]==recovery_profile["source_tensor_sha256"]==tensor_sha(bodies)
        and certificate["quality_contract_sha256"]==base_contract["quality_contract_sha256"]
        and certificate["dataset_sha256"]==base_contract["dataset_sha256"],
        "E_RECOVERY_SOURCE","initial source evidence does not bind the complete tensors and quality domain")


def inverse_candidate(current,target,current_bodies,target_bodies,base_contract):
    require(len(current_bodies)==len(target_bodies)==len(base_contract["layout"]),
        "E_RECOVERY_COVERAGE","complete current and verified-parent tensors required")
    plan=[]
    for layout,old,new in zip(base_contract["layout"],current_bodies,target_bodies):
        require(len(old)==len(new)==layout["vectors"]*VECTOR_BYTES,"E_RECOVERY_COVERAGE","restore tensor extent differs")
        for index in range(len(old)//16):
            before=list(struct.unpack_from("<QQ",old,index*16));after=list(struct.unpack_from("<QQ",new,index*16))
            if before!=after:plan.append(dict(chunk=layout["id"],pair=index,before=before,after=after))
    require(plan,"E_RECOVERY_NO_CHANGE","identical parameter content is not a corrective rollback")
    require(len(plan)<=MAX_PAIRS,"E_RECOVERY_EDIT_BOUND","complete rollback exceeds the frozen edit bound")
    validate_plan(plan,base_contract)
    candidate=deepcopy(target)
    candidate.update(parent_manifest_sha256=sha(canonical(current)),edit_plan_sha256=sha(canonical(plan)),derivation="endpoint-edit")
    check_relation(current,candidate,plan,base_contract,sha(canonical(base_contract)),current_bodies,target_bodies)
    return candidate,plan
