# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed synthetic inputs for a real SQLite publication/recovery qualification."""
from copy import deepcopy
from pathlib import Path
import struct
from recovery_owner import RecoveryOwner
from recovery_contract import *
from failure_gate import FrozenFailureGate
from quality_gates import SyntheticGate
from qualify_generation import MemoryBackend
from endpoint_codec import encode,Q


def fixture(directory,label,*,initialize=True,fail_initial=False):
    directory.mkdir();backend=MemoryBackend()
    validator_sha=sha((Path(__file__).resolve().parents[1]/"maxaffine_generation_v1/quality_gates.py").read_bytes())
    trigger_sha=sha(Path(__file__).with_name("failure_gate.py").read_bytes())
    layout=[dict(id="stop",root=0,node=0,action=0,first_vector=0,vectors=1),
        dict(id="put",root=0,node=0,action=4,first_vector=1,vectors=1)]
    contract=dict(schema="hepta.wsp.alpha48-generation-contract.v1",namespace="recovery-fixture/"+label,
        native_profile_sha256=PROFILE_SHA,layout=layout,layout_sha256=sha(canonical(layout)),
        validator_sha256=validator_sha,scope="isolated-synthetic-qualification")
    for name in ("native_artifact","lineage_source_binding","lineage_source_owners","control","model",
                 "dataset","scientific_protocol","quality_contract"):
        contract[name+"_sha256"]=sha((label+":"+name).encode())
    bodies=tuple(struct.pack("<66Q",*([encode(-Q+10*index)]*66)) for index in range(2))
    parent=dict(schema="hepta.wsp.alpha48-generation-manifest.v1",contract_sha256=sha(canonical(contract)),
        parent_manifest_sha256=None,edit_plan_sha256=None,derivation="qualified-source",
        chunks=[dict(id=row["id"],bytes=len(body),artifact=backend.capture(body)) for row,body in zip(layout,bodies)])
    before=list(struct.unpack_from("<QQ",bodies[0]));after=[encode(-Q+1)]*2
    plan=[dict(chunk="stop",pair=0,before=before,after=after)]
    changed=bytearray(bodies[0]);struct.pack_into("<QQ",changed,0,*after)
    changed=bytes(changed);candidate_bodies=(changed,bodies[1])
    candidate=deepcopy(parent);candidate.update(parent_manifest_sha256=sha(canonical(parent)),
        edit_plan_sha256=sha(canonical(plan)),derivation="endpoint-edit")
    candidate["chunks"][0]["artifact"]=backend.capture(changed)
    certificate=dict(schema="hepta.wsp.synthetic-verified-source.v1",scope="isolated-synthetic-qualification",
        source_document_sha256=sha((label+":frozen-source").encode()),evaluator_sha256=validator_sha,
        dataset_sha256=contract["dataset_sha256"],quality_contract_sha256=contract["quality_contract_sha256"],
        tensor_sha256=tensor_sha(bodies))
    policy=dict(schema="hepta.wsp.synthetic-post-publication-failure-policy.v1",
        known_failure_tensor_sha256=tensor_sha(bodies if fail_initial else candidate_bodies),
        evaluator_sha256=trigger_sha,dataset_sha256=contract["dataset_sha256"],reason="post-publication-regression")
    recovery_profile=dict(schema="hepta.wsp.published-recovery-profile.v1",scope="isolated-synthetic-recovery",
        protocol_sha256=PROTOCOL_SHA,base_contract_sha256=sha(canonical(contract)),
        source_certificate_sha256=sha(canonical(certificate)),source_tensor_sha256=tensor_sha(bodies),
        trigger_validator_sha256=trigger_sha,trigger_policy=policy)
    gate=SyntheticGate(sha(b"".join(candidate_bodies)));failure=FrozenFailureGate(policy)
    item=dict(directory=directory,backend=backend,contract=contract,validator_sha=validator_sha,
        recovery_profile=recovery_profile,parent=parent,candidate=candidate,plan=plan,certificate=certificate,
        parent_bodies=bodies,candidate_bodies=candidate_bodies,gate=gate,failure=failure)
    item["owner"]=reopen(item)
    if initialize:item["initial"]=item["owner"].initialize(parent,certificate)
    item["quality_evidence"]=canonical(dict(schema="hepta.wsp.synthetic-generation-evidence.v1",expected_tensors_sha256=gate.expected))
    return item


def reopen(item,*,gate=None,failure=None):
    return RecoveryOwner(item["directory"]/"owner.sqlite3",item["backend"],contract=item["contract"],
        validator=item["gate"] if gate is None else gate,validator_sha256=item["validator_sha"],
        recovery_profile=item["recovery_profile"],failure_validator=item["failure"] if failure is None else failure)


def publish(item,key="publish"):
    owner=item["owner"];head=owner.inspect();candidate=deepcopy(item["candidate"])
    candidate["parent_manifest_sha256"]=head["manifest_sha256"]
    owner.stage(key,expected=head,candidate=candidate,plan=item["plan"])
    result=owner.decide(key,item["quality_evidence"])
    assert result["accepted"] is True and result["candidate_never_published"] is False
    return result["current"]


def trigger(item,head=None):
    owner=item["owner"];head=owner.inspect() if head is None else head
    policy=item["recovery_profile"]["trigger_policy"]
    return canonical(dict(schema="hepta.wsp.synthetic-post-publication-failure.v1",
        owner_sha256=owner.identity_sha256,contract_sha256=owner.contract_sha256,
        generation=head["generation"],manifest_sha256=head["manifest_sha256"],
        control_sha256=item["contract"]["control_sha256"],quality_contract_sha256=item["contract"]["quality_contract_sha256"],
        evaluator_sha256=policy["evaluator_sha256"],dataset_sha256=policy["dataset_sha256"],
        reason=policy["reason"],tensor_sha256=policy["known_failure_tensor_sha256"]))
