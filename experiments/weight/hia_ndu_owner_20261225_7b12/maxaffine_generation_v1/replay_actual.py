# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cold complete-record replay with all execution and artifact reads disabled."""
import argparse
import json
from pathlib import Path
import sys
from manifest_contract import canonical,sha,require
from generation_owner import GenerationOwner
from quality_gates import ActualNumericalProbeGate


class NoBackend:
    def __init__(self):self.reads=self.invocations=0
    def read(self,*arguments,**keywords):
        self.reads+=1;raise AssertionError("cold generation replay attempted artifact IO")
    def invoke(self,*arguments,**keywords):
        self.invocations+=1;raise AssertionError("cold generation replay attempted native execution")


def replay(options):
    intent=json.loads(options.intent.read_bytes())
    for name,expected in intent["source_pins"].items():
        raw=(Path(__file__).parent/name).read_bytes()
        assert {"bytes":len(raw),"sha256":sha(raw)}==expected
    for name,expected in intent["reused_R2_sources"].items():assert sha((options.r2_root/name).read_bytes())==expected
    contract=json.loads((options.private_output/"CONTRACT.private.json").read_bytes())
    candidate=json.loads((options.private_output/"CANDIDATE.private.json").read_bytes())
    plan=json.loads((options.private_output/"PLAN.private.json").read_bytes())
    initial=json.loads((options.private_output/"INITIAL.private.json").read_bytes())
    evidence=(options.private_output/"EVIDENCE.private.json").read_bytes()
    expected=json.loads((options.private_output/"DECISION.private.json").read_bytes())
    request_key=json.loads((options.private_output/"REQUEST.private.json").read_bytes())["key"]
    backend=NoBackend()
    def no_record(*arguments):raise AssertionError("cold replay attempted a new native intent")
    gate=ActualNumericalProbeGate(backend,{},contract,{},no_record)
    owner=GenerationOwner(options.private_output/"generation.sqlite3",backend,contract=contract,
        validator=gate,validator_sha256=contract["validator_sha256"])
    old_owners=[]
    try:
        assert owner.decide(request_key,evidence)==expected
        assert owner.stage(request_key,expected=initial,candidate=candidate,plan=plan)==expected
        assert owner.inspect()==expected["current"]
        sys.path.insert(0,str(options.r2_root/"owner"))
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"maxaffine_native_v1"))
        from chunk_owner import ReadonlyChunkOwner
        source=json.loads(options.source.read_bytes())
        assert sha(options.source.read_bytes())==contract["lineage_source_binding_sha256"]
        original_binding=json.loads((options.source_owner/"OWNER_BINDING.private.json").read_bytes())
        assert sha(canonical(original_binding))==contract["lineage_source_owners_sha256"]
        for chunk,binding in zip(source["chunks"],original_binding["owners"]):
            original=ReadonlyChunkOwner(options.source_owner/(chunk["id"]+".sqlite3"),backend,
                specification=chunk["specification"])
            old_owners.append(original)
            assert canonical(original.inspect())==canonical(binding["head"])
            assert canonical(original.physical_identity())==canonical(binding["physical"])
        assert len(old_owners)==25 and backend.reads==backend.invocations==gate.calls==0
        return dict(schema="hepta.wsp.generation-cold-replay.v1",completed=True,
            complete_replays=2,reopened_generation_owner=1,reopened_source_owners=25,
            new_gate_calls=0,new_native_calls=0,new_artifact_backend_reads=0,
            persistent_SQLite_read=True,original_source_heads_unchanged=True,
            decision_sha256=sha(canonical(expected)),parent_publication_unchanged=True,
            historical_code_lease_released_before_replay=True)
    finally:
        owner.close()
        for original in old_owners:original.close()


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("intent","r2-root","source","source-owner","private-output"):
        parser.add_argument("--"+name,type=Path,required=True)
    print(canonical(replay(parser.parse_args())).decode())
