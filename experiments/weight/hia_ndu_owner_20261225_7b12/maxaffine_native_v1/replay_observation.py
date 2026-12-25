# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh-process replay of a complete observation; no native/store backend exists."""
import argparse
import json
from pathlib import Path
import sys
from dot_contract import canonical,pin,sha


class NoBackend:
    def __init__(self):self.reads=self.invocations=0
    def read(self,*arguments,**keywords):
        self.reads+=1
        raise AssertionError("cold replay attempted a parameter/native artifact read")
    def invoke(self,*arguments,**keywords):
        self.invocations+=1
        raise AssertionError("cold replay attempted native execution")


def replay(options):
    intent=json.loads(options.intent.read_bytes())
    for name,expected in intent["source_pins"].items():
        assert pin((Path(__file__).parent/name).read_bytes())==expected
    for name,expected in intent["reused_R2_sources"].items():
        assert sha((options.r2_root/name).read_bytes())==expected
    sys.path.insert(0,str(options.r2_root/"owner"))
    from chunk_owner import ReadonlyChunkOwner
    from composite_observer import CompositeObserver
    source_raw=options.source.read_bytes()
    assert pin(source_raw)==intent["source_binding"]
    source=json.loads(source_raw)
    binding=json.loads((options.private_output/"OWNER_BINDING.private.json").read_bytes())
    lease=json.loads((options.private_output/"LEASE.private.json").read_bytes())
    expected=json.loads((options.private_output/"OBSERVATION_RESULT.private.json").read_bytes())
    backend=NoBackend();owners=[]
    try:
        for chunk in source["chunks"]:
            owners.append(ReadonlyChunkOwner(options.private_output/(chunk["id"]+".sqlite3"),
                backend,specification=chunk["specification"]))
        observer=CompositeObserver(source=source,source_sha256=intent["source_binding"]["sha256"],
            owners=owners,backend=backend,lease=lease,binding=binding,
            log_directory=options.private_output/"observation")
        results=[observer.observe(canonical(observer.request())) for _ in range(2)]
        assert all(canonical(result)==canonical(expected) for result in results)
        assert observer.native_attempts==observer.native_completed==observer.reference_vector_dots==0
        assert backend.reads==backend.invocations==0
        return dict(schema="hepta.wsp.alpha48-cold-replay.v1",completed=True,
            complete_replays=2,reopened_owner_databases=len(owners),new_native_calls=0,
            new_endpoint_reference_dots=0,new_backend_artifact_reads=0,
            original_result_sha256=sha(canonical(expected)),source_binding_sha256=sha(source_raw),
            persistent_SQLite_and_observation_logs_read=True,
            historical_code_lease_released_before_replay=True,
            historical_result_only=True,new_parameter_operations=0)
    finally:
        for owner in owners:owner.close()


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("intent","r2-root","source","private-output"):
        parser.add_argument("--"+name,type=Path,required=True)
    print(canonical(replay(parser.parse_args())).decode())
