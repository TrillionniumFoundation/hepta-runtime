# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cold replay reads real durable logs, without a new gate or artifact read."""
import argparse
from pathlib import Path
from recovery_fixtures import *


class NoArtifactReads:
    def __init__(self):self.reads=0
    def read(self,reference):
        self.reads+=1
        raise AssertionError("cold completion replay must not access parameter artifacts")


def main(path):
    value=parse(path.read_bytes(),limit=1048576)
    gate=SyntheticGate(value["candidate_tensor_sha256"])
    failure=FrozenFailureGate(value["recovery_profile"]["trigger_policy"])
    backend=NoArtifactReads()
    owner=RecoveryOwner(value["database"],backend,contract=value["contract"],validator=gate,
        validator_sha256=value["contract"]["validator_sha256"],recovery_profile=value["recovery_profile"],failure_validator=failure)
    try:
        reply=owner.recover(value["key"],expected=value["expected"],target=value["target"],trigger_bytes=canonical(value["trigger"]))
        assert sha(canonical(reply))==value["reply_sha256"]
        assert owner.inspect_recovery(value["key"])==reply
        print(canonical(dict(completed=True,reply_sha256=sha(canonical(reply)),
            current=owner.inspect(),artifact_reads=backend.reads,quality_gate_calls=gate.calls,
            failure_gate_calls=failure.calls,native_calls=0,new_generations=0,
            durable_log_reads=True)).decode())
    finally:owner.close()


if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("input",type=Path);main(parser.parse_args().input)
