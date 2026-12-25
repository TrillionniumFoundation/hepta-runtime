# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Resolve the remaining concurrent validation and lost-reply risks in fixtures."""
import argparse
from copy import deepcopy
from pathlib import Path
import threading
import time
from manifest_contract import Rejected,canonical,sha
from generation_owner import GenerationOwner
from qualify_generation import fixture,save


def main(options):
    options.output.mkdir(parents=True,exist_ok=False)
    started,cpu=time.monotonic(),time.process_time()
    result=dict(schema="hepta.wsp.generation-completion-races.v1",completed=False,cases=[],
        native_calls=0,actual_model_inputs=0,new_worlds=0,gradient_calls=0,production_applied=False)
    source_pins={name:sha(Path(__file__).with_name(name).read_bytes()) for name in
        ("manifest_contract.py","generation_owner.py","quality_gates.py","qualify_generation.py",Path(__file__).name)}
    save(options.output/"INTENT.json",dict(**result,source_pins=source_pins))
    fixtures=[]
    try:
        x=fixture(options.output/"exclusive-gate","exclusive-gate");fixtures.append(x)
        x["owner"].stage("one-validation",expected=x["initial"],candidate=x["candidate"],plan=x["plan"])
        entered=threading.Event();finish=threading.Event();outcomes=[]
        def pause_gate():
            entered.set()
            assert finish.wait(15)
        x["gate"].after_validation=pause_gate
        def first_validator():
            owner=GenerationOwner(x["directory"]/"owner.sqlite3",x["backend"],contract=x["contract"],
                validator=x["gate"],validator_sha256=x["validator_sha"])
            try:outcomes.append(owner.decide("one-validation",x["evidence"]))
            except BaseException as error:outcomes.append(error)
            finally:owner.close()
        thread=threading.Thread(target=first_validator);thread.start()
        assert entered.wait(15)
        try:
            try:x["owner"].decide("one-validation",x["evidence"])
            except Rejected as error:assert error.code=="E_GEN_UNKNOWN"
            else:raise AssertionError("second validator was dispatched")
            assert x["gate"].calls==1 and x["owner"].inspect_operation("one-validation")["status"]=="unknown"
        finally:finish.set();thread.join(15)
        assert not thread.is_alive() and len(outcomes)==1 and type(outcomes[0]) is dict and outcomes[0]["accepted"] is True
        assert x["gate"].calls==1
        assert x["owner"].db.execute("SELECT COUNT(*) FROM operations WHERE phase='complete'").fetchone()[0]==1
        result["cases"].append(dict(case="exclusive-validation-with-live-first-gate",passed=True,
            dispatched_gates=1,complete_operation_records=1,second_caller="E_GEN_UNKNOWN"))

        lost=fixture(options.output/"lost-reply","lost-reply");fixtures.append(lost)
        lost["owner"].stage("lost",expected=lost["initial"],candidate=lost["candidate"],plan=lost["plan"])
        def transport_loses_reply():
            lost["owner"].decide("lost",lost["evidence"])
            raise ConnectionError("fixture drops the response after the durable commit")
        try:transport_loses_reply()
        except ConnectionError:pass
        else:raise AssertionError("fixture did not drop the reply")
        reopened=GenerationOwner(lost["directory"]/"owner.sqlite3",lost["backend"],contract=lost["contract"],
            validator=lost["gate"],validator_sha256=lost["validator_sha"])
        before_reads=lost["backend"].reads
        try:
            replay=reopened.decide("lost",lost["evidence"])
            assert replay["accepted"] is True and reopened.inspect()["generation"]==1
            assert lost["gate"].calls==1 and lost["backend"].reads==before_reads
        finally:reopened.close()
        result["cases"].append(dict(case="reply-lost-after-atomic-publication",passed=True,
            total_gate_calls=1,replay_artifact_reads=0,new_publication_on_replay=False))

        released=fixture(options.output/"reader-release","reader-release");fixtures.append(released)
        lease=released["owner"].acquire_reader()
        other=GenerationOwner(released["directory"]/"owner.sqlite3",released["backend"],contract=released["contract"],
            validator=released["gate"],validator_sha256=released["validator_sha"])
        original_read=released["backend"].read;trigger=[False]
        def release_mid_read(reference):
            body=original_read(reference)
            if not trigger[0]:
                trigger[0]=True;other.release_reader(lease)
            return body
        released["backend"].read=release_mid_read
        try:
            try:released["owner"].read_view(lease)
            except Rejected as error:assert error.code=="E_GEN_READER"
            else:raise AssertionError("released lease returned a partial/new view")
        finally:other.close();released["backend"].read=original_read
        result["cases"].append(dict(case="reader-released-during-complete-read",passed=True,
            partial_view_returned=False,gate_calls=0))

        corrupt=fixture(options.output/"completion-integrity","completion-integrity");fixtures.append(corrupt)
        corrupt["owner"].stage("done",expected=corrupt["initial"],candidate=corrupt["candidate"],plan=corrupt["plan"])
        corrupt["owner"].decide("done",corrupt["evidence"])
        op=corrupt["owner"]._operation("done");changed=deepcopy(op["record"])
        changed["reply"]["candidate_manifest_sha256"]="1"*64
        corrupt["owner"].db.execute("UPDATE operations SET record=? WHERE request_key='done'",(canonical(changed).decode(),))
        before_reads=corrupt["backend"].reads
        try:corrupt["owner"].decide("done",corrupt["evidence"])
        except Rejected as error:assert error.code=="E_GEN_LOG"
        else:raise AssertionError("damaged completion was replayed")
        assert corrupt["gate"].calls==1 and corrupt["backend"].reads==before_reads
        result["cases"].append(dict(case="damaged-completion-does-not-reexecute",passed=True,
            total_gate_calls=1,new_artifact_reads=0))
        result.update(completed=True,case_count=4,total_test_gate_calls=sum(item["gate"].calls for item in fixtures),
            total_artifact_reads=sum(item["backend"].reads for item in fixtures),source_pins=source_pins)
    except BaseException as error:
        result["failure"]=dict(type=type(error).__name__,code=getattr(error,"code",None),detail=str(error));raise
    finally:
        for item in fixtures:item["owner"].close()
        result.update(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started)
        save(options.output/"RESULT.json",result)
    print(canonical({name:result[name] for name in ("completed","case_count","total_test_gate_calls","total_artifact_reads","CPU_seconds")}).decode())


if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--output",type=Path,required=True)
    main(parser.parse_args())
