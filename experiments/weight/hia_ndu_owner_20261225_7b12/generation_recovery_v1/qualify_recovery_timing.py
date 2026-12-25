# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Three changes after target validation, before the publication transaction."""
import argparse
from pathlib import Path
import time
from recovery_fixtures import *
from qualify_recovery import save


def main(options):
    runtime=Path(__file__).resolve().parents[1]
    freeze=parse(options.freeze.read_bytes())
    for row in freeze["files"]:
        raw=(runtime/row["path"]).read_bytes()
        assert len(raw)==row["bytes"] and sha(raw)==row["sha256"]
    options.output.mkdir(parents=True,exist_ok=False)
    result=dict(schema="hepta.wsp.recovery-post-validation-change-qualification.v1",completed=False,
        source_freeze_sha256=sha(options.freeze.read_bytes()),cases=[],native_calls=0,model_calls=0,
        DP_calls=0,gradient_calls=0,new_worlds=0)
    save(options.output/"INTENT.json",result);items=[];cpu=time.process_time();wall=time.monotonic()
    try:
        for label,reason in (("target-tensor","E_GEN_CONTENT"),("target-approval","E_RECOVERY_SOURCE"),
                             ("current-approval","E_GEN_LOG")):
            item=fixture(options.output/label,label);items.append(item);owner=item["owner"]
            head=publish(item);target=owner.target(0)
            def replace(point,label=label,item=item):
                if point!="after-target-validation":return
                if label=="target-tensor":
                    ref=item["parent"]["chunks"][0]["artifact"]
                    item["backend"].contents[ref["sha256"]]=b"x"*528
                elif label=="target-approval":
                    item["owner"].db.execute("DELETE FROM generation_sources WHERE generation=0")
                else:
                    row=item["owner"].db.execute("SELECT record FROM operations WHERE request_key='publish'").fetchone()
                    value=parse(row["record"].encode(),limit=524288);value["reply"]["verdict_sha256"]="1"*64
                    item["owner"].db.execute("UPDATE operations SET record=? WHERE request_key='publish'",(canonical(value).decode(),))
            owner.fault=replace
            response=owner.recover("recover",expected=head,target=target,trigger_bytes=trigger(item))
            assert response["status"]=="fenced-no-restore" and response["rejection"]==reason,response
            assert response["current"]["generation"]==1 and owner._fence_for(1) is not None
            assert owner.db.execute("SELECT COUNT(*) FROM generations").fetchone()[0]==2
            assert item["failure"].calls==1
            result["cases"].append(dict(case=label,rejected=reason,failed_generation_fenced=True,
                gate_calls=1,published_recovery_generations=0))
        result.update(completed=True,case_count=len(result["cases"]))
    except BaseException as error:
        result["failure"]=dict(type=type(error).__name__,code=getattr(error,"code",None),detail=str(error));raise
    finally:
        result.update(quality_gate_calls=sum(x["gate"].calls for x in items),failure_gate_calls=sum(x["failure"].calls for x in items),
            artifact_reads=sum(x["backend"].reads for x in items),CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall)
        for item in items:item["owner"].close()
        save(options.output/"RESULT.json",result)
    print(canonical(result).decode())


if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--freeze",type=Path,required=True);main(parser.parse_args())
