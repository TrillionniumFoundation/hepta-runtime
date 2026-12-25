# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read actual retained Q32 buffers and bind every original fee-augmented row."""
from fractions import Fraction as F
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"risk53_native_v1"))
import risk_contract as interval
from exact_contract import canonical,pin,SOURCE_PROFILE_SHA

BUNDLE_SHA="12647d1b556c845ce57a7b2710814acff9bb111779b019191585c8cdda717546"
REPORT_SHA="27b70ff1b2d3dd0d1d293530371f1ada47b9da3d2735be06230ac69d8822dc6a"
READOUT_SHA="f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033"


def read(path,sha=None):
    path=Path(path)
    if path.is_symlink() or path.stat().st_size > 4 << 20:
        raise ValueError("bounded regular source required")
    before=path.stat()
    raw=path.read_bytes()
    after=path.stat()
    if (before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns):
        raise ValueError("source changed during read")
    if sha is not None and pin(raw)["sha256"] != sha:
        raise ValueError("source pin differs: "+path.name)
    return raw


class ReadonlyParameterOwner:
    def __init__(self,path):
        self.db=sqlite3.connect("file:"+str(Path(path).resolve())+"?mode=ro",uri=True)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA query_only=ON")
        assert self.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    def inspect(self):
        head=json.loads(self.db.execute("SELECT body FROM head WHERE id=1").fetchone()[0])
        identity=json.loads(self.db.execute("SELECT body FROM owner_identity WHERE id=1").fetchone()[0])
        if canonical(head.get("owner_identity")) != canonical(identity):
            raise ValueError("durable owner identity differs from head")
        return head

    def operation_count(self):
        return self.db.execute("SELECT COUNT(*) FROM operations").fetchone()[0]

    def close(self):
        self.db.close()


class SourceEvidence:
    def __init__(self,*,bundle_path,report_path,input_path,invocation_path,artifact_reader,owner):
        bundle_raw=read(bundle_path,BUNDLE_SHA)
        report_raw=read(report_path,REPORT_SHA)
        self.bundle=json.loads(gzip.decompress(bundle_raw))
        self.report=json.loads(report_raw)
        self.owner,self.artifact_reader=owner,artifact_reader
        self.head=owner.inspect()
        if (self.head["state"] != "ready" or self.head["reservation"] is not None
                or self.head["pending_stage"] is not None or self.head["byte_length"] != 1568
                or self.head["artifact"]["sha256"] != READOUT_SHA):
            raise ValueError("the unchanged original E6 readout owner must be ready")
        self.readout=artifact_reader(self.head["artifact"])
        assert len(self.readout)==1568 and pin(self.readout)["sha256"]==READOUT_SHA
        observed=self.report["observations"][0]
        self.raw_input=read(input_path,observed["input"]["sha256"])
        invocation_raw=read(invocation_path,observed["invocation_sha256"])
        invocation=json.loads(invocation_raw)
        assert invocation["termination_confirmed"] is True and invocation["status"]=="returned" and invocation["values"]==[0]
        assert invocation["artifact"]["sha256"]==observed["native_artifact_sha256"]
        assert invocation["generation"]==observed["generation"]
        buffers=invocation["buffers"]
        assert len(buffers)==2 and [b["kind"] for b in buffers]==["readbuf","mutbuf"]
        assert [b["argument"] for b in buffers]==[0,1]
        retained=[artifact_reader(b["artifact"]) for b in buffers]
        assert all(pin(raw)["sha256"]==b["artifact"]["sha256"] for raw,b in zip(retained,buffers))
        self.raw_output=retained[1]
        assert retained[0]==self.raw_input and pin(self.raw_output)==observed["output"]
        assert interval.reference(self.raw_input,len(self.raw_output))==(0,self.raw_output)
        decoded=interval.decode_output(self.raw_output)
        assert self.report["mode"]=="expected_next_absolute" and decoded["mode"]==1
        assert self.report["complete_first_world"] is True and self.bundle["complete_first_world"] is True
        assert self.report["profile_sha256"]==self.bundle["profile_sha256"]==SOURCE_PROFILE_SHA
        assert self.report["rows"]==len(self.bundle["rows"])==len(decoded["rows"])==396
        assert observed["start"]==0 and observed["rows"]==396
        assert self.report["bundle_sha256"]==pin(canonical(self.bundle))["sha256"]
        source_rows=[]
        self.rows,self.unresolved,self.actions,self.expected_actions=[],[],[],[]
        enclosure_checks=0
        for i,(source,result) in enumerate(zip(self.bundle["rows"],decoded["rows"])):
            assert source["source_index"]==i and result["seq"]==i+1
            assert source["tick"]==result["tick"] and source["mask"]==result["mask"]
            assert source["state_fee_sha256"]==result["state_fee_sha256"]
            source_rows.append(dict(tick=source["tick"],mask=source["mask"],
                fee=interval.outward(F(source["fee"])),posterior=interval.outward(F(source["posterior"])),
                continuation=[interval.outward(F(v)) for v in source["expected_next"]],
                state_fee_sha256=source["state_fee_sha256"]))
            exact=interval.exact_point(F(source["fee"]),F(self.bundle["eta"]),F(source["posterior"]),
                [F(v) for v in source["expected_next"]],source["tick"],1)
            scores=[F(0),exact["WAIT"],exact["READ"],exact["REPAIR"],exact["PUT"],exact["CALL"]]
            pairs=[(0,0),*(result["values"][name] for name in ("WAIT","READ","REPAIR","PUT","CALL"))]
            for action in range(6):
                if source["mask"] & (1 << action):
                    lo,hi=pairs[action]
                    assert F(lo,interval.Q)<=scores[action]<=F(hi,interval.Q)
                    if 1<=action<=3:
                        assert scores[action]==F(source["teacher_normalized"][action-1])
                    enclosure_checks+=1
                else:
                    scores[action]=F(0)
            self.rows.append(dict(source_index=i,tick=source["tick"],mask=source["mask"],
                scores=[(v.numerator,v.denominator) for v in scores],state_fee_sha256=source["state_fee_sha256"]))
            self.actions.append(result["certified_action"])
            self.expected_actions.append(source["teacher_action"])
            if result["certified_action"]==interval.UNKNOWN_ACTION:
                self.unresolved.append(i)
            else:
                assert result["certified_action"]==source["teacher_action"]
        expected_input=interval.pack("expected_next_absolute",interval.outward(F(self.bundle["eta"])),
            {**self.bundle["scientific_bindings"],"owner":decoded["binding"]["owner"]},source_rows)
        assert expected_input==self.raw_input
        assert len(self.unresolved)==self.report["unresolved_actions"]==31
        assert 396-len(self.unresolved)==self.report["certified_actions"]==365
        self.output_ref=buffers[1]["artifact"]
        self.descriptor=dict(schema="hepta.risk53.retained-complete-interval-source.v1",
            bundle=pin(bundle_raw),canonical_bundle=pin(canonical(self.bundle)),report=pin(report_raw),
            interval_input=pin(self.raw_input),actual_retained_interval_output=pin(self.raw_output),
            invocation=pin(invocation_raw),source_profile_sha256=SOURCE_PROFILE_SHA,
            source_owner_identity=self.head["owner_identity"],readout=pin(self.readout),
            complete_rows=396,interval_certified=365,unresolved=31,
            numerical_source_enclosure_checks=enclosure_checks,
            exact_score_stream=pin(canonical(self.rows)),
            original_teacher_actions_sha256=pin(canonical(self.expected_actions))["sha256"],
            unresolved_source_indices_sha256=pin(canonical(self.unresolved))["sha256"],
            new_interval_native_calls=0,new_Actor_calls=0,new_teacher_DPs=0)

    def check_in_memory_identity(self):
        assert pin(canonical(self.bundle))==self.descriptor["canonical_bundle"]
        assert pin(canonical(self.rows))==self.descriptor["exact_score_stream"]
        assert pin(self.raw_input)==self.descriptor["interval_input"]
        assert pin(self.raw_output)==self.descriptor["actual_retained_interval_output"]
        assert pin(canonical(self.expected_actions))["sha256"]==self.descriptor["original_teacher_actions_sha256"]
        assert pin(canonical(self.unresolved))["sha256"]==self.descriptor["unresolved_source_indices_sha256"]
        assert self.actions==[r["certified_action"] for r in interval.decode_output(self.raw_output)["rows"]]

    def check_owner_and_buffers_unchanged(self):
        assert canonical(self.owner.inspect())==canonical(self.head)
        assert self.owner.operation_count()==0
        assert self.artifact_reader(self.head["artifact"])==self.readout
        assert self.artifact_reader(self.output_ref)==self.raw_output
