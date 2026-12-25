# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One durable publication pointer over complete immutable parameter generations."""
from copy import deepcopy
import json
import inspect
import os
from pathlib import Path
import sqlite3
import uuid
from manifest_contract import (Rejected,require,canonical,sha,digest,named,parse,
    validate_contract,validate_manifest,read_complete,validate_plan,check_relation)


class GenerationOwner:
    def __init__(self,database,backend,*,contract,validator,validator_sha256):
        self.contract=validate_contract(contract)
        self.contract_sha256=sha(canonical(self.contract))
        require(validator_sha256==self.contract["validator_sha256"] and callable(validator),
            "E_GEN_VALIDATOR","frozen trusted validator implementation required")
        function=validator if inspect.isfunction(validator) else type(validator).__call__
        source_path=inspect.getsourcefile(function)
        require(source_path is not None and sha(Path(source_path).read_bytes())==validator_sha256,
            "E_GEN_VALIDATOR","loaded validator source does not match its declared identity")
        self.backend,self.validator=backend,validator
        path=Path(database)
        require(not path.is_symlink(),"E_GEN_PHYSICAL","owner database cannot be a symlink")
        self.path=path.resolve()
        self.db=sqlite3.connect(str(self.path),isolation_level=None,timeout=15)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS generations(generation INTEGER PRIMARY KEY,manifest TEXT NOT NULL,
            manifest_sha256 TEXT NOT NULL,parent_generation INTEGER,status TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS operations(request_key TEXT PRIMARY KEY,request_sha256 TEXT NOT NULL,
            request TEXT NOT NULL,phase TEXT NOT NULL,record TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS readers(token TEXT PRIMARY KEY,body TEXT NOT NULL,released INTEGER NOT NULL);
        """)
        try:
            physical=self._physical()
            self.db.execute("BEGIN IMMEDIATE")
            row=self.db.execute("SELECT body FROM identity WHERE id=1").fetchone()
            if row is None:
                require(self.db.execute("SELECT 1 FROM head").fetchone() is None,
                    "E_GEN_LATE_IDENTITY","an existing publication cannot be rebound")
                identity=dict(schema="hepta.wsp.generation-owner.v1",id=uuid.uuid4().hex,
                    namespace=self.contract["namespace"],contract_sha256=self.contract_sha256,physical=physical)
                self.db.execute("INSERT INTO identity VALUES(1,?)",(canonical(identity).decode(),))
                self.db.execute("INSERT INTO settings VALUES(1,?)",(canonical(self.contract).decode(),))
            else:
                identity=parse(row["body"].encode())
                require(identity["namespace"]==self.contract["namespace"]
                    and identity["contract_sha256"]==self.contract_sha256
                    and canonical(identity["physical"])==canonical(physical),
                    "E_GEN_PHYSICAL","physical owner or complete contract differs")
                persisted=self.db.execute("SELECT body FROM settings WHERE id=1").fetchone()
                require(persisted is not None and persisted["body"].encode()==canonical(self.contract),
                    "E_GEN_CONTRACT","persisted control/layout contract differs")
            self.db.execute("COMMIT")
            self.identity=identity
            self.identity_sha256=sha(canonical(identity))
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise

    def close(self):self.db.close()

    def _physical(self):
        require(not self.path.is_symlink(),"E_GEN_PHYSICAL","owner database was replaced by a symlink")
        paths=[row[2] for row in self.db.execute("PRAGMA database_list") if row[1]=="main"]
        require(len(paths)==1 and Path(paths[0]).resolve()==self.path,"E_GEN_PHYSICAL","SQLite connection path differs")
        stat=os.stat(self.path,follow_symlinks=False)
        return dict(path=str(self.path),device=stat.st_dev,inode=stat.st_ino)

    def _guard(self):
        require(sha(canonical(self.contract))==self.contract_sha256,"E_GEN_CONTRACT","in-memory contract changed")
        require(canonical(self._physical())==canonical(self.identity["physical"]),
            "E_GEN_PHYSICAL","physical owner file changed")
        row=self.db.execute("SELECT body FROM identity WHERE id=1").fetchone()
        settings=self.db.execute("SELECT body FROM settings WHERE id=1").fetchone()
        require(row is not None and row["body"].encode()==canonical(self.identity)
            and settings is not None and settings["body"].encode()==canonical(self.contract),
            "E_GEN_IDENTITY","persistent owner or control identity changed")

    def inspect(self):
        self._guard()
        row=self.db.execute("SELECT body FROM head WHERE id=1").fetchone()
        require(row is not None,"E_GEN_UNINITIALIZED","complete initial manifest required")
        head=parse(row["body"].encode())
        require(type(head) is dict and set(head)=={"owner_sha256","contract_sha256","generation","epoch",
            "manifest_sha256","state","reservation"} and type(head["generation"]) is int and head["generation"]>=0
            and type(head["epoch"]) is int and 0<=head["epoch"]<(1<<63)
            and head["state"] in ("ready","prepared","validating")
            and (head["reservation"] is None or named(head["reservation"]))
            and (head["state"]=="ready")== (head["reservation"] is None),
            "E_GEN_LOG","typed consistent publication head required")
        require(head["owner_sha256"]==self.identity_sha256 and head["contract_sha256"]==self.contract_sha256,
            "E_GEN_IDENTITY","head belongs to another owner or contract")
        manifest=self._manifest(head["generation"])
        require(sha(canonical(manifest))==head["manifest_sha256"],"E_GEN_LOG","head manifest identity differs")
        return head

    def _manifest(self,generation):
        require(type(generation) is int and 0<=generation<(1<<63),"E_GEN_LOG","typed stored generation required")
        row=self.db.execute("SELECT * FROM generations WHERE generation=?",(generation,)).fetchone()
        require(row is not None,"E_GEN_LOG","immutable generation is missing")
        manifest=parse(row["manifest"].encode())
        validate_manifest(manifest,self.contract,self.contract_sha256)
        require(sha(canonical(manifest))==row["manifest_sha256"],"E_GEN_LOG","stored manifest digest differs")
        return manifest

    def _head(self,value):
        self.db.execute("UPDATE head SET body=? WHERE id=1",(canonical(value).decode(),))

    def initialize(self,manifest):
        self._guard();manifest=deepcopy(manifest)
        validate_manifest(manifest,self.contract,self.contract_sha256,initial=True)
        read_complete(manifest,self.contract,self.contract_sha256,self.backend)
        head=dict(owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
            generation=0,epoch=0,manifest_sha256=sha(canonical(manifest)),state="ready",reservation=None)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._guard()
            require(self.db.execute("SELECT 1 FROM head").fetchone() is None,"E_GEN_EXISTS","owner is already initialized")
            require(self.db.execute("SELECT 1 FROM generations").fetchone() is None,"E_GEN_LOG","orphan initial generation")
            self.db.execute("INSERT INTO generations VALUES(0,?,?,NULL,'published')",
                (canonical(manifest).decode(),head["manifest_sha256"]))
            self.db.execute("INSERT INTO head VALUES(1,?)",(canonical(head).decode(),))
            self.db.execute("COMMIT");return head
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def _operation(self,key):
        require(named(key),"E_GEN_KEY","bounded request key required")
        row=self.db.execute("SELECT * FROM operations WHERE request_key=?",(key,)).fetchone()
        if row is None:return None
        request=parse(row["request"].encode(),limit=524288)
        record=parse(row["record"].encode(),limit=524288)
        require(sha(canonical(request))==row["request_sha256"] and record["request_sha256"]==row["request_sha256"],
            "E_GEN_LOG","operation request identity differs")
        require(request["owner_sha256"]==self.identity_sha256 and request["contract_sha256"]==self.contract_sha256
            and type(record["parent_generation"]) is int and record["parent_generation"]>=0
            and type(record["candidate_generation"]) is int and record["candidate_generation"]>record["parent_generation"],
            "E_GEN_LOG","operation owner or generations differ")
        return dict(key=key,request=request,request_sha256=row["request_sha256"],phase=row["phase"],record=record)

    def _completed(self,operation):
        record=operation["record"]
        require(operation["phase"]=="complete" and record.get("reply_sha256")==sha(canonical(record["reply"])),
            "E_GEN_LOG","terminal operation record differs")
        reply=record["reply"]
        candidate_sha=sha(canonical(self._manifest(record["candidate_generation"])))
        parent_sha=sha(canonical(self._manifest(record["parent_generation"])))
        verdict=record["verdict"]
        require(reply["owner_sha256"]==self.identity_sha256 and reply["request_sha256"]==operation["request_sha256"]
            and reply["candidate_manifest_sha256"]==candidate_sha and reply["parent_manifest_sha256"]==parent_sha
            and type(reply["accepted"]) is bool and reply["accepted"] is verdict["accepted"]
            and record["context_sha256"]==sha(canonical(record["context"]))
            and verdict["context_sha256"]==record["context_sha256"]
            and reply["verdict_sha256"]==sha(canonical(verdict))
            and reply["evidence_sha256"]==record["evidence_sha256"]==sha(canonical(record["evidence"]))
            and record["gate_dispatch_count_bounds"]==[1,1],
            "E_GEN_LOG","terminal operation identity differs")
        selected=record["candidate_generation"] if reply["accepted"] else record["parent_generation"]
        selected_sha=candidate_sha if reply["accepted"] else parent_sha
        require(reply["current"]["generation"]==selected and reply["current"]["manifest_sha256"]==selected_sha
            and reply["current"]["reservation"] is None and reply["current"]["state"]=="ready",
            "E_GEN_LOG","terminal publication pointer differs")
        return deepcopy(reply)

    def stage(self,key,*,expected,candidate,plan):
        self._guard()
        request=dict(schema="hepta.wsp.generation-edit-request.v1",owner_sha256=self.identity_sha256,
            contract_sha256=self.contract_sha256,expected=deepcopy(expected),candidate=deepcopy(candidate),plan=deepcopy(plan))
        require(len(canonical(request))<=524288,"E_GEN_WIRE","edit request exceeds bound")
        existing=self._operation(key)
        if existing is not None:
            require(existing["request_sha256"]==sha(canonical(request)),"E_GEN_KEY_CONFLICT","request key binds different bytes")
            if existing["phase"]=="complete":return self._completed(existing)
            require(existing["phase"]=="prepared","E_GEN_UNKNOWN","original validation is incomplete; it is not retried")
            return deepcopy(existing["record"]["prepared_reply"])
        head=self.inspect()
        require(canonical(expected)==canonical(head),"E_GEN_STALE","complete expected owner head differs")
        require(head["state"]=="ready" and head["reservation"] is None,"E_GEN_BUSY","owner has a pending operation")
        require(head["epoch"]<=(1<<63)-4,"E_GEN_LIMIT","publication epoch cannot complete another transaction")
        parent=self._manifest(head["generation"])
        validate_manifest(candidate,self.contract,self.contract_sha256,initial=False)
        validate_plan(plan,self.contract)
        parent_bodies=read_complete(parent,self.contract,self.contract_sha256,self.backend)
        candidate_bodies=read_complete(candidate,self.contract,self.contract_sha256,self.backend)
        change=check_relation(parent,candidate,plan,self.contract,self.contract_sha256,parent_bodies,candidate_bodies)
        request_sha=sha(canonical(request));candidate_sha=sha(canonical(candidate))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._guard()
            require(self._operation(key) is None,"E_GEN_CONCURRENT","another caller owns this request key")
            require(canonical(self.inspect())==canonical(expected),"E_GEN_STALE","head changed during preparation")
            generation=self.db.execute("SELECT MAX(generation)+1 FROM generations").fetchone()[0]
            require(type(generation) is int and 0<generation<(1<<63),"E_GEN_LIMIT","generation counter exhausted")
            pending={**head,"epoch":head["epoch"]+1,"state":"prepared","reservation":key}
            prepared=dict(schema="hepta.wsp.generation-prepared.v1",request_key=key,request_sha256=request_sha,
                owner_sha256=self.identity_sha256,parent_generation=head["generation"],candidate_generation=generation,
                parent_manifest_sha256=head["manifest_sha256"],candidate_manifest_sha256=candidate_sha,
                current=pending,publication_changed=False,change=change)
            record=dict(request_sha256=request_sha,parent_generation=head["generation"],candidate_generation=generation,
                prepared_reply=prepared,gate_dispatch_count_bounds=[0,0])
            self.db.execute("INSERT INTO generations VALUES(?,?,?,?, 'prepared')",
                (generation,canonical(candidate).decode(),candidate_sha,head["generation"]))
            self.db.execute("INSERT INTO operations VALUES(?,?,?,'prepared',?)",
                (key,request_sha,canonical(request).decode(),canonical(record).decode()))
            self._head(pending);self.db.execute("COMMIT");return prepared
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def decide(self,key,evidence_bytes):
        self._guard()
        evidence=parse(evidence_bytes,limit=65536)
        require(type(evidence) is dict,"E_GEN_EVIDENCE","structured immutable quality evidence required")
        operation=self._operation(key)
        require(operation is not None,"E_GEN_MISSING","original edit request is absent")
        record=operation["record"]
        if operation["phase"]=="complete":
            require(record["evidence_sha256"]==sha(evidence_bytes),"E_GEN_EVIDENCE_CONFLICT","completed evidence identity differs")
            return self._completed(operation)
        require(operation["phase"]=="prepared","E_GEN_UNKNOWN","original validation is incomplete; it is not retried")
        parent=self._manifest(record["parent_generation"])
        candidate=self._manifest(record["candidate_generation"])
        require(canonical(candidate)==canonical(operation["request"]["candidate"])
            and record["parent_generation"]==operation["request"]["expected"]["generation"]
            and sha(canonical(parent))==operation["request"]["expected"]["manifest_sha256"],
            "E_GEN_LOG","prepared manifests differ from the original request")
        context=dict(schema="hepta.wsp.generation-quality-context.v1",owner_sha256=self.identity_sha256,
            contract_sha256=self.contract_sha256,request_sha256=operation["request_sha256"],
            parent_manifest_sha256=sha(canonical(parent)),candidate_manifest_sha256=sha(canonical(candidate)),
            evidence_sha256=sha(evidence_bytes),quality_contract_sha256=self.contract["quality_contract_sha256"],
            validator_sha256=self.contract["validator_sha256"],native_profile_sha256=self.contract["native_profile_sha256"],
            native_artifact_sha256=self.contract["native_artifact_sha256"],layout_sha256=self.contract["layout_sha256"],
            control_sha256=self.contract["control_sha256"],scope=self.contract["scope"])
        context_sha=sha(canonical(context))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self._operation(key)
            require(current is not None and current["phase"]=="prepared"
                and current["request_sha256"]==operation["request_sha256"],"E_GEN_CONCURRENT","operation changed before validation")
            head=self.inspect()
            require(canonical(head)==canonical(record["prepared_reply"]["current"]),
                "E_GEN_STALE","reserved publication changed before validation")
            validating={**head,"epoch":head["epoch"]+1,"state":"validating"}
            record.update(evidence_sha256=sha(evidence_bytes),evidence=evidence,context=context,
                context_sha256=context_sha,validation_head=validating,gate_dispatch_count_bounds=[0,0])
            self.db.execute("UPDATE operations SET phase='validating',record=? WHERE request_key=?",
                (canonical(record).decode(),key))
            self._head(validating);self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        # From this intent onward, any failure remains observable and non-retryable.
        parent_bodies=read_complete(parent,self.contract,self.contract_sha256,self.backend)
        candidate_bodies=read_complete(candidate,self.contract,self.contract_sha256,self.backend)
        check_relation(parent,candidate,operation["request"]["plan"],self.contract,self.contract_sha256,
            parent_bodies,candidate_bodies)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._guard()
            require(canonical(self.inspect())==canonical(validating),"E_GEN_STALE","reserved publication changed before gate dispatch")
            current=self._operation(key)
            require(current["phase"]=="validating" and current["record"]["context_sha256"]==context_sha,
                "E_GEN_LOG","validation intent changed")
            record["gate_dispatch_count_bounds"]=[0,1]
            self.db.execute("UPDATE operations SET record=? WHERE request_key=?",(canonical(record).decode(),key))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        verdict=self.validator(deepcopy(context),deepcopy(evidence),tuple(parent_bodies),tuple(candidate_bodies))
        require(type(verdict) is dict and set(verdict)=={"schema","context_sha256","accepted","reason","scope"}
            and verdict["schema"]=="hepta.wsp.generation-quality-verdict.v1"
            and verdict["context_sha256"]==context_sha and type(verdict["accepted"]) is bool
            and named(verdict["reason"]) and verdict["scope"]==self.contract["scope"],
            "E_GEN_QUALITY_BINDING","trusted quality verdict lacks complete context binding")
        # A correct fit/numerical result is not a whole-generation quality result.
        # The actual transaction-probe profile is incapable of promoting weights.
        require(self.contract["scope"]!="isolated-actual-transaction-probe" or verdict["accepted"] is False,
            "E_GEN_AUTHORITY","actual transaction probe cannot grant model promotion")
        require(read_complete(parent,self.contract,self.contract_sha256,self.backend)==parent_bodies
            and read_complete(candidate,self.contract,self.contract_sha256,self.backend)==candidate_bodies,
            "E_GEN_CONTENT","generation tensors changed during validation")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._guard()
            require(canonical(self.inspect())==canonical(validating),"E_GEN_STALE","reserved publication changed during validation")
            current=self._operation(key)
            require(current is not None and current["phase"]=="validating"
                and current["record"]["context_sha256"]==context_sha
                and current["record"]["evidence_sha256"]==sha(evidence_bytes),
                "E_GEN_LOG","validation intent or evidence changed")
            require(canonical(self._manifest(record["parent_generation"]))==canonical(parent)
                and canonical(self._manifest(record["candidate_generation"]))==canonical(candidate)
                and current["request_sha256"]==operation["request_sha256"],
                "E_GEN_LOG","immutable generation or operation was replaced during validation")
            accepted=verdict["accepted"]
            selected=record["candidate_generation"] if accepted else record["parent_generation"]
            selected_sha=context["candidate_manifest_sha256"] if accepted else context["parent_manifest_sha256"]
            final=dict(owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
                generation=selected,epoch=validating["epoch"]+1,manifest_sha256=selected_sha,state="ready",reservation=None)
            reply=dict(schema="hepta.wsp.generation-decision.v1",status="completed",accepted=accepted,
                decision="published" if accepted else "rejected-parent-retained",owner_sha256=self.identity_sha256,
                request_sha256=operation["request_sha256"],parent_manifest_sha256=context["parent_manifest_sha256"],
                candidate_manifest_sha256=context["candidate_manifest_sha256"],evidence_sha256=sha(evidence_bytes),
                verdict_sha256=sha(canonical(verdict)),current=final,
                candidate_never_published=not accepted,production_applied=False,scope=self.contract["scope"],
                historical_record_on_replay=True)
            record.update(gate_dispatch_count_bounds=[1,1],verdict=verdict,reply=reply,reply_sha256=sha(canonical(reply)))
            self.db.execute("UPDATE generations SET status=? WHERE generation=?",
                ("published" if accepted else "rejected",record["candidate_generation"]))
            self.db.execute("UPDATE operations SET phase='complete',record=? WHERE request_key=?",
                (canonical(record).decode(),key))
            self._head(final);self.db.execute("COMMIT");return reply
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def acquire_reader(self):
        self._guard()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            head=self.inspect()
            lease=dict(schema="hepta.wsp.generation-reader.v1",token=uuid.uuid4().hex,
                owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
                generation=head["generation"],manifest_sha256=head["manifest_sha256"])
            self.db.execute("INSERT INTO readers VALUES(?,?,0)",(lease["token"],canonical(lease).decode()))
            self.db.execute("COMMIT");return lease
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def _reader(self,lease):
        require(type(lease) is dict and type(lease.get("token")) is str,"E_GEN_READER","complete reader lease required")
        row=self.db.execute("SELECT * FROM readers WHERE token=?",(lease["token"],)).fetchone()
        require(row is not None and row["released"]==0 and row["body"].encode()==canonical(lease),
            "E_GEN_READER","reader lease is released, replaced or unbound")
        require(lease["owner_sha256"]==self.identity_sha256 and lease["contract_sha256"]==self.contract_sha256,
            "E_GEN_READER","reader belongs to another physical owner")
        return row

    def read_view(self,lease):
        self._guard();self._reader(lease)
        manifest=self._manifest(lease["generation"])
        require(sha(canonical(manifest))==lease["manifest_sha256"],"E_GEN_READER","reader generation changed")
        bodies=read_complete(manifest,self.contract,self.contract_sha256,self.backend)
        self._guard();self._reader(lease)
        return dict(lease=deepcopy(lease),manifest=manifest,weights=bodies)

    def release_reader(self,lease):
        self._guard()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._reader(lease)
            self.db.execute("UPDATE readers SET released=1 WHERE token=?",(lease["token"],))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
        return dict(released=True,lease_sha256=sha(canonical(lease)))

    def inspect_operation(self,key):
        self._guard();operation=self._operation(key)
        require(operation is not None,"E_GEN_MISSING","operation not found; absence grants no retry authority")
        if operation["phase"]=="complete":return self._completed(operation)
        return dict(status="pending" if operation["phase"]=="prepared" else "unknown",
            request_sha256=operation["request_sha256"],phase=operation["phase"],
            gate_dispatch_count_bounds=operation["record"]["gate_dispatch_count_bounds"],retry_allowed=False)
