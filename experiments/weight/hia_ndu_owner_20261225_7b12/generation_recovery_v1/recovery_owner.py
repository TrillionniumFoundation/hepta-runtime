# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Durable isolated recovery after an accepted generation was published."""
from copy import deepcopy
import inspect
from pathlib import Path
import uuid
from recovery_contract import *
from generation_owner import GenerationOwner


def content_identity(manifest):
    return sha(canonical([dict(id=x["id"],bytes=x["bytes"],sha256=x["artifact"]["sha256"])
        for x in manifest["chunks"]]))


class RecoveryOwner(GenerationOwner):
    def __init__(self,database,backend,*,contract,validator,validator_sha256,
                 recovery_profile,failure_validator,fault=None):
        self.recovery_profile=profile(recovery_profile,contract)
        self.recovery_profile_sha256=sha(canonical(self.recovery_profile))
        function=failure_validator if inspect.isfunction(failure_validator) else type(failure_validator).__call__
        source=inspect.getsourcefile(function)
        require(callable(failure_validator) and source is not None
            and sha(Path(source).read_bytes())==self.recovery_profile["trigger_validator_sha256"],
            "E_RECOVERY_VALIDATOR","loaded failure validator differs from its frozen source")
        self.failure_validator,self.fault=failure_validator,fault
        self._recovery_ready=False
        super().__init__(database,backend,contract=contract,validator=validator,validator_sha256=validator_sha256)
        try:
            self.db.executescript("""
              CREATE TABLE IF NOT EXISTS recovery_settings(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS generation_sources(generation INTEGER PRIMARY KEY,body TEXT NOT NULL,body_sha256 TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS failure_fences(generation INTEGER PRIMARY KEY,body TEXT NOT NULL,body_sha256 TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS recovery_operations(request_key TEXT PRIMARY KEY,request_sha256 TEXT NOT NULL,
                request TEXT NOT NULL,phase TEXT NOT NULL,record TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS execution_tickets(request_key TEXT PRIMARY KEY,request_sha256 TEXT NOT NULL,
                request TEXT NOT NULL,ticket TEXT NOT NULL,completion TEXT);
            """)
            self.db.execute("BEGIN IMMEDIATE")
            row=self.db.execute("SELECT body FROM recovery_settings WHERE id=1").fetchone()
            if row is None:
                require(self.db.execute("SELECT 1 FROM head").fetchone() is None
                    and self.db.execute("SELECT 1 FROM generations").fetchone() is None,
                    "E_RECOVERY_LATE_BINDING","source authority cannot be added after publication")
                self.db.execute("INSERT INTO recovery_settings VALUES(1,?)",(canonical(self.recovery_profile).decode(),))
            else:
                require(row["body"].encode()==canonical(self.recovery_profile),
                    "E_RECOVERY_PROFILE","persisted recovery profile differs")
            self.db.execute("COMMIT");self._recovery_ready=True;self._guard()
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close();raise

    def _guard(self):
        super()._guard()
        if self._recovery_ready:
            row=self.db.execute("SELECT body FROM recovery_settings WHERE id=1").fetchone()
            require(sha(canonical(self.recovery_profile))==self.recovery_profile_sha256
                and row is not None and row["body"].encode()==canonical(self.recovery_profile),
                "E_RECOVERY_PROFILE","persistent or in-memory recovery authority changed")

    def _checkpoint(self,name):
        if self.fault is not None:self.fault(name)

    def _source_base(self,generation,manifest,kind):
        return dict(schema="hepta.wsp.verified-generation-source.v1",owner_sha256=self.identity_sha256,
            contract_sha256=self.contract_sha256,recovery_profile_sha256=self.recovery_profile_sha256,
            generation=generation,manifest_sha256=sha(canonical(manifest)),
            content_sha256=content_identity(manifest),kind=kind)

    def initialize(self,manifest,source_certificate):
        self._guard();manifest=deepcopy(manifest);certificate=deepcopy(source_certificate)
        validate_manifest(manifest,self.contract,self.contract_sha256,initial=True)
        bodies=read_complete(manifest,self.contract,self.contract_sha256,self.backend)
        initial_certificate(certificate,self.recovery_profile,self.contract,bodies)
        approval=self._source_base(0,manifest,"qualified-initial-source");approval["certificate"]=certificate
        head=dict(owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
            generation=0,epoch=0,manifest_sha256=sha(canonical(manifest)),state="ready",reservation=None)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._guard()
            require(all(self.db.execute("SELECT 1 FROM "+table).fetchone() is None
                for table in ("head","generations","generation_sources")),
                "E_GEN_EXISTS","source approval and first publication require one new transaction")
            self.db.execute("INSERT INTO generations VALUES(0,?,?,NULL,'published')",
                (canonical(manifest).decode(),head["manifest_sha256"]))
            self.db.execute("INSERT INTO generation_sources VALUES(0,?,?)",
                (canonical(approval).decode(),sha(canonical(approval))))
            self.db.execute("INSERT INTO head VALUES(1,?)",(canonical(head).decode(),))
            self._checkpoint("before-initial-commit")
            self.db.execute("COMMIT");return head
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def _approval(self,generation,*,depth=0):
        require(typed_integer(generation,0,MAX_GENERATIONS-1) and depth<MAX_GENERATIONS,
            "E_RECOVERY_SOURCE","bounded verified generation required")
        manifest=self._manifest(generation)
        row=self.db.execute("SELECT status,parent_generation FROM generations WHERE generation=?",(generation,)).fetchone()
        require(row["status"]=="published","E_RECOVERY_SOURCE","target was never published and verified")
        stored=self.db.execute("SELECT * FROM generation_sources WHERE generation=?",(generation,)).fetchone()
        if stored is not None:
            approval=parse(stored["body"].encode(),limit=1048576)
            require(stored["body_sha256"]==sha(canonical(approval)),"E_RECOVERY_SOURCE","stored source approval changed")
            kind=approval.get("kind");base=self._source_base(generation,manifest,kind)
            require(all(canonical(approval.get(k))==canonical(v) for k,v in base.items()),
                "E_RECOVERY_SOURCE","source approval binding differs")
            if kind=="qualified-initial-source":
                require(generation==0 and row["parent_generation"] is None and set(approval)==set(base)|{"certificate"}
                    and sha(canonical(approval["certificate"]))==self.recovery_profile["source_certificate_sha256"],
                    "E_RECOVERY_SOURCE","initial source certificate differs")
            elif kind=="restored-verified-source":
                require(set(approval)==set(base)|{"target_generation","target_approval_sha256","request_key","request_sha256"}
                    and typed_integer(approval["target_generation"],0,generation-1),
                    "E_RECOVERY_SOURCE","restored source lineage differs")
                target=self._approval(approval["target_generation"],depth=depth+1)
                require(sha(canonical(target))==approval["target_approval_sha256"]
                    and target["content_sha256"]==base["content_sha256"],
                    "E_RECOVERY_SOURCE","restored source differs from its approved complete content")
                operation=self._recovery_operation(approval["request_key"])
                require(operation is not None and operation["phase"]=="complete"
                    and operation["request_sha256"]==approval["request_sha256"]
                    and operation["record"].get("restored_generation")==generation
                    and operation["record"].get("approval_sha256")==sha(canonical(approval))
                    and operation["record"].get("verdict",{}).get("confirmed") is True
                    and operation["request"].get("target")==dict(generation=approval["target_generation"],
                        manifest_sha256=target["manifest_sha256"],approval_sha256=approval["target_approval_sha256"])
                    and operation["record"].get("reply_sha256")==sha(canonical(operation["record"].get("reply")))
                    and operation["record"].get("reply",{}).get("current",{}).get("manifest_sha256")==base["manifest_sha256"],
                    "E_RECOVERY_SOURCE","restored source lacks its atomic completed recovery")
            else:raise Rejected("E_RECOVERY_SOURCE","unsupported source approval provenance")
            return approval
        require(generation>0,"E_RECOVERY_SOURCE","initial verified source is missing")
        matches=[]
        for operation_row in self.db.execute("SELECT request_key FROM operations WHERE phase='complete'"):
            operation=self._operation(operation_row["request_key"])
            if operation["record"]["candidate_generation"]!=generation:continue
            reply=self._completed(operation)
            require(reply["accepted"] is True and canonical(operation["request"]["candidate"])==canonical(manifest),
                "E_RECOVERY_SOURCE","ordinary source was not accepted under this manifest")
            context=operation["record"]["context"]
            require(context["owner_sha256"]==self.identity_sha256 and context["contract_sha256"]==self.contract_sha256
                and context["control_sha256"]==self.contract["control_sha256"]
                and context["quality_contract_sha256"]==self.contract["quality_contract_sha256"]
                and context["validator_sha256"]==self.contract["validator_sha256"]
                and context["scope"]==self.contract["scope"],
                "E_RECOVERY_SOURCE","ordinary source quality or control identity changed")
            approval=self._source_base(generation,manifest,"accepted-quality")
            approval.update(request_sha256=operation["request_sha256"],reply_sha256=sha(canonical(reply)),
                evidence_sha256=operation["record"]["evidence_sha256"],verdict_sha256=sha(canonical(operation["record"]["verdict"])))
            matches.append(approval)
        require(len(matches)==1,"E_RECOVERY_SOURCE","exactly one completed quality approval is required")
        return matches[0]

    def target(self,generation):
        self._guard();approval=self._approval(generation)
        require(self._fence_for(generation) is None,"E_RECOVERY_TARGET_FAILED","failed generation is not a verified target")
        return dict(generation=generation,manifest_sha256=approval["manifest_sha256"],approval_sha256=sha(canonical(approval)))

    def stage(self,key,*,expected,candidate,plan):
        self._guard()
        require(self._recovery_operation(key) is None,"E_RECOVERY_KEY_CONFLICT","key belongs to a recovery")
        if self._operation(key) is None:
            head=self.inspect()
            require(self._fence_for(head["generation"]) is None,"E_RECOVERY_FENCED","failed current generation requires recovery")
            maximum=self.db.execute("SELECT MAX(generation) FROM generations").fetchone()[0]
            require(maximum<MAX_GENERATIONS-1,"E_RECOVERY_LIMIT","frozen generation capacity exhausted")
        return super().stage(key,expected=expected,candidate=candidate,plan=plan)

    def _recovery_operation(self,key):
        require(named(key),"E_RECOVERY_KEY","bounded recovery request key required")
        row=self.db.execute("SELECT * FROM recovery_operations WHERE request_key=?",(key,)).fetchone()
        if row is None:return None
        request=parse(row["request"].encode(),limit=1048576);record=parse(row["record"].encode(),limit=1048576)
        require(row["phase"] in ("trigger-prepared","trigger-intent","fenced","complete")
            and sha(canonical(request))==row["request_sha256"]==record.get("request_sha256")
            and request.get("request_key")==key and request.get("owner_sha256")==self.identity_sha256
            and request.get("contract_sha256")==self.contract_sha256
            and request.get("recovery_profile_sha256")==self.recovery_profile_sha256,
            "E_RECOVERY_LOG","recovery request identity or phase differs")
        require(record.get("context_sha256")==sha(canonical(record.get("context")))
            and record["context"].get("request_sha256")==row["request_sha256"]
            and record["context"].get("evidence_sha256")==sha(canonical(request.get("trigger"))),
            "E_RECOVERY_LOG","recovery context or trigger identity differs")
        return dict(key=key,request=request,request_sha256=row["request_sha256"],phase=row["phase"],record=record)

    def _fence_for(self,generation):
        row=self.db.execute("SELECT * FROM failure_fences WHERE generation=?",(generation,)).fetchone()
        if row is None:return None
        fence=parse(row["body"].encode())
        require(sha(canonical(fence))==row["body_sha256"] and type(fence.get("generation")) is int
            and fence["generation"]==generation and fence.get("owner_sha256")==self.identity_sha256
            and fence.get("contract_sha256")==self.contract_sha256
            and fence.get("recovery_profile_sha256")==self.recovery_profile_sha256
            and fence.get("manifest_sha256")==sha(canonical(self._manifest(generation))),
            "E_RECOVERY_FENCE","failure fence binding differs")
        operation=self._recovery_operation(fence["request_key"])
        require(operation is not None and operation["request_sha256"]==fence["request_sha256"]
            and operation["record"].get("verdict",{}).get("confirmed") is True
            and sha(canonical(operation["record"]["verdict"]))==fence["verdict_sha256"]
            and operation["record"]["context_sha256"]==fence["context_sha256"],
            "E_RECOVERY_FENCE","failure fence lacks a durable confirmed trigger")
        return fence

    def _save_recovery(self,key,phase,record):
        self.db.execute("UPDATE recovery_operations SET phase=?,record=? WHERE request_key=?",
            (phase,canonical(record).decode(),key))

    def _begin(self):self.db.execute("BEGIN IMMEDIATE")
    def _abort(self):
        if self.db.in_transaction:self.db.execute("ROLLBACK")

    def _verdict(self,context,verdict):
        require(type(verdict) is dict and set(verdict)=={"schema","context_sha256","confirmed","reason","scope"}
            and verdict["schema"]=="hepta.wsp.bound-failure-verdict.v1"
            and verdict["context_sha256"]==sha(canonical(context)) and type(verdict["confirmed"]) is bool
            and named(verdict["reason"]) and verdict["scope"]=="isolated-synthetic-recovery",
            "E_RECOVERY_TRIGGER_BINDING","failure verdict does not bind the current generation and trigger")

    def _require_ancestor(self,current,target):
        seen=set();generation=current
        for _ in range(MAX_GENERATIONS):
            require(generation not in seen,"E_RECOVERY_LINEAGE","lineage contains a cycle");seen.add(generation)
            row=self.db.execute("SELECT parent_generation FROM generations WHERE generation=?",(generation,)).fetchone()
            require(row is not None,"E_RECOVERY_LINEAGE","ancestor is missing")
            parent=row["parent_generation"]
            if parent is None:break
            require(typed_integer(parent,0,generation-1),"E_RECOVERY_LINEAGE","lineage is not monotone")
            require(self._manifest(generation)["parent_manifest_sha256"]==sha(canonical(self._manifest(parent))),
                "E_RECOVERY_LINEAGE","ancestor manifest identity differs")
            if parent==target:return
            generation=parent
        raise Rejected("E_RECOVERY_ANCESTOR","target is not a strict verified ancestor")

    def recover(self,key,*,expected,target,trigger_bytes):
        self._guard();evidence=parse(trigger_bytes,limit=65536)
        require(type(evidence) is dict,"E_RECOVERY_TRIGGER","structured failure evidence required")
        require(target is None or (type(target) is dict and set(target)=={"generation","manifest_sha256","approval_sha256"}
            and typed_integer(target["generation"],0,MAX_GENERATIONS-1)
            and digest(target["manifest_sha256"]) and digest(target["approval_sha256"])),
            "E_RECOVERY_TARGET","complete typed target identity required")
        request=dict(schema="hepta.wsp.published-recovery-request.v1",request_key=key,
            owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
            recovery_profile_sha256=self.recovery_profile_sha256,expected=deepcopy(expected),
            target=deepcopy(target),trigger=evidence)
        require(len(canonical(request))<=1048576,"E_RECOVERY_WIRE","recovery request exceeds bound")
        existing=self._recovery_operation(key)
        if existing is not None:
            require(existing["request_sha256"]==sha(canonical(request)),"E_RECOVERY_KEY_CONFLICT","key binds another request")
            require(existing["phase"]=="complete","E_RECOVERY_UNKNOWN","incomplete recovery is never automatically repeated")
            return self._recovered(existing)
        require(self._operation(key) is None,"E_RECOVERY_KEY_CONFLICT","key belongs to an ordinary edit")
        head=self.inspect()
        require(canonical(expected)==canonical(head),"E_RECOVERY_STALE","complete expected current differs")
        require(head["state"]=="ready","E_RECOVERY_BUSY","another operation owns the current generation")
        require(head["epoch"]<=(1<<63)-4,"E_RECOVERY_LIMIT","epoch cannot complete a recovery")
        current=self._manifest(head["generation"]);current_approval=self._approval(head["generation"])
        current_bodies=read_complete(current,self.contract,self.contract_sha256,self.backend)
        context=dict(schema="hepta.wsp.published-failure-context.v1",scope="isolated-synthetic-recovery",
            owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
            recovery_profile_sha256=self.recovery_profile_sha256,request_sha256=sha(canonical(request)),
            generation=head["generation"],manifest_sha256=head["manifest_sha256"],
            current_approval_sha256=sha(canonical(current_approval)),control_sha256=self.contract["control_sha256"],
            quality_contract_sha256=self.contract["quality_contract_sha256"],evidence_sha256=sha(trigger_bytes),
            trigger_policy_sha256=sha(canonical(self.recovery_profile["trigger_policy"])),
            trigger_validator_sha256=self.recovery_profile["trigger_validator_sha256"])
        pending={**head,"epoch":head["epoch"]+1,"state":"validating","reservation":key}
        record=dict(request_sha256=context["request_sha256"],context=context,context_sha256=sha(canonical(context)),
            original_head=head,reserved_head=pending,gate_dispatch_count_bounds=[0,0])
        self._begin()
        try:
            self._guard()
            require(self._recovery_operation(key) is None and self._operation(key) is None,
                "E_RECOVERY_CONCURRENT","another caller reserved this key")
            require(canonical(self.inspect())==canonical(head),"E_RECOVERY_STALE","head changed during preparation")
            self.db.execute("INSERT INTO recovery_operations VALUES(?,?,?,'trigger-prepared',?)",
                (key,context["request_sha256"],canonical(request).decode(),canonical(record).decode()))
            self._head(pending);self.db.execute("COMMIT")
        except BaseException:self._abort();raise
        self._checkpoint("after-reservation")
        self._begin()
        try:
            operation=self._recovery_operation(key)
            require(operation["phase"]=="trigger-prepared" and canonical(self.inspect())==canonical(pending),
                "E_RECOVERY_LOG","pre-dispatch intent changed")
            record["gate_dispatch_count_bounds"]=[0,1]
            self._save_recovery(key,"trigger-intent",record);self.db.execute("COMMIT")
        except BaseException:self._abort();raise
        self._checkpoint("before-trigger")
        verdict=self.failure_validator(deepcopy(context),deepcopy(evidence),current_bodies)
        self._verdict(context,verdict);self._checkpoint("after-trigger-before-fence")
        record.update(verdict=deepcopy(verdict),gate_dispatch_count_bounds=[1,1])
        if not verdict["confirmed"]:
            return self._finish(key,record,pending,"failure-not-confirmed")
        self._begin()
        try:
            operation=self._recovery_operation(key)
            require(operation["phase"]=="trigger-intent" and canonical(self.inspect())==canonical(pending)
                and operation["record"]["context_sha256"]==record["context_sha256"],
                "E_RECOVERY_LOG","failure intent or current changed")
            fence=self._fence_for(head["generation"])
            if fence is None:
                fence=dict(schema="hepta.wsp.failed-generation-fence.v1",owner_sha256=self.identity_sha256,
                    contract_sha256=self.contract_sha256,recovery_profile_sha256=self.recovery_profile_sha256,
                    generation=head["generation"],manifest_sha256=head["manifest_sha256"],request_key=key,
                    request_sha256=context["request_sha256"],context_sha256=record["context_sha256"],
                    verdict_sha256=sha(canonical(verdict)))
                self.db.execute("INSERT INTO failure_fences VALUES(?,?,?)",
                    (head["generation"],canonical(fence).decode(),sha(canonical(fence))))
            pending={**pending,"epoch":pending["epoch"]+1}
            record.update(fence_sha256=sha(canonical(fence)),fenced_head=pending)
            self._save_recovery(key,"fenced",record);self._head(pending);self.db.execute("COMMIT")
        except BaseException:self._abort();raise
        self._checkpoint("after-fence")
        try:
            require(target is not None,"E_RECOVERY_ANCESTOR","no verified ancestor was supplied")
            self._require_ancestor(head["generation"],target["generation"])
            require(canonical(self.target(target["generation"]))==canonical(target),
                "E_RECOVERY_TARGET","target source or quality identity differs")
            target_manifest=self._manifest(target["generation"])
            target_bodies=read_complete(target_manifest,self.contract,self.contract_sha256,self.backend)
            require(canonical(self._manifest(head["generation"]))==canonical(current)
                and read_complete(current,self.contract,self.contract_sha256,self.backend)==current_bodies,
                "E_RECOVERY_CONTENT","published source changed during the trigger")
            candidate,plan=inverse_candidate(current,target_manifest,current_bodies,target_bodies,self.contract)
            self._checkpoint("after-target-validation")
            require(read_complete(target_manifest,self.contract,self.contract_sha256,self.backend)==target_bodies,
                "E_RECOVERY_CONTENT","target changed before publication")
            return self._finish(key,record,pending,"restored",candidate=candidate,plan=plan,target=target)
        except Rejected as error:
            # A checked failure is terminal. It retains the confirmed fence and
            # cannot present the unrecovered generation as safe or restored.
            return self._finish(key,record,pending,"fenced-no-restore",rejection=error.code)

    def _finish(self,key,record,pending,status,*,candidate=None,plan=None,target=None,rejection=None):
        self._begin()
        try:
            self._guard();operation=self._recovery_operation(key)
            require(operation is not None and operation["phase"] in ("trigger-intent","fenced")
                and operation["record"]["context_sha256"]==record["context_sha256"]
                and canonical(self.inspect())==canonical(pending),"E_RECOVERY_LOG","completion intent changed")
            self._verdict(record["context"],record["verdict"])
            require((status=="failure-not-confirmed") is (not record["verdict"]["confirmed"]),
                "E_RECOVERY_LOG","completion contradicts the confirmed trigger")
            final={**pending,"epoch":pending["epoch"]+1,"state":"ready","reservation":None}
            if candidate is not None:
                require(status=="restored" and operation["phase"]=="fenced"
                    and canonical(self.target(target["generation"]))==canonical(target),
                    "E_RECOVERY_TARGET","verified target changed before commit")
                current=self._manifest(pending["generation"]);target_manifest=self._manifest(target["generation"])
                require(sha(canonical(self._approval(pending["generation"])))==record["context"]["current_approval_sha256"]
                    and candidate["parent_manifest_sha256"]==sha(canonical(current))
                    and candidate["edit_plan_sha256"]==sha(canonical(plan))
                    and canonical(candidate["chunks"])==canonical(target_manifest["chunks"]),
                    "E_RECOVERY_LOG","complete restored manifest or plan changed")
                generation=self.db.execute("SELECT MAX(generation)+1 FROM generations").fetchone()[0]
                require(typed_integer(generation,pending["generation"]+1,MAX_GENERATIONS-1),
                    "E_RECOVERY_LIMIT","new recovery generation exceeds frozen capacity")
                final.update(generation=generation,manifest_sha256=sha(canonical(candidate)))
                approval=self._source_base(generation,candidate,"restored-verified-source")
                approval.update(target_generation=target["generation"],target_approval_sha256=target["approval_sha256"],
                    request_key=key,request_sha256=operation["request_sha256"])
                self.db.execute("INSERT INTO generations VALUES(?,?,?,?,'published')",
                    (generation,canonical(candidate).decode(),final["manifest_sha256"],pending["generation"]))
                self.db.execute("INSERT INTO generation_sources VALUES(?,?,?)",
                    (generation,canonical(approval).decode(),sha(canonical(approval))))
                record.update(restored_generation=generation,approval_sha256=sha(canonical(approval)),
                    inverse_plan=deepcopy(plan),restored_manifest_sha256=final["manifest_sha256"])
            else:record["restored_generation"]=None
            fence=self._fence_for(pending["generation"])
            reply=dict(schema="hepta.wsp.published-recovery-decision.v1",status=status,completed=True,
                owner_sha256=self.identity_sha256,contract_sha256=self.contract_sha256,
                recovery_profile_sha256=self.recovery_profile_sha256,request_key=key,request_sha256=operation["request_sha256"],
                trigger_sha256=record["context"]["evidence_sha256"],verdict_sha256=sha(canonical(record["verdict"])),
                failed_generation_fenced=fence is not None,fence_sha256=None if fence is None else sha(canonical(fence)),
                source_generation=pending["generation"],restored_generation=record["restored_generation"],
                rejection=rejection,current=final,scope="isolated-synthetic-recovery",production_applied=False,
                historical_record_on_replay=True)
            record.update(reply=reply,reply_sha256=sha(canonical(reply)))
            self._save_recovery(key,"complete",record);self._head(final)
            self._checkpoint("before-recovery-commit")
            self.db.execute("COMMIT")
        except BaseException:self._abort();raise
        self._checkpoint("after-recovery-commit")
        return reply

    def _recovered(self,operation):
        record=operation["record"];reply=record.get("reply")
        require(operation["phase"]=="complete" and type(reply) is dict
            and record.get("reply_sha256")==sha(canonical(reply))
            and record.get("gate_dispatch_count_bounds")==[1,1],
            "E_RECOVERY_LOG","terminal recovery record differs")
        self._verdict(record["context"],record["verdict"])
        source=operation["request"]["expected"]
        require(canonical(record["original_head"])==canonical(source)
            and type(reply.get("source_generation")) is int and reply["source_generation"]==source["generation"]
            and sha(canonical(self._manifest(source["generation"])))==source["manifest_sha256"]
            and reply.get("owner_sha256")==self.identity_sha256 and reply.get("contract_sha256")==self.contract_sha256
            and reply.get("recovery_profile_sha256")==self.recovery_profile_sha256
            and reply.get("request_key")==operation["key"] and reply.get("request_sha256")==operation["request_sha256"]
            and reply.get("verdict_sha256")==sha(canonical(record["verdict"]))
            and reply.get("trigger_sha256")==record["context"]["evidence_sha256"],
            "E_RECOVERY_LOG","terminal source, quality or failure binding differs")
        restored=record["restored_generation"];confirmed=record["verdict"]["confirmed"]
        require(reply.get("restored_generation")==restored and type(reply.get("failed_generation_fenced")) is bool,
            "E_RECOVERY_LOG","terminal recovery or fence status differs")
        if confirmed:
            fence=self._fence_for(source["generation"])
            require(fence is not None and reply["failed_generation_fenced"] is True
                and reply["fence_sha256"]==sha(canonical(fence)),"E_RECOVERY_LOG","confirmed failure fence is missing")
        selected=source["generation"] if restored is None else restored
        final=reply.get("current")
        require(type(final) is dict and final.get("owner_sha256")==self.identity_sha256
            and final.get("contract_sha256")==self.contract_sha256 and type(final.get("generation")) is int
            and final["generation"]==selected and final.get("state")=="ready" and final.get("reservation") is None
            and final.get("manifest_sha256")==sha(canonical(self._manifest(selected)))
            and type(final.get("epoch")) is int and final["epoch"]==source["epoch"]+(3 if confirmed else 2),
            "E_RECOVERY_LOG","terminal current pointer or monotone epoch differs")
        if restored is not None:
            target=operation["request"]["target"];manifest=self._manifest(restored)
            require(typed_integer(restored,source["generation"]+1,MAX_GENERATIONS-1) and confirmed
                and reply["status"]=="restored" and reply["rejection"] is None
                and manifest["parent_manifest_sha256"]==source["manifest_sha256"]
                and manifest["edit_plan_sha256"]==sha(canonical(record["inverse_plan"]))
                and canonical(manifest["chunks"])==canonical(self._manifest(target["generation"])["chunks"])
                and record["approval_sha256"]==sha(canonical(self._approval(restored)))
                and record["restored_manifest_sha256"]==sha(canonical(manifest)),
                "E_RECOVERY_LOG","restoration lineage, source quality or full content changed")
            validate_plan(record["inverse_plan"],self.contract)
        else:
            require(reply["status"]==("fenced-no-restore" if confirmed else "failure-not-confirmed"),
                "E_RECOVERY_LOG","terminal refusal contradicts the failure evidence")
        return deepcopy(reply)

    def inspect_recovery(self,key):
        self._guard();operation=self._recovery_operation(key)
        require(operation is not None,"E_RECOVERY_MISSING","absence grants no retry or completion authority")
        if operation["phase"]=="complete":return self._recovered(operation)
        generation=operation["request"]["expected"]["generation"]
        return dict(status="unknown",phase=operation["phase"],retry_allowed=False,
            request_sha256=operation["request_sha256"],gate_dispatch_count_bounds=operation["record"]["gate_dispatch_count_bounds"],
            failed_generation_fenced=self._fence_for(generation) is not None)

    def _eligible(self,lease):
        self._reader(lease);head=self.inspect()
        if self._fence_for(lease["generation"]) is not None:return False,"failed-generation"
        if head["state"]!="ready":return False,"owner-pending"
        if head["generation"]!=lease["generation"] or head["manifest_sha256"]!=lease["manifest_sha256"]:
            return False,"stale-generation"
        self._approval(lease["generation"])
        return True,"current-verified-generation"

    def authorize_execution(self,key,lease):
        """Reserve one dispatch intent. Replays never grant another dispatch.

        This isolated control API performs no execution. An actual runtime must
        consume its one first-call permission and preserve uncertain dispatches.
        """
        self._guard();require(named(key),"E_EXEC_KEY","bounded execution request key required")
        request=dict(schema="hepta.wsp.execution-intent.v1",request_key=key,owner_sha256=self.identity_sha256,
            recovery_profile_sha256=self.recovery_profile_sha256,lease=deepcopy(lease))
        self._begin()
        try:
            row=self.db.execute("SELECT * FROM execution_tickets WHERE request_key=?",(key,)).fetchone()
            if row is not None:
                require(row["request"].encode()==canonical(request) and row["request_sha256"]==sha(canonical(request)),
                    "E_EXEC_KEY_CONFLICT","execution key binds another generation")
                ticket=parse(row["ticket"].encode())
                require(ticket["request_sha256"]==row["request_sha256"],"E_EXEC_LOG","execution ticket differs")
                self.db.execute("COMMIT")
                return dict(ticket=ticket,dispatch_allowed=False,status="historical-intent",retry_allowed=False)
            eligible,reason=self._eligible(lease)
            require(eligible,"E_EXEC_INELIGIBLE",reason)
            ticket=dict(schema="hepta.wsp.execution-ticket.v1",token=uuid.uuid4().hex,request_key=key,
                request_sha256=sha(canonical(request)),owner_sha256=self.identity_sha256,
                recovery_profile_sha256=self.recovery_profile_sha256,generation=lease["generation"],
                manifest_sha256=lease["manifest_sha256"],dispatch_count_bounds=[0,1],scope="isolated-control-qualification")
            self.db.execute("INSERT INTO execution_tickets VALUES(?,?,?,?,NULL)",
                (key,ticket["request_sha256"],canonical(request).decode(),canonical(ticket).decode()))
            self.db.execute("COMMIT")
            return dict(ticket=ticket,dispatch_allowed=True,status="new-intent",retry_allowed=False)
        except BaseException:self._abort();raise

    def finish_execution(self,ticket,result_sha256):
        self._guard();require(digest(result_sha256),"E_EXEC_RESULT","bounded result identity required")
        require(type(ticket) is dict and named(ticket.get("request_key")),"E_EXEC_TICKET","complete execution ticket required")
        self._begin()
        try:
            row=self.db.execute("SELECT * FROM execution_tickets WHERE request_key=?",(ticket["request_key"],)).fetchone()
            require(row is not None and row["ticket"].encode()==canonical(ticket),"E_EXEC_TICKET","ticket does not belong to this owner")
            request=parse(row["request"].encode())
            require(sha(canonical(request))==row["request_sha256"]==ticket["request_sha256"]
                and ticket["owner_sha256"]==self.identity_sha256
                and ticket["recovery_profile_sha256"]==self.recovery_profile_sha256,
                "E_EXEC_LOG","execution request or owner identity differs")
            try:eligible,reason=self._eligible(request["lease"])
            except Rejected:eligible,reason=False,"reader-or-authority-invalid"
            if row["completion"] is None:
                completion=dict(schema="hepta.wsp.execution-completion.v1",ticket_sha256=sha(canonical(ticket)),
                    result_sha256=result_sha256,eligible_at_completion=eligible,reason=reason,
                    scope="isolated-control-qualification",native_calls_performed_by_owner=0)
                self.db.execute("UPDATE execution_tickets SET completion=? WHERE request_key=?",
                    (canonical(completion).decode(),ticket["request_key"]))
            else:
                completion=parse(row["completion"].encode())
                require(completion["ticket_sha256"]==sha(canonical(ticket))
                    and completion["result_sha256"]==result_sha256 and type(completion["eligible_at_completion"]) is bool,
                    "E_EXEC_RESULT_CONFLICT","completed result identity differs")
            self.db.execute("COMMIT")
            return dict(record=completion,deliverable_now=bool(eligible and completion["eligible_at_completion"]),
                current_reason=reason,historical_record=True)
        except BaseException:self._abort();raise
