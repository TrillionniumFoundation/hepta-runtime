"""Host effects around the HIA controller. No default scientific verifier.

HIA owns phase/order/digest equality. The owner of actual retained execution
evidence must implement EvidenceOwner.verify; this module cannot turn user-filled
metrics into a PASS. This is an in-process offline controller, not a durable or
production transaction service.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
import json
import contract as c
from api import ZERO, Event, canonical, digest, sha, state_view
from fit53_adapter import Snapshot, EditPlan, materialize_retained, restored_parent

@dataclass(frozen=True)
class RetainedBundle:
    manifest: bytes
    members: dict

    def check(self):
        record=json.loads(self.manifest)
        if record["schema"]!="wsp-retained-evidence-manifest-v1":
            raise ValueError("retained evidence schema differs")
        if set(record["files"])!=set(self.members) or len(self.members)>64:
            raise ValueError("evidence member set differs")
        for name,item in record["files"].items():
            raw=self.members[name]
            if not isinstance(raw,bytes) or len(raw)>16*1024*1024:
                raise ValueError("bounded immutable evidence bytes required")
            if len(raw)!=item["bytes"] or sha(raw)!=item["sha256"]:
                raise ValueError("retained evidence member changed")
        return record

class EvidenceOwner(ABC):
    """Trusted registered verifier implementation, independently source-bound.

    verify must authenticate the retained execution and evaluate the frozen
    recipe over its full required support, or return FAIL/ERROR. Its returned
    JSON must contain the exact request, manifest identity, execution receipt
    identity, verdict and scope. A hash is not a signature. An arbitrary Python
    caller can implement a lying owner; the API is not an authority sandbox.
    """
    @abstractmethod
    def verify(self, request, bundle):
        raise NotImplementedError("no scientific evidence owner is installed")

class OfflineTransaction:
    def __init__(self,kernel,patch_backend,evidence_owner,parent,context,read_parent,artifact_store):
        if not isinstance(evidence_owner,EvidenceOwner):
            raise TypeError("explicit registered EvidenceOwner required")
        fresh=Snapshot.read(parent.artifact,parent.container)
        if fresh!=parent:
            raise ValueError("parent Snapshot was not schema/readback validated")
        required=set(c.BINDINGS)-{
            "parent_artifact","parent_canonical","parent_payload",
            "candidate_artifact","candidate_canonical","candidate_payload",
            "plan","forward_patch","inverse_patch"}
        if set(context)!=required:
            raise ValueError("exact pre-inspection context required")
        for value in context.values():digest(value)
        self.bindings={key:ZERO for key in c.BINDINGS}
        self.bindings.update(context)
        self.bindings.update(zip(
            ("parent_artifact","parent_canonical","parent_payload"),parent.triplet))
        self.kernel,self.patch_backend,self.owner=kernel,patch_backend,evidence_owner
        self.parent,self.read_parent=parent,read_parent
        self.artifact_store=artifact_store
        self.state=bytes(c.STATE_BYTES)
        self.plan_record=None
        self.staged=None
        self.edited_payload=None
        self.accepted_snapshot=None
        self.receipts={}
        self.history=[]
        self.host_quarantined=False

    @property
    def status(self):
        return dict(state_view(self.state),host_quarantined=self.host_quarantined,
                    production_adoption=False,durable_commit=False)

    def _request(self,op,outcome,gate,observed,bindings):
        view=state_view(self.state)
        return {
            "schema":"wsp-offline-transition-request-v1",
            "scope":"offline_frozen_finite_evidence_only",
            "op":op.name,"expected_phase":view["phase"].name,
            "expected_sequence":view["sequence"],
            "prior_state_sha256":view["state_sha256"],
            "previous_receipt":view["last_receipt"],
            "bindings":dict(bindings),"outcome":outcome.name,"gate":gate,
            "observed_artifact_canonical_payload":list(observed),
        }

    def _step(self,op,outcome=c.Outcome.NONE,gate=0,observed=(ZERO,ZERO,ZERO),
              details=None,bindings=None,owned_receipt=None):
        if self.host_quarantined:
            raise RuntimeError("host authority quarantined; no further automatic effects")
        bindings=dict(self.bindings if bindings is None else bindings)
        request=self._request(op,outcome,gate,observed,bindings)
        if op==c.Op.VERIFY_GATE:
            if owned_receipt is None:
                raise ValueError("verification requires externally owned evidence")
            raw=owned_receipt
            if json.loads(raw)["request"]!=request:
                raise ValueError("owned proof receipt request differs")
        else:
            if owned_receipt is not None:
                raise ValueError("scientific receipt cannot replace a control event")
            raw=canonical({"schema":"wsp-offline-control-receipt-v1",
                "request":request,"details":details or {},
                "authority":"this bound host control implementation",
                "scientific_verification_claim":False})
        identity=sha(raw)
        self.receipts[identity]=raw
        view=state_view(self.state)
        event=Event(op,view["phase"],view["sequence"],outcome,gate,bindings,
                    view["last_receipt"],identity,observed)
        self.history.append({"intent":request,"receipt_sha256":identity,
                             "transition_returned":False})
        try:
            updated=self.kernel.transition(self.state,event)
        except BaseException:
            self.host_quarantined=True
            raise
        self.state=updated
        self.bindings=bindings
        self.history[-1]["transition_returned"]=True
        self.history[-1]["returned_state_sha256"]=sha(updated)

    def inspect(self):
        fresh=Snapshot.read(self.read_parent(),self.parent.container)
        if fresh!=self.parent:
            raise ValueError("fresh parent readback differs before inspection")
        saved=self.artifact_store.capture_parent(fresh.artifact)
        if saved!=fresh.artifact:
            raise ValueError("whole original artifact capture differs")
        self._step(c.Op.INSPECT,observed=fresh.triplet,
                   details={"parent_readback_exact":True,"whole_original_artifact_retained":True,
                            "retained_whole_artifact_sha256":sha(saved)})
        return self.status

    def plan(self,edit_plan):
        if not isinstance(edit_plan,EditPlan):
            raise TypeError("schema-checked physical EditPlan required")
        target=Snapshot.read(edit_plan.target.artifact,edit_plan.target.container)
        if target!=edit_plan.target:
            raise ValueError("planned target Snapshot differs on readback")
        # Recompute the physical program from the exact predeclared support.
        from fit53_adapter import plan
        support=json.loads(edit_plan.support_document)
        checked=plan(self.parent,target,tuple(support["indices"]))
        if checked!=edit_plan or sha(edit_plan.support_document)!=self.bindings["allowed_support"]:
            raise ValueError("plan bytes or predeclared support differ")
        bindings=dict(self.bindings)
        bindings.update(zip(
            ("candidate_artifact","candidate_canonical","candidate_payload"),target.triplet))
        bindings.update(plan=edit_plan.identity,forward_patch=sha(edit_plan.forward),
                        inverse_patch=sha(edit_plan.inverse))
        self._step(c.Op.PLAN,bindings=bindings,
                   details={"plan_document_sha256":edit_plan.identity,
                            "no_global_optimality_claim":True})
        self.plan_record=edit_plan
        return self.status

    def edit(self):
        if self.plan_record is None:
            raise ValueError("no admitted plan")
        self._step(c.Op.BEGIN_EDIT,details={
            "native_patch_image_sha256":self.patch_backend.image_sha256,
            "native_patch_build_sha256":self.patch_backend.receipt_sha256})
        try:
            raw=self.patch_backend.apply(self.parent.payload,self.plan_record.forward)
            self.edited_payload=raw
            self.staged=materialize_retained(self.parent,self.plan_record,raw)
            stored=self.artifact_store.stage_candidate(self.staged.artifact)
            if stored!=self.staged.artifact:
                raise ValueError("whole staged artifact readback differs")
            self._step(c.Op.EDIT_RESULT,c.Outcome.PASS,observed=self.staged.triplet,
                details={"actual_payload_sha256":sha(raw),
                         "native_patch_call":self.patch_backend.attempted_calls,
                         "target_container_is_retained":True,
                         "whole_candidate_host_write_readback_sha256":sha(stored)})
        except Exception as error:
            if self.host_quarantined:
                raise
            details={"error_type":type(error).__name__,"error":str(error)[:2048],
                     "native_patch_attempts":self.patch_backend.attempted_calls}
            if self.edited_payload is None:
                self._step(c.Op.QUARANTINE,c.Outcome.ERROR,details=details)
            else:
                self._step(c.Op.ABORT,c.Outcome.ERROR,details=details)
                self.rollback()
            raise
        return self.status

    def verify(self,bundles):
        self._step(c.Op.BEGIN_VERIFY,details={"required_order":[1,2,4]})
        try:
            for gate in (1,2,4):
                bundle=bundles[gate]
                manifest=bundle.check()
                # A verifier must select its own outcome. It receives a neutral
                # context and returns a receipt with one of PASS/FAIL/ERROR.
                context=self._request(c.Op.VERIFY_GATE,c.Outcome.NONE,gate,
                                      (ZERO,ZERO,ZERO),self.bindings)
                raw=self.owner.verify(context,bundle)
                record=json.loads(raw)
                outcome=c.Outcome[record["request"]["outcome"]]
                if outcome not in (c.Outcome.PASS,c.Outcome.FAIL,c.Outcome.ERROR):
                    raise ValueError("owner returned an invalid verdict")
                observed=self.staged.triplet if outcome==c.Outcome.PASS else (ZERO,ZERO,ZERO)
                expected=self._request(c.Op.VERIFY_GATE,outcome,gate,observed,self.bindings)
                hashes={item["sha256"] for item in manifest["files"].values()}
                if (record["schema"]!="wsp-offline-owned-evidence-v1"
                        or record["request"]!=expected
                        or record["evidence_manifest_sha256"]!=sha(bundle.manifest)
                        or record["authoritative_execution_receipt_sha256"] not in hashes
                        or record["verification_mode"]!="retained_verified_execution"
                        or record["owner_context"]!=self.bindings["owner_context"]
                        or record["verifier_manifest"]!=self.bindings["verifier_manifest"]):
                    raise ValueError("owned execution evidence is not bound to this transaction")
                self._step(c.Op.VERIFY_GATE,outcome,gate,observed,owned_receipt=raw)
                if outcome!=c.Outcome.PASS:
                    return self.rollback()
        except Exception as error:
            if self.host_quarantined:
                raise
            if state_view(self.state)["phase"]==c.Phase.VERIFYING:
                self._step(c.Op.ABORT,c.Outcome.ERROR,gate=gate,details={
                    "error_type":type(error).__name__,"error":str(error)[:2048]})
                self.rollback()
            raise
        return self.status

    def accept_local(self):
        if self.staged is None:
            raise ValueError("no materialized candidate")
        self._step(c.Op.ACCEPT_LOCAL,c.Outcome.PASS,observed=self.staged.triplet,
                   details={"handle_scope":"isolated in-memory retained artifact",
                            "no_live_pointer":True})
        self.accepted_snapshot=self.staged
        return self.accepted_snapshot

    def rollback(self):
        self._step(c.Op.BEGIN_ROLLBACK,details={"inverse_patch_sha256":self.bindings["inverse_patch"]})
        try:
            if self.edited_payload is None:
                raise RuntimeError("no observed edited bytes; restoration cannot be asserted")
            returned=self.patch_backend.apply(self.edited_payload,self.plan_record.inverse)
            restored=restored_parent(self.parent,returned,self.read_parent())
            whole=self.artifact_store.restore_whole_parent()
            disk_parent=Snapshot.read(whole,self.parent.container)
            if disk_parent!=restored:
                raise ValueError("host whole-artifact restoration differs from native parameter view")
            self._step(c.Op.ROLLBACK_RESULT,c.Outcome.PASS,observed=restored.triplet,
                details={"all_196_native_words_restored":True,"whole_canonical_parent_restored":True,
                         "original_container_fresh_readback_exact":True,
                         "recompression_not_used":True,
                         "whole_artifact_restored_by_host_io":True,
                         "restored_whole_artifact_sha256":sha(whole),
                         "native_patch_call":self.patch_backend.attempted_calls})
            self.accepted_snapshot=None
            return self.status
        except Exception as error:
            self.accepted_snapshot=None
            if self.host_quarantined:
                raise
            self._step(c.Op.ROLLBACK_RESULT,c.Outcome.ERROR,details={
                "error_type":type(error).__name__,"error":str(error)[:2048]})
            return self.status

    def cancel(self):
        self._step(c.Op.CANCEL,details={"no_native_edit_started":True})
        return self.status
