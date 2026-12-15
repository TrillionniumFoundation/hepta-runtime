# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Source-bound retained execution owner for one already accepted actual axis candidate."""
import struct
from fractions import Fraction as F
import contract as c
from api import ZERO, canonical, sha, state_view
from controller import EvidenceOwner, RetainedBundle
from fit53_adapter import plan, rebuild
from axis1_io import need, identity, parse, write_new
from axis1_forward_audit import audit
from axis1_objective import assess

def facts(parent, candidate, authority):
    support = (97,)
    program = plan(parent,candidate,support)
    old = struct.unpack("<196Q",parent.payload)
    new = struct.unpack("<196Q",candidate.payload)
    changed = [i for i in range(196) if old[i] != new[i]]
    need(changed == [97] and f"{new[97]:016x}" == "bf8480383956717e",
         "exact fixed actual READ-bias word, no neighboring or rounded substitute")
    delta = F(struct.unpack_from("<d",candidate.payload,97*8)[0]) - F(struct.unpack_from("<d",parent.payload,97*8)[0])
    expected = authority.result["checkpoint_identities"]["1"]
    need(str(delta) == expected["actual_delta_exact"] ==
         "-96541551871737311/9223372036854775808"
         and expected["axis_action"] == 2 and expected["all_other_content_unchanged"] is True
         and abs(delta) <= F(1,16), "original stored single-word delta and radius")
    point = authority.pool[1]
    need(point["proposed_word_hex"] == f"{new[97]:016x}"
         and point["original_word_hex"] == f"{old[97]:016x}"
         and point["bias_word_tuple_hex"] == [f"{new[i]:016x}" for i in (48,97,146)]
         and point["actual_delta_exact"] == str(delta),
         "same already selected original axis endpoint, not PG3 ordinal")
    b = authority.binding
    need(identity(parent.artifact) == b["parent"]["gzip"]
         and identity(parent.canonical) == b["parent"]["canonical"]
         and identity(parent.payload) == b["parent"]["payload"]
         and identity(candidate.artifact) == b["candidate"]["gzip"]
         and identity(candidate.canonical) == b["candidate"]["canonical"],
         "fixed full parent and candidate containers/canonical")
    need(rebuild(parent.canonical,candidate.payload) == candidate.canonical,
         "only the physical READ-bias word changes in entire model")
    return program, {"parent_triplet":list(parent.triplet),"candidate_triplet":list(candidate.triplet),
        "changed_indices":changed,"changed_words":1,"head_words":196,
        "all_49_Belief_words_unchanged":old[147:] == new[147:],
        "all_other_195_head_words_unchanged":all(old[i] == new[i] for i in range(196) if i != 97),
        "whole_nonhead_canonical_content_unchanged":True,"actual_delta_exact":str(delta),
        "forward_patch_sha256":sha(program.forward),"inverse_patch_sha256":sha(program.inverse),
        "patch_bytes_each":24,"plan_sha256":program.identity,
        "support_sha256":sha(program.support_document)}

def bundles(members):
    return {gate:RetainedBundle(canonical({"schema":"wsp-retained-evidence-manifest-v1",
             "gate":gate, "files":{k:identity(v) for k,v in sorted(members.items())}}), dict(members))
            for gate in (1,2,4)}

class Axis1Owner(EvidenceOwner):
    def __init__(self, authority, expected_facts, context, bundle_set, members, output):
        self.authority = authority
        self.expected_facts = expected_facts
        self.context = dict(context)
        self.expected_manifests = {g:sha(b.manifest) for g,b in bundle_set.items()}
        self.members = members
        self.output = output
        self.tx = None
        self.verdicts = []
        self.objective = None
        self.forward_report = None

    def bind(self, tx):
        need(self.tx is None and all(tx.bindings[k] == v for k,v in self.context.items()), "owner binds once")
        self.tx = tx

    def artifact(self):
        tx = self.tx
        need(tx is not None and not tx.host_quarantined and tx.staged is not None,
             "actual isolated native materialization required")
        need(tx.edited_payload == tx.staged.payload, "actual patch output equals retained candidate head")
        program, current = facts(tx.parent, tx.staged, self.authority)
        need(current == self.expected_facts and program == tx.plan_record, "native physical program and full identities")
        need(tx.artifact_store._read("candidate_staged.bin", tx.staged.triplet[0]) == tx.staged.artifact
             and tx.artifact_store._read("parent_original.bin", tx.parent.triplet[0]) == tx.parent.artifact,
             "whole original and candidate readback")
        return current

    def verify(self, request, bundle):
        tx = self.tx
        need(tx is not None and not tx.host_quarantined, "active owned transaction")
        gate = request["gate"]
        need(gate in (1,2,4), "one of the three frozen gates")
        view = state_view(tx.state)
        need(view["phase"] == c.Phase.VERIFYING
             and view["passed_gate_mask"] == {1:0,2:1,4:3}[gate],
             "HIA enforces exact artifact/forward/objective order")
        need(request == tx._request(c.Op.VERIFY_GATE,c.Outcome.NONE,gate,(ZERO,ZERO,ZERO),tx.bindings)
             and all(tx.bindings[k] == value for k,value in self.context.items()),
             "no changed owner/context/candidate request")
        need(sha(bundle.manifest) == self.expected_manifests[gate]
             and bundle.members == self.members, "exact whole retained evidence bundle")
        bundle.check()
        current = self.artifact()
        outcome = c.Outcome.PASS
        details = {"gate":gate, "actual_native_payload_and_whole_container_readback":True,
                   "new_model_or_graph_DP_or_training_or_solver_calls":0,
                   "original_scientific_executor_trusted":True,
                   "context_scope":"isolated retrospective axis proposal1 integration; original five gates unchanged"}
        if gate == 2:
            self.forward_report = audit(self.authority)
            write_new(self.output/"FORWARD_EVIDENCE_AUDIT.json", canonical(self.forward_report))
            write_new(self.output/"private"/"ORIGINAL_ROLE_READS.json", canonical(self.authority.role_reads))
            details.update({"complete_retained_support_states":15066,
                "old_actual_predict_calls":45198, "new_predict_calls":0,
                "audit_sha256":sha(canonical(self.forward_report)),
                "original_role_reads_sha256":sha(canonical(self.authority.role_reads)),
                "original_numeric_profile_bound":True,
                "no_claim_current_verification_host_reexecutes_original_BLAS":True})
        if gate == 4:
            need(self.authority.measurement_complete and self.forward_report is not None,
                 "objective never substitutes for whole authentic forward evidence")
            self.objective = assess(self.authority.result, self.authority.root_risk, self.authority.counts,
                                    self.authority.measurement_complete)
            write_new(self.output/"FROZEN_OBJECTIVE_RECOMPUTATION.json", canonical(self.objective))
            outcome = c.Outcome.PASS if all(self.objective["gates"].values()) else c.Outcome.FAIL
            details.update({"recomputed_frozen_gates":self.objective["gates"],
                "failed_CVaR_groups":self.objective["failed_CVaR_groups"],
                "objective_recomputation_sha256":sha(canonical(self.objective)),
                "mixture_order":"16 complete roots mixed equally, then exact lower1/20 CVaR",
                "no_new_distribution_DP":True,
                "not_a_new_holdout_or_real_market_claim":True})
        owned = dict(request)
        owned["outcome"] = outcome.name
        owned["observed_artifact_canonical_payload"] = list(tx.staged.triplet) if outcome == c.Outcome.PASS else [ZERO]*3
        receipt = canonical({"schema":"wsp-offline-owned-evidence-v1", "request":owned,
            "evidence_manifest_sha256":sha(bundle.manifest),
            "authoritative_execution_receipt_sha256":sha(self.members["H_STATUS"]),
            "verification_mode":"retained_verified_execution",
            "owner_context":tx.bindings["owner_context"], "verifier_manifest":tx.bindings["verifier_manifest"],
            "details":details})
        self.verdicts.append({"gate":gate, "verdict":outcome.name, "receipt_sha256":sha(receipt)})
        return receipt
