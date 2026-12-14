"""Concrete verifier for Q26/WSP32 and the retrospective B35 replay recipe.

The native kernel enforces transitions and opaque binding equality. This owner
authenticates retained evidence and supplies its scoped interpretation. No
arbitrary metric fields, caller-selected PASS, or new model evaluation exists.
"""
from fractions import Fraction as F
import struct
import contract as c
from api import ZERO, canonical, sha, state_view
from controller import EvidenceOwner, RetainedBundle
from fit53_adapter import Snapshot, plan, rebuild
from fixture_io import load_json, need

def checkpoint_facts(parent, target, support):
    p = plan(parent, target, tuple(support))
    old_bits = struct.unpack("<196Q", parent.payload)
    new_bits = struct.unpack("<196Q", target.payload)
    old = struct.unpack("<196d", parent.payload)
    new = struct.unpack("<196d", target.payload)
    changed = [i for i, (x, y) in enumerate(zip(old_bits, new_bits, strict=True)) if x != y]
    delta = [F(y) - F(x) for x, y in zip(old, new, strict=True)]
    return p, {"parent_triplet": list(parent.triplet), "candidate_triplet": list(target.triplet),
        "head_words": 196, "head_bytes": 1568, "changed_indices": changed,
        "changed_words": len(changed), "allowed_indices": list(support),
        "outside_support_unchanged": all(old_bits[i] == new_bits[i] for i in range(196) if i not in support),
        "whole_model_reconstruction_exact": rebuild(parent.canonical, target.payload) == target.canonical,
        "actual_delta_squared_exact": str(sum((x*x for x in delta), F())),
        "actual_delta_linf_exact": str(max(map(abs, delta))),
        "delta_definition": "Fraction(new stored binary64)-Fraction(old stored binary64)",
        "support_sha256": sha(p.support_document), "plan_sha256": p.identity,
        "forward_patch_sha256": sha(p.forward), "inverse_patch_sha256": sha(p.inverse)}

def make_manifest(members, gate):
    return canonical({"schema": "wsp-retained-evidence-manifest-v1", "gate": gate,
        "files": {n: {"bytes": len(b), "sha256": sha(b)} for n, b in sorted(members.items())}})

def make_bundles(authority, goal_raw, binding_raw):
    members = dict(authority.base_bundle_members(), GOAL_RECIPE=goal_raw, INPUT_BINDING=binding_raw)
    return {g: RetainedBundle(make_manifest(members, g), dict(members)) for g in (1, 2, 4)}

def owner_context_document(kind, qualification_protocol_sha256, owner_source_sha256, goal_sha256, authority):
    return {"schema": "wsp-source-registered-retained-owner-v2", "kind": kind,
        "qualification_protocol_sha256": qualification_protocol_sha256,
        "owner_source_sha256": owner_source_sha256, "goal_recipe_sha256": goal_sha256,
        "authority_protocol_sha256": sha(authority.protocol_raw),
        "execution_archive_sha256": sha(authority.archive_raw),
        "source_bundle_sha256": sha(authority.source_raw),
        "trust": "root-pinned historical executor, exact retained whole evidence and source; hashes are not signatures",
        "new_full_forward_or_per_state_DP_recomputed": False,
        "old_H_failure_preserved": True, "production_adoption": False}

class ScopedRetainedOwner(EvidenceOwner):
    def __init__(self, authority, fixture, goal_raw, binding_raw, context, expected_manifests):
        self.authority = authority
        self.fixture = fixture
        self.goal_raw = goal_raw
        self.goal = load_json(goal_raw)
        self.binding_raw = binding_raw
        self.context = dict(context)
        self.expected_manifests = dict(expected_manifests)
        self.transaction = None
        self.verdicts = []
        need(self.goal["kind"] == authority.kind == fixture["kind"], "goal/fixture/authority mismatch")
        need(self.goal["authority_protocol_sha256"] == sha(authority.protocol_raw), "goal protocol lineage")
        need(self.goal["world_identity"] == authority.worlds, "frozen full world/law support")
        need(self.goal["source_snapshot_sha256"] == authority.pins["snapshot_archive_sha256"], "goal snapshot lineage")
        need(self.goal["production_adoption"] is False, "offline scope only")

    def bind(self, tx):
        need(self.transaction is None, "owner may bind once")
        need(all(tx.bindings[k] == v for k, v in self.context.items()), "registered owner context differs")
        self.transaction = tx

    def _current_artifact(self):
        tx = self.transaction
        need(tx is not None and tx.staged is not None and tx.plan_record is not None, "actual native edit absent")
        need(tx.edited_payload == tx.staged.payload, "actual native output not the staged parameter view")
        need(list(tx.parent.triplet) == self.fixture["facts"]["parent_triplet"], "wrong actual parent")
        need(list(tx.staged.triplet) == self.fixture["facts"]["candidate_triplet"], "wrong actual candidate")
        p, facts = checkpoint_facts(tx.parent, tx.staged, self.fixture["facts"]["allowed_indices"])
        need(facts == self.fixture["facts"] and p == tx.plan_record, "actual full support/program facts differ")
        disk = tx.artifact_store._read("candidate_staged.bin", tx.staged.triplet[0])
        original = tx.artifact_store._read("parent_original.bin", tx.parent.triplet[0])
        need(disk == tx.staged.artifact and original == tx.parent.artifact, "whole artifact storage/readback differs")
        need(rebuild(tx.parent.canonical, tx.edited_payload) == tx.staged.canonical, "full model canonical mismatch")
        return facts

    def verify(self, request, bundle):
        tx = self.transaction
        need(tx is not None and not tx.host_quarantined, "unbound/quarantined owner")
        gate = request["gate"]
        need(gate in (1, 2, 4), "unregistered gate")
        view = state_view(tx.state)
        neutral = tx._request(c.Op.VERIFY_GATE, c.Outcome.NONE, gate, (ZERO, ZERO, ZERO), tx.bindings)
        need(request == neutral and view["phase"] == c.Phase.VERIFYING, "stale or altered evidence request")
        need(view["passed_gate_mask"] == {1: 0, 2: 1, 4: 3}[gate], "gate order")
        need(all(tx.bindings[k] == v for k, v in self.context.items()), "immutable registered context changed")
        need(sha(bundle.manifest) == self.expected_manifests[str(gate)], "unregistered evidence manifest")
        bundle.check()
        expected_members = self.authority.base_bundle_members()
        expected_members.update(GOAL_RECIPE=self.goal_raw, INPUT_BINDING=self.binding_raw)
        need(bundle.members == expected_members, "retained whole evidence bytes differ")
        facts = self._current_artifact()
        verdict = c.Outcome.PASS
        details = {"whole_artifact_and_native_output_readback": True,
            "scientific_truth_mode": "trusted original execution, whole retained evidence/source bound",
            "new_model_or_solver_or_DP_calls": 0, "goal_kind": self.goal["kind"], "gate": gate}
        if gate == 2:
            need(self.authority.measurement_complete is True, "full execution evidence incomplete")
            details.update(original_complete_predict_states=1004,
                           current_snapshot_H_identity_bound=True,
                           same_numerical_profile_as_original_execution_required_for_scientific_claim=True,
                           verification_host_need_not_reproduce_Numpy_profile_because_no_predict_is_called=True)
        if gate == 4:
            value_pass = self.authority.finite_value_pass()
            norm_pass, box_pass = True, True
            if self.authority.kind == "Q26":
                norm_pass = F(facts["actual_delta_squared_exact"]) <= F(self.goal["frobenius_cap"]) ** 2
                box_pass = F(facts["actual_delta_linf_exact"]) <= F(self.goal["search_box"])
                need(self.goal["frobenius_cap"] == self.authority.protocol["frobenius_cap"] and
                     self.goal["search_box"] == self.authority.protocol["search_box"], "inherited Q26 norm/box recipe")
            else:
                need(self.goal["retrospective_policy_for_known_measurement"] is True,
                     "B35 replay must disclose retrospective policy")
                need(self.goal["metric"] == "all states, both normalized point laws: V(candidate)-V(A)>=0",
                     "B35 policy differs")
            verdict = c.Outcome.PASS if value_pass and norm_pass and box_pass else c.Outcome.FAIL
            details.update(finite_value_pass=value_pass, actual_norm_pass=norm_pass, actual_box_pass=box_pass,
                fixed_world_law_rows=self.authority.objective_rows,
                original_measurement_status_unchanged=self.authority.results["status"],
                general_NDU_or_new_holdout_or_optimality_claim=False)
        owned_request = dict(request)
        owned_request["outcome"] = verdict.name
        owned_request["observed_artifact_canonical_payload"] = list(tx.staged.triplet) if verdict == c.Outcome.PASS else [ZERO]*3
        receipt = canonical({"schema": "wsp-offline-owned-evidence-v1", "request": owned_request,
            "evidence_manifest_sha256": sha(bundle.manifest),
            "authoritative_execution_receipt_sha256": sha(self.authority.receipt_raw),
            "verification_mode": "retained_verified_execution",
            "owner_context": tx.bindings["owner_context"], "verifier_manifest": tx.bindings["verifier_manifest"],
            "details": details})
        self.verdicts.append({"gate": gate, "verdict": verdict.name, "receipt_sha256": sha(receipt)})
        return receipt
