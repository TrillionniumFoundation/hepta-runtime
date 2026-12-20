"""Executable F64 transaction core; immutable plans for the existing owner.

This module deliberately performs no file publication and exposes no MCP tool.
The existing authenticated owner must hold its generation/effect fence while it
compares State and atomically publishes CommitPlan. Header equality alone is
not caller authentication. The old F32 owner is not silently reconfigured.

Both forward and inverse plans consume actual native output bytes and retain
the already frozen gzip artifacts verbatim. No JSON/gzip recompression occurs.
"""
from dataclasses import dataclass
from f64_codec import (need, digest, commitment, read_model, check_only_Q_changed,
                       word_bytes, patch_header, pack_patch, canonical)
from exact_f64_budget import check_Q_step
from f64_layout import HEAD_BYTES, Q_WORDS

@dataclass(frozen=True)
class OwnerState:
    owner_sha256: str
    generation: int
    checkpoint_gzip_sha256: str
    head_sha256: str

@dataclass(frozen=True)
class FrozenContract:
    protocol_sha256: str
    problem_sha256: str
    request_sha256: str
    kernel_sha256: str
    profile_sha256: str
    original_R3_gzip_sha256: str
    positive_candidate_gzip_sha256: str
    squared_Q_step_numerator: int
    squared_Q_step_denominator: int
    direction: int

@dataclass(frozen=True)
class PreparedEdit:
    state: OwnerState
    contract: FrozenContract
    snapshot: bytes
    request: bytes
    trusted_expected_header: bytes
    expected_target_head: bytes
    source_gzip: bytes
    target_gzip: bytes
    original_R3_gzip: bytes
    exact_budget_json: bytes

@dataclass(frozen=True)
class LoadedKernelIdentity:
    kernel_sha256: str
    profile_sha256: str
    abi: str

@dataclass(frozen=True)
class CommitPlan:
    expected_state: OwnerState
    next_state: OwnerState
    exact_target_gzip: bytes
    exact_target_head: bytes
    retained_original_R3_gzip: bytes
    retained_prior_gzip: bytes
    receipt_json: bytes
    production_eligible: bool = False
    behavior_evaluated: bool = False

def prepare_edit(state, contract, *, authenticated_owner_sha256,
                 source_gzip, target_gzip, original_R3_gzip):
    need(type(state) is OwnerState and type(contract) is FrozenContract, "typed owner state and contract")
    for value in (state.owner_sha256, state.checkpoint_gzip_sha256, state.head_sha256,
                  contract.protocol_sha256, contract.problem_sha256, contract.request_sha256,
                  contract.kernel_sha256, contract.profile_sha256, contract.original_R3_gzip_sha256,
                  contract.positive_candidate_gzip_sha256, authenticated_owner_sha256):
        commitment(value)
    need(state.owner_sha256 == authenticated_owner_sha256, "authenticated owner differs")
    need(type(contract.direction) is int and contract.direction in (0, 1), "frozen direction")
    need(digest(original_R3_gzip) == contract.original_R3_gzip_sha256, "retained original R3 gzip bytes")
    expected_source = (contract.original_R3_gzip_sha256 if contract.direction == 0
                       else contract.positive_candidate_gzip_sha256)
    expected_target = (contract.positive_candidate_gzip_sha256 if contract.direction == 0
                       else contract.original_R3_gzip_sha256)
    need(state.checkpoint_gzip_sha256 == expected_source and digest(source_gzip) == expected_source,
         "source artifact/generation commitment")
    need(digest(target_gzip) == expected_target, "only the frozen target artifact")
    if contract.direction == 0:
        need(source_gzip == original_R3_gzip, "forward begins from exact retained R3")
    else:
        need(target_gzip == original_R3_gzip, "inverse returns original compressed bytes")
    source = read_model(source_gzip, expected_source)
    target = read_model(target_gzip, expected_target)
    before, after, edits = check_only_Q_changed(source, target)
    snapshot, target_head = word_bytes(before), word_bytes(after)
    need(digest(snapshot) == state.head_sha256, "state binds complete 196-word source head")
    budget = check_Q_step(before[:Q_WORDS], after[:Q_WORDS],
                          contract.squared_Q_step_numerator, contract.squared_Q_step_denominator)
    need(budget["within_budget"], "exact F64 source-to-target Q step budget")
    identities = {
        "owner": state.owner_sha256, "source_gzip": expected_source, "target_gzip": expected_target,
        "source_head": digest(snapshot), "target_head": digest(target_head),
        "problem": contract.problem_sha256, "request": contract.request_sha256,
        "protocol": contract.protocol_sha256, "original_parent_gzip": contract.original_R3_gzip_sha256,
    }
    header = patch_header(count=len(edits), generation=state.generation,
                          direction=contract.direction, identities=identities)
    return PreparedEdit(state, contract, snapshot, pack_patch(header, edits), header, target_head,
                        source_gzip, target_gzip, original_R3_gzip, canonical(budget))

def accept_native_result(prepared, *, authenticated_owner_sha256, current_state,
                         installed_identity, native_status, native_output,
                         native_request_sha256, native_snapshot_sha256,
                         native_expected_header_sha256):
    need(type(prepared) is PreparedEdit and type(current_state) is OwnerState, "typed transaction state")
    need(type(installed_identity) is LoadedKernelIdentity, "loaded immutable kernel identity")
    need(authenticated_owner_sha256 == prepared.state.owner_sha256, "same authenticated owner")
    # These comparisons must be performed under the retained owner's existing
    # generation/effect fence, together with later atomic publication.
    need(current_state == prepared.state, "source generation or artifact changed")
    need(installed_identity.abi == "hepta.weight.hia-f64-Q147-patch.v1" and
         installed_identity.kernel_sha256 == prepared.contract.kernel_sha256 and
         installed_identity.profile_sha256 == prepared.contract.profile_sha256,
         "installed typed F64 backend identity")
    need(type(native_status) is int and native_status == 0, "native patch must actually succeed")
    need(native_request_sha256 == digest(prepared.request) and
         native_snapshot_sha256 == digest(prepared.snapshot) and
         native_expected_header_sha256 == digest(prepared.trusted_expected_header),
         "native invocation belongs to this complete request/snapshot/trusted header")
    need(type(native_output) is bytes and len(native_output) == HEAD_BYTES,
         "complete native output copied from guarded native output buffer")
    need(native_output == prepared.expected_target_head, "native bytes equal the complete frozen candidate head")
    need(native_output[Q_WORDS * 8:] == prepared.snapshot[Q_WORDS * 8:],
         "native output leaves all 49 Belief words unchanged")
    next_state = OwnerState(prepared.state.owner_sha256, prepared.state.generation + 1,
                            digest(prepared.target_gzip), digest(native_output))
    receipt = {
        "schema": "hepta.weight.F64-Q147-immutable-commit-plan.v1",
        "direction": prepared.contract.direction,
        "owner_sha256": prepared.state.owner_sha256,
        "source_generation": prepared.state.generation, "target_generation": next_state.generation,
        "source_gzip_sha256": digest(prepared.source_gzip),
        "target_gzip_sha256": digest(prepared.target_gzip),
        "original_R3_gzip_sha256": digest(prepared.original_R3_gzip),
        "native_input_head_sha256": digest(prepared.snapshot),
        "native_request_sha256": digest(prepared.request),
        "native_output_head_sha256": digest(native_output),
        "kernel_sha256": installed_identity.kernel_sha256,
        "profile_sha256": installed_identity.profile_sha256,
        "request_sha256": prepared.contract.request_sha256,
        "problem_sha256": prepared.contract.problem_sha256,
        "protocol_sha256": prepared.contract.protocol_sha256,
        "exact_budget_receipt_sha256": digest(prepared.exact_budget_json),
        "raw_gzip_recompressed": False, "actual_atomic_publication_performed": False,
        "existing_owner_fence_and_atomic_publication_required": True,
        "training_or_optimizer_state_migrated": False,
        "production_eligible": False, "behavior_evaluated": False,
        "original_parent_radius4_proof_recomputed": False,
    }
    return CommitPlan(prepared.state, next_state, prepared.target_gzip, native_output,
                      prepared.original_R3_gzip, prepared.source_gzip, canonical(receipt))

def apply_owner_commit_plan(current_state, plan, *, authenticated_owner_sha256, publish_atomic):
    """The only mutation boundary: the caller supplies its existing owner API.

    publish_atomic is an operator-installed capability, never a request field.
    It must atomically compare expected_state and publish this immutable plan
    under the retained owner fence. This function does not emulate that store.
    If the capability throws or loses contact, outcome is UNKNOWN; do not repeat
    the native edit. Read the same request's owner journal before any next step.
    """
    need(type(plan) is CommitPlan and type(current_state) is OwnerState, "typed commit plan")
    need(authenticated_owner_sha256 == plan.expected_state.owner_sha256, "owner of commit plan")
    need(current_state == plan.expected_state, "stale generation before owner publication")
    need(callable(publish_atomic), "existing atomic owner publisher capability")
    return publish_atomic(expected_state=plan.expected_state, next_state=plan.next_state,
                          artifact_bytes=plan.exact_target_gzip, head_bytes=plan.exact_target_head,
                          original_parent_bytes=plan.retained_original_R3_gzip,
                          prior_artifact_bytes=plan.retained_prior_gzip,
                          receipt_bytes=plan.receipt_json)
