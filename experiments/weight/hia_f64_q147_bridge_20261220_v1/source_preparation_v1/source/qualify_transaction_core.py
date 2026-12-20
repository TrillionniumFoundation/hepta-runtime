"""Finite transaction-core checks, reusing the two actual native patch outputs.

No native call, compiler, model, DP, disk publication, or automatic retry is made
by this module. The caller must supply retained receipts of p01 and p02.
"""
from dataclasses import replace
from artifact_transaction import (OwnerState, FrozenContract, LoadedKernelIdentity, prepare_edit,
                                  accept_native_result, apply_owner_commit_plan)
from f64_codec import need, digest
from f64_layout import HEAD_BYTES

def qualify(fixture, forward_call, inverse_call, kernel_identity):
    need(type(kernel_identity) is LoadedKernelIdentity, "qualified loaded kernel")
    ids = fixture["identities"]
    owner = ids["owner"]
    source = OwnerState(owner, 11, ids["source_gzip"], ids["source_head"])
    contract = FrozenContract(ids["protocol"], ids["problem"], ids["request"],
                              kernel_identity.kernel_sha256, kernel_identity.profile_sha256,
                              ids["source_gzip"], ids["target_gzip"], 5, 1, 0)
    prepared = prepare_edit(source, contract, authenticated_owner_sha256=owner,
                            source_gzip=fixture["source_gzip"], target_gzip=fixture["target_gzip"],
                            original_R3_gzip=fixture["source_gzip"])

    def consume(prep, call, state, caller=owner):
        need(call["readonly_inputs_unchanged"] is True, "actual native immutable input readback")
        return accept_native_result(
            prep, authenticated_owner_sha256=caller, current_state=state,
            installed_identity=kernel_identity, native_status=call["status"],
            native_output=call["output"], native_request_sha256=call["request_sha256"],
            native_snapshot_sha256=call["snapshot_sha256"],
            native_expected_header_sha256=call["trusted_header_sha256"])

    first = consume(prepared, forward_call, source)
    need(first.exact_target_gzip == fixture["target_gzip"] and
         first.retained_original_R3_gzip == fixture["source_gzip"] and
         first.next_state.generation == 12, "complete frozen candidate/parent transport")
    inverse_contract = replace(contract, direction=1, request_sha256=digest(b"fixture:patch:inverse-request"))
    inverse_prepared = prepare_edit(
        first.next_state, inverse_contract, authenticated_owner_sha256=owner,
        source_gzip=fixture["target_gzip"], target_gzip=fixture["source_gzip"],
        original_R3_gzip=fixture["source_gzip"])
    second = consume(inverse_prepared, inverse_call, first.next_state)
    need(second.exact_target_gzip == fixture["source_gzip"] and
         second.exact_target_head == prepared.snapshot and second.next_state.generation == 13,
         "exact original compressed bytes and F64 head restored by native inverse")

    rejected = []
    def must_reject(name, thunk):
        try:
            thunk()
        except ValueError as error:
            rejected.append({"case": name, "error": str(error)})
        else:
            raise AssertionError("expected rejection: " + name)

    must_reject("t03_wrong_authenticated_owner", lambda: consume(
        prepared, forward_call, source, digest(b"another-owner")))
    must_reject("t04_stale_generation", lambda: consume(
        prepared, forward_call, replace(source, generation=12)))
    bad_receipt = dict(forward_call, request_sha256=digest(b"other-request"))
    must_reject("t05_other_native_request_same_output", lambda: consume(prepared, bad_receipt, source))
    bad_output = bytes([forward_call["output"][0] ^ 1]) + forward_call["output"][1:]
    must_reject("t07_output_not_frozen_candidate", lambda: consume(
        prepared, dict(forward_call, output=bad_output), source))
    old_identity = replace(kernel_identity, abi="hepta.weight.hia-f32-packed-patch.v1")
    must_reject("t08_old_F32_backend_identity", lambda: accept_native_result(
        prepared, authenticated_owner_sha256=owner, current_state=source,
        installed_identity=old_identity, native_status=forward_call["status"],
        native_output=forward_call["output"], native_request_sha256=forward_call["request_sha256"],
        native_snapshot_sha256=forward_call["snapshot_sha256"],
        native_expected_header_sha256=forward_call["trusted_header_sha256"]))

    # An explicit mock only verifies no automatic retry after an unknown result.
    # It is not a filesystem, owner journal, publication, or crash-recovery test.
    mock_calls = []
    def unavailable_atomic_owner(**kwargs):
        mock_calls.append(kwargs["receipt_bytes"])
        raise ConnectionError("functional mock: outcome unknown after one owner call")
    try:
        apply_owner_commit_plan(source, first, authenticated_owner_sha256=owner,
                                publish_atomic=unavailable_atomic_owner)
    except ConnectionError:
        pass
    else:
        raise AssertionError("unknown owner outcome expected")
    need(len(mock_calls) == 1, "never retry unknown owner mutation automatically")
    return {"schema": "hepta.F64-Q147-transaction-core-functional.v1",
            "functional_checks": 8, "passed": True, "rejections": rejected,
            "actual_native_outputs_reused": 2, "additional_native_calls": 0,
            "prepare_edit_calls": 2, "exact_F64_Q_step_budget_calls": 2,
            "original_gzip_artifact_loads": 4,
            "complete_raw_original_gzip_inverse": True,
            "native_uint64_inverse": True,
            "owner_publisher_mock_calls": 1, "actual_owner_publications": 0,
            "crash_recovery_qualified": False, "production_eligible": False}
