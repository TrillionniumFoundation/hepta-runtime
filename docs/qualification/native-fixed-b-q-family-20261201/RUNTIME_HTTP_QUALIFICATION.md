# Native fixed-B diagnostic: Runtime and authenticated HTTP qualification

The Runtime now exposes the bound-model fixed-B diagnostic as a certificate-producing
operation. Its output can guide an agent's search: it bounds every finite Q-only policy
on the frozen graph, separates the root target from an all-state floor, and prepares
audited Q/B component copies without accepting or publishing them.

The actual 455-state certificate has root upper value equal to KEEP, with four
all-state floor violations. These statements remain unchanged by the transport work.
They neither establish attainability by a shared Q head nor rule out a joint Belief
or representation repair. No candidate was accepted and no new generalization gain
was measured.

## Verification and failures

The complete 47-check Runtime contract passed through an explicit 17-check inherited
prefix and a 30-check continuation. The original mapping failure remains a failed
receipt. Only three generated ledger fields changed after compilation; Rust source,
the named native binding and the release ELF stayed unchanged. The dependency audit
was scoped to observed build inputs and references, not a complete execution-closure proof.

The first HTTP attempt observed an empty SSE priming event and failed while
initializing. Its complete driver trace records no scientific execute request.
The parser fix skips an empty data buffer while continuing to reject nonempty invalid
JSON. Two targeted control groups passed; previously passed numerical controls and
Rust tests were not repeated for this client-only change.

The corrected attempt used one native diagnostic. Two later execute calls reused the
known terminal receipt, including after a server restart and removal of the owned
staged input. Authentication, origin, foreign-owner and artifact-scope checks passed.
All 455 exact values and maximizing-action tie masks matched the standalone result
through complete report equality. There is no Final artifact or accepted component.

Both HTTP owner attempts count toward the final 90-CPU-second and 180-observed-wall-sum
gate. The failed attempt, parser-control cost and accounting cost remain distinct.
The summed attempt wall times are not the elapsed research or debugging duration.

## Machine-readable evidence summary

This scalar projection omits private models, graphs, credentials and host paths.
Full raw evidence is retained separately. This document was generated after execution;
it was not part of the compiled source snapshot.

```json
{
  "HTTP": {
    "all_455_exact_values_and_tie_masks_equal_standalone": true,
    "combined_attempt_CPU": {
      "denominator": "36028797018963968",
      "display": 1.2170809999999999,
      "numerator": "43849964304637679"
    },
    "combined_attempt_cost_gate": "PASS",
    "combined_attempt_observed_wall_sum": {
      "denominator": "34359738368",
      "display": 3.902357317012502,
      "numerator": "134083976431"
    },
    "combined_cost_gate_sha256": "21de2c79a3dd791d611580b455a3fa8aec60e0f1b9f074cb4a7ac481e03dd436",
    "component_forward_evaluations": 0,
    "component_plans_accepted": 0,
    "execute_RPC_calls": 3,
    "final_protocol_sha256": "442f56f834c4437b576e60e701afce0236f668fa68c1c7fa1ff124c328630856",
    "forbidden_origin_403": true,
    "foreign_owner_refused": true,
    "known_terminal_reconciliations": 2,
    "new_driver_sha256": "9fbbe20d5eb9ac6b23bce1f7b025abbdcd719e420c44521e97f80cd19af6b5b7",
    "new_owner_sha256": "193ddc4a9b505c0cc7d1153b8067cb001873f7a19b9582ae9baaacaa3662149d",
    "no_Final_artifact": true,
    "no_auth_401": true,
    "old_owner_sha256": "75720e64aa3b55620662b655f34d65d262f5b680eef1e730b6059ed8b3c78e2a",
    "parser_controls_separate_CPU_seconds": 0.102172,
    "parser_controls_separate_wall_seconds": 0.0740515640063677,
    "report_pages": 25,
    "reported_native_work": {
      "exact_policy_evaluations": 2,
      "exact_restricted_maximizations": 1,
      "gradient_steps": 0,
      "head_forward_rows": 910,
      "hidden_forward_rows": 455,
      "new_worlds": 0,
      "optimizer_steps": 0,
      "private_candidate_materializations": 2,
      "restricted_bellman_action_evaluations": 824
    },
    "request_pages": 47,
    "restart_after_input_removal_no_redispatch": true,
    "retained_preexecute_failed_attempts": 1,
    "source_and_output_credential_scan_pass": true,
    "successful_attempts": 1,
    "sum_of_attempt_wall_is_not_elapsed_debugging_time": true,
    "terminal_receipts": 1,
    "unique_native_diagnostics": 1
  },
  "base_commit": "51dc822b8fce3b5c3519fc7e1fac7fc270c9b81a",
  "compiled_and_reviewed_17_files_unchanged": true,
  "documentation_is_not_claimed_as_compiled_code": true,
  "non_scientific_failures_retained": [
    "First gate run stopped at a stale generated compatibility mapping, after 17 passing checks.",
    "Initial protocol and freeze raw files had a literal backslash-n suffix; corrected copies were strictly decoded before the first HTTP execution.",
    "First HTTP attempt failed on the observed empty SSE priming event during initialization, before any scientific execute RPC."
  ],
  "post_compile_repository_delta": {
    "JSON_paths": [
      "/runtime/source_files/281/bytes",
      "/runtime/source_files/281/sha256",
      "/runtime/source_manifest_sha256"
    ],
    "Rust_sources_and_ELF_unchanged": true,
    "all_229_compatibility_claims_unchanged": true,
    "bytes": 792075,
    "path": "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json",
    "scope": "Generated documentation mapping update. Native source binding is named, not a complete execution closure.",
    "sha256": "758ab544e95ef0c72ff4a12aef8794582301ae5a3db2b0ee906b57911bb07bda"
  },
  "post_execution_documentation": true,
  "private_models_graphs_credentials_host_paths_included": false,
  "release_ELF": {
    "bytes": 25555840,
    "sha256": "75f7b3a4b3ba01d8d9f1d3d5aa14e4c472df3ead2e2bacb5b2440a3dfb32e8a8"
  },
  "runtime_gates": {
    "aggregate_result_sha256": "887975aba341467ce67f25206f66ec8cc9d106f419d90c05411e290ae208f719",
    "all_features_nextest": {
      "passed": 2666,
      "skipped": 44
    },
    "continuation_observed_wall_seconds": 93.49736785099958,
    "continuation_whole_CPU_seconds": 32.319289,
    "failed_mapping_attempt_retained": true,
    "feature_matrix_test_counts_are_not_disjoint_unique_tests": true,
    "inherited_passed_checks_not_repeated": 17,
    "new_passed_checks": 30,
    "no_default_features_nextest": {
      "passed": 2625,
      "skipped": 32
    },
    "old_gate_observed_wall_seconds": 3790.459256184011,
    "old_gate_whole_CPU_seconds": 3590.497478,
    "old_result_sha256": "4f96a7ed636e6d3178c358939f1422fd443f047aaeb5e15ea012312ac077e1d6",
    "required_distinct_checks_passed": 47
  },
  "schema": "hepta-fixed-b-runtime-http-public-qualification-v1",
  "scientific_scope": {
    "accepted_candidates": 0,
    "certificate_only": true,
    "fixed_B_Q_family_allstate_floor_no_go_indices": [
      363,
      364,
      453,
      454
    ],
    "fixed_B_Q_family_root_upper_relation_to_KEEP": "equal",
    "fresh_worlds": 0,
    "gradient_or_optimizer_steps": 0,
    "joint_B_or_hidden_repair_impossibility_proved": false,
    "new_generalization_or_model_quality_improvement_proved": false,
    "production_activation": false,
    "shared_Q_head_attainability_proved": false
  },
  "status": "ENGINEERING_QUALIFICATION_PASS_CERTIFICATE_ONLY"
}
```
