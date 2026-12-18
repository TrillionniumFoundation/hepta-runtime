# Exception and restoration boundaries

This source review supplements the frozen v4 qualification. It does not change
its five implementation files, seed tape, raw results, source whitelist or native
binary. The v4 run validates the specific routes below, not a guarantee that a
process can restore an artifact after every possible interruption.

`CohortCampaign.run` starts restoration only after the original `Campaign.run`
returns a gate result, the original subject is read back successfully, and that
result is not a completed native-gate pass. The tested paths include a negative
gate result and an existing `unknown_consumed` slot. Restoration uses a stable
request derived from the profile, campaign plan, outer request and cohort
artifact. Success requires the native restored subject and full original bytes.

There is no `finally` block that guarantees an immediate restore when
`Campaign.run` itself raises, when the subsequent subject readback raises, or
when the process terminates before the restoration call. Those paths return no
completed handoff result and provide no admission or rollback-success claim.
Their original campaign and owner records must be reconciled under the same
request before any subsequent decision. An operator must not allocate a new
request merely because the first call did not return a result.

If a restore call has begun but its response is missing or malformed, the
adapter raises `OwnerOutcomeUnknown`, retaining the exact request and request
digest. The v4 response-fault checks exercise five such cases after the real
native owner completed its effect. Their successful retries reuse the original
request and artifact and do not draw additional seeds or rerun evaluation.
These checks do not imply that every unrelated process or storage failure was
injected or tested.

The candidate and restored artifact are immutable publications. This research
route does not overwrite a live incumbent, activate a model or grant statistical
admission. A future deployment must provide a reconciler with explicit recovery
ownership and must finish the repository's full release qualification. The
current library's process and journal behavior remains authoritative; this
document does not authorize journal repair, deletion or implementation migration.

Reviewed sources: `workers/weight/weight_runtime/cohort_campaign.py`, the
original `experiments/weight/paired_ndu_gate_20261217/paired_ndu.py`,
`src/mcp/weight_artifact_cohort.rs` and the v4 raw qualification records.
