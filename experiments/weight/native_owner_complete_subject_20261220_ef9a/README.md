# Complete-member owner evaluation readback

This change adds an opt-in, read-only projection to the existing HeptaRuntime cohort owner at baseline commit `b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8`. It connects the complete declared edit set to the actual retained tensor header and bytes. The original transaction implementation is reused; this work creates no new patch or restore transaction.

## Interface and compatibility

The new Rust entry point is `weight_artifact::cohort::evaluation::complete_subject(id)`. Its output schema, `hepta.weight.cohort-complete-evaluation-subject.v1`, nests the original `hepta.weight.cohort-evaluation-subject.v1` subject. Existing v1 output, request and manifest schemas are unchanged. The public entry point obtains state from the configured owner; the explicit-state helper is private to the owner module.

The projection covers the entire unique set of `request.members` and `saved.patches`. It emits tensor name, native dtype and exact decimal dimensions, byte extent, declared member radius, requested element indices and verified file offsets. It does not emit the old or replacement weight words. A digest commits to the full original member/patch objects.

The new path first executes the existing v1 evaluation/readback functions. It then uses the original native descriptor reader and `weight_tensor::prepare` to reconstruct each full saved patch from the actual retained tensor header and original request. Exact equality is required. The original streaming `transform_changes` function runs with `output=None` and reversed words: it verifies retained target words and reconstructs the full original source digest without writing another model. Source, target, original five identities, restoration parent and changed-byte count must agree.

The new path performs repeated full-file checks. The archived qualification uses 17,592-byte models; this result does not characterize large-checkpoint latency. A complete call currently invokes the old owner readback three times and then streams the inverse verification.

## Qualification evidence

The isolated existing-owner qualification passed in durable job `1a296a22aa6-d253-208f` (succeeded, exit 0, terminal publication confirmed). Exactly one selected test executed: two real archived artifacts and four in-memory negative metadata checks. The successful cached build and test took 80.25 seconds wall time and 79.51 child CPU seconds; peak child RSS was 4.70 GiB and peak combined checkout/target disk was 1.11 GB. The actual cgroup limits were read back as 8 GiB and one CPU. All twelve private input files and all thirteen pinned source files were unchanged afterward.

The build/test receipts in this directory are authoritative for the observed result. They identify the exact source closure, toolchain, bounds, attempt and selected test. The fixed archive commitment is `de6adff82033d8f994ef47289491e2a345e4d19f317362b1beef7626bc64bde4`; private archive contents and model bytes are excluded from the public package.

The sole selected test is `actual_archived_owner_complete_projection_readback_ef9a`. It is explicitly ignored by the ordinary test suite because it requires a private fixture. When selected with `--ignored`, absent evidence or an absent receipt destination is a hard failure; there is no synthetic positive fallback.

The test copies only the exact archived patch and inverse-restoration artifacts into a fresh private state directory, checks the actual original source and target files, and calls the existing owner path with the new projection twice. Each real artifact contains two edited tensors and 49 edited elements. It verifies all original and copied artifact bytes remain unchanged and no owner journal is created. Four negative in-memory metadata copies cover an omitted requested member, an omitted saved patch, a duplicated patch and a changed saved index. These copies are never published and do not modify model bytes.

This is an isolated existing-owner readback qualification. Under `cfg(test)`, the original descriptor interface executes its in-process native parser; the production isolated descriptor worker is not launched. No live MCP endpoint, global runtime configuration, model forward, training, HIA execution, candidate patch or restore dispatch occurs.

The two calls recorded as `new_complete_subject_calls` in the immutable test receipt are calls to the isolated `complete_with_state` core. The configured public `complete_subject(id)` wrapper is present in source but was not executed against live runtime configuration.

The existing owner evaluation snapshot limit of 64 MiB remains in force. The 17,592-byte archived fixture satisfies it. This qualification does not cover the 643,835,514-byte Laya base checkpoint as a whole; binding an independently owned adapter component and its base dependency requires separate integration and evaluation.

Independent review is preserved in [INDEPENDENT_OWNER_INTEGRATION_REVIEW.md](INDEPENDENT_OWNER_INTEGRATION_REVIEW.md) (static review before execution) and [OWNER_EXECUTION_READBACK_REVIEW.md](OWNER_EXECUTION_READBACK_REVIEW.md) (review of the completed execution receipts). The latter and the successful attempt-4 receipts supersede any earlier pending-build status in the static review.

## Boundaries that remain explicit

The returned subject always reports `behavior_evaluated=false`, `scope_admitted=false` and `production_eligible=false`. Full member readback is necessary input for later evaluation; it does not establish a causal dependency binding or improved model quality.

The original five model/request identities are preserved exactly. The new code closure is recorded separately in `SOURCE_CLOSURE_ATTEMPT_4.json`; it never replaces the archived owner code identity. The original implementation digest includes the cohort source, so this additive source change changes the identity of future operations. No old in-flight journal is rewritten, resumed or claimed compatible.

Pinned historical intent/outcome links are checked by the fixture test. The historical journal request digest is not recomputed because its original execution context is not reconstructed here. Member radius and count are retained; the historical norm algorithm is not independently requalified. The restored artifact relationship is checked; no production incumbent switch is made.

The old v1 entry point is still available and is not silently upgraded. Consumers that require complete member information must explicitly use the new API. No production service dispatch/registration is added by this patch.

## Reproduction

Use the exact baseline plus the three reviewed source changes, Rust 1.95.0, and the unchanged original Cargo.lock. Prepare its ordinary official locked dependencies once with `cargo +1.95.0 fetch --locked`. The recorded source closure also lists the original compile-time inputs restored from the fixed Git tree; none of their other tests is executed.

An authorized holder can materialize only the twelve members listed in the included `INPUT_PINS.json` from the fixed private archive, using the included, unchanged standalone `extract_original_evidence.py` and its full archive SHA check. Keep the archive, model files, raw returned calls and raw build logs private. Provide separate fresh output, target and private-log directories.

Run the parameterized harness inside an external process scope with CPU quota 100% and memory limit 8 GiB:

~~~sh
python3 run_targeted_readback_v3.py \
  --checkout "$OWNER_CHECKOUT" \
  --evidence "$OWNER_EVIDENCE" \
  --input-pins "$OWNER_INPUT_PINS" \
  --target "$OWNER_TARGET" \
  --output "$OWNER_RECEIPTS" \
  --private-logs "$OWNER_PRIVATE_LOGS" \
  --attempt 1 \
  --memory-max-bytes 8589934592
~~~

The harness also requires at least 16 GiB of host available memory before this 8-GiB run. This is an observed headroom check, not a resource reservation. The harness itself enforces a 480-second build/test wall bound and a 4-GiB combined checkout/target disk bound. CPU and memory enforcement are supplied by the outer process scope. The v3 harness reads back its current cgroup-v2 memory and CPU limits and refuses to start Cargo if they differ from the declared bounds; merely executing Python does not impose those limits. The recorded run uses the operator's explicit CPU/memory restrictions and a 510-second outer timeout to allow bounded termination and receipt writing.

It executes only this command, with one build job, no default features, no incremental compilation and no debug information:

~~~sh
cargo +1.95.0 test --offline --locked --lib --no-default-features \
  actual_archived_owner_complete_projection_readback_ef9a \
  -- --ignored --test-threads=1 --nocapture
~~~

A fresh attempt refuses to reuse an existing log or test receipt. A failed preparation or build is retained instead of being relabeled as a pass. `COMPILE_INPUT_CLOSURE.json` records two original partial-clone lazy-transfer preparation timeouts before the exact immutable raw-file recovery succeeded. These were dependency-preparation failures; no model or selected test had run during them.

Two full-library builds were killed at the original 2-GiB limit before the selected test ran. The operator reported cancelled / exit -15 / non-timeout; their systemd journals explicitly recorded the kernel OOM killer and a 2-GiB peak. A third build at 4 GiB likewise hit OOM after 48.30 seconds. In that case the supervisor itself was killed and produced no operator terminal receipt; the operator's finalizing/unknown state is retained separately from the definitive unit-level OOM observation. Before the fourth build, the old unit was verified inactive, recorded process identities were absent, its cgroup had zero remaining tasks, and more than 16 GiB was available. The same source and fixture then passed at the authorized 8-GiB limit. `BUILD_HISTORY.json`, `OOM_BUILD_ATTEMPTS.json`, `ATTEMPT_3_TERMINAL_DIAGNOSTIC.json` and `PREBUILD_ATTEMPT_4.json` preserve this history. No failed build executed the selected archive test, and the passing test was not repeated.
