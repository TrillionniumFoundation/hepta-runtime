# F64 chain lint amendment: isolated source stage and new 27-test qualification

Status: **NOT_RUN**. This package starts no H job and contains no new model, native, DP, solver or provider work. It implements the execution step for the source-only lint repair that root reviewed in blob acdcd2d72ec5e2a00bdef5cc8ebe7a7558c60e60. The prior matched-driver Clippy result remains a real failed attempt, preserved byte for byte.

## Exact order

1. Root executes `UNEXECUTED_STAGE_REQUEST.json` once on configured `ai395`. It consumes the embedded carrier, verifies the actual Python and six compiler/formatter images, original source snapshot and protected prior receipts/binaries, then creates only `/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4`.
2. Stage copies the known 11040-file source tree to a new workspace, applying the already-reviewed nine replacements and one new test file. Before formatting the exact 11041-file/250185565-byte snapshot must have SHA ad871a128970944162250f926da71e2dbc49585b2ede464da8d3a7728c5e3076. Only the ten amended files may change during formatting. The original workspace, existing targets, original tests and all failed receipts stay untouched.
3. Stage saves `FORMAT_DERIVATION.json`, complete before/after text and unified diffs, `SOURCE_SNAPSHOT.json`, and `STAGE_RESULT.json`. It generates but never submits `UNEXECUTED_QUALIFY_REQUEST.json`, whose args bind the actual stage and formatted source SHA. Root reads the actual derivation before that request is launched.
4. The unique qualifier runs the fixed original 25 test bodies plus two new external controls, real test/example builds and strict matched Rust 1.95 Clippy. It does not invoke the Runtime operator or any native/model work. Root joins the original H terminal evidence with full RESULT/COMPLETE and original logs.

All old source and protected identities are rehashed at completion. The new target and temporary directories are task-owned. No old target reuse or deletion is performed. HOME is inherited unchanged. The 1 MiB retained write/fsync/readback probe checks one current write; it does not certify complete-build quota headroom.

## Preserved gates and explicit changed contract

`--all-targets --all-features -- -D warnings` is unchanged. Cargo runs offline/locked with the same target-package OPT0/CGU16 settings. The new request uses exact sibling 1.95 cargo-clippy/clippy-driver; four bounded version commands must reproduce the previous actual matched-version stdout hashes. All compiler tool image hashes are checked before and after.

The old 25 tests are run again **because source has changed**. The new two tests cover gate protocol binding before any native call and preservation of an existing journal lock file. The old 22 contract and 8 semantics tests remain byte-identical and compile in the crate, but this request does not execute them or rerun the historical 34-test qualification.

The support check is intentionally stricter: actual changed indices must exactly equal `plan.support`; a permitted-but-unused slot now rejects. Frozen A→AXIS1 already uses exactly slot 97 and is unchanged. This is an actual-edit identity check, not an improvement theorem or an optimization budget claim.

`runtime_entry.rs` stays byte-identical in the new source tree but is not declared as an executable module. Its earlier disabled registration/dispatch design has no qualified durable ModelStore consumer. This cleanup does **not** complete production owner registration, writer fences, revocation storage, or model-quality authority. Even a successful four-call research cycle will leave those production integration obligations explicit.

## Budgets and failure custody

Stage: CPU0, parent CPU180/200s, AS512MiB/2GiB, main wall240s plus20s finalization, H300s; at most one formatter command (60s wall/30s CPU). No compiler or tests are launched by stage.

Qualification: CPU0 and one Cargo job, parent CPU90/2400s and AS1GiB/8GiB, child AS≤6GiB, child file≤512MiB, main wall2400s plus20s finalization, H2460s/8GiB. Max36 subprocesses: 4 versions+fmt+build-test+list+27 tests+build-operator+Clippy. Individual command caps remain subordinate to the overall deadline. Free memory and disk each must be at least8GiB at admission. Logs are capped per stream and in aggregate; compiler side effects remain real build work even though model/native calls are0.

The Runner records a STARTED receipt before each Popen and attempts all log closes even if a prior close fails. Stop/reap/identity/close errors are retained, and no unconfirmed cleanup becomes `all_descendants_reaped=true`. This closes the particular controller bookkeeping hole exposed by the separate Mac fetch failure; it does not explain that historical fetch's initial cause or prove its cleanup. No Mac fetch is repeated here.

No retry is automatic. UNKNOWN means observe the original job and claim. A hard timeout or quota failure can leave incomplete finalization; keep all partial bytes and never infer PASS from missing records. Results and logs are exact originals, not regenerated summaries.

## Current evidence separation

Previous Linux source had 25 tests/builds pass and then real strict Clippy fail. These revised sources have only local stdlib parsing/identity checks in this packet; **Rust build/test/fmt/Clippy are not yet run**. The former Mac stage recorded only GIT_INIT; fetch cause and cleanup remain UNKNOWN. No synthetic opaque terminal witness or model result is introduced.
