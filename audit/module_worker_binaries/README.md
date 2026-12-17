# Separate module provider observations and runtime binary build

The original Runtime source is f1e75edf968b47349fa8f4fcc9af8bfd36296421
(tree cc05e51d0f3be04a066dfb26aa0fd168d19cc05c). Its run 50107570171,
job 154495600474, attempt 1 remains HOLD. The actual outcomes were formatting
failure, both selected provider suites success, and binary build cancelled.
All-features passed 114 tests with 2701 skipped; no-default-features passed 114
with 2686 skipped. Both include the five new module selection controls.
The normalized successful formatting step conclusion was produced by
continue-on-error and must not be confused with its failure outcome.

The original complete ZIP is pinned by artifact ID 17148918732, size 79201,
and SHA-256 efadf77320d661c3f8f99f92f835840dfd1f5b6e6bc0f3f31347b067debf4bbb.
It contains no qualified binaries. Its elapsed log interval is consistent
with the declared 60-minute job limit; the cancellation reason is not
independently established.

The separate product 1b600495b38a349059420a9af8f4cfa07b7135fd
(tree 548a7b3e94a30ce1babd1055c311a0b53a6e4b5a) applies only the exact
original rustfmt suggestions. The provider has one whitespace-only line join.
The test file also receives formatter-added trailing commas. The original
two test observations remain attributed to f1; they are not new observations
of the successor. Every other tracked Git blob remains identical.

The independent workflow checks out this product and its observer separately.
It downloads and admits the original immutable artifact and original API
metadata, checks the complete archive hash and CRC, checks the original source
and provider summaries, and reconstructs the exact permitted formatter output.
It then runs full cargo fmt and builds both default-feature binaries using
Rust 1.95.0. CARGO_PROFILE_DEV_DEBUG=0 is an explicit new development build
profile; CARGO_INCREMENTAL=0 and CARGO_BUILD_JOBS=1 remain explicit. It does
not reinstall nextest or repeat the original provider suites. The separate
job retains its 60-minute limit.

Success binds the new source, compiler versions, command, build profile,
both binary hashes and sizes, and all actual stage outcomes. The complete
original HOLD evidence is kept alongside the new report. A later MCP
observation must pin this new binary build and the separate original provider
evidence. Restoring bytes cannot restore the original process or inode
custody. Fresh owners must establish their own requests and installation.

This is a selected development build. It is not the full Runtime release
qualification, an actual MCP/SSH observation, an HIA target execution grant,
or an ordinary compiler cold qualification. The HIA native budgets remain
20 wall seconds, 10 CPU seconds, and 3 cleanup seconds where the experiment
uses them; this build workflow does not alter those paths.
