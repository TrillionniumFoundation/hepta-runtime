# Registered native Reset scalar certificate qualification

The new `weight_reset_scalar_certificate` MCP entry point was exercised through
an actual isolated, fully built Linux Runtime: **7 scenarios passed, 23 RPCs,
114 registered tools, 1.229437 seconds inside the stdio qualification**. The
outer source/binary-bound execution took 1.555764 seconds and exited 0 with
complete durable logs. The owned Runtime process exited normally and was reaped.

This closes the native **owner-read + exact-proof** join. Patch and restore are
separate existing artifact-owner RPCs in this qualification. It does **not**
qualify a single native edit/proof/automatic-compensation transaction, recovery
after killing the process, an active-model pointer change, or production adoption.
Those are distinct contracts; this receipt does not infer them from a successful
proof, the cancellation unit test, or the harness's `finally` block.

## Fixed scope and provenance

Base source: `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`, with only the new
read-only Reset adapter/owner join, its exact arithmetic core, registration,
tests/fixtures, documentation and the official current REA source projection.
No dependency or deployed service changed. No model training, market replay,
GPU allocation, active parameter update or incumbent adoption occurred.

The mathematical input is the previously executed unitless Reset fixture,
whose original certificate SHA256 is
`c1ceb52331b086d438691ebc7c02c70070424908a29819ae9b0fa5466c2b4a55`.
The producer search was not rerun. Its complete plan, theorem, producer source
and certificate are checked-in test fixtures under `src/mcp/weight_reset/fixtures`.
The verifier compares the typed law, reads actual owner-held parameter bytes,
recomputes all 108 leaf bounds, continuous-domain coverage and global gap using
exact integer fractions, and checks the belief/fee calculation.

For the actual F32 word `3767bd3f`, the exact value is `12412727/8388608`.
The independently recomputed global-gap upper bound is approximately
`6.901636853874578e-9`, below the fixed `1e-8` target. The fixture's belief-weighted
net-gain lower bound is approximately `0.0886170461479097` after its **assumed**
unitless fee. These decimals are presentation only; acceptance uses fractions.
This is neither measured trading profit nor a whole-network/global-policy
optimum. No real market law or stochastic-kernel implementation is authenticated.

The complete admission, descriptor, deadline and authority limits are in
[the API contract](../../docs/weight-runtime/RESET_SCALAR_OWNER_CERTIFICATE.md).

## Actual stdio scenarios

`STDIO_RESULT_V1.json` contains each actual request outcome and restoration
receipt. `rpc-transcript.json.gz` contains the full parsed JSON RPC transcript;
the uncompressed bytes hash to
`0b0ef040261c7054f382eddf41410979bd39f470f5dc4ee7d60df6a0fe00251e`.

| Scenario | Observed native result | Separate owner restoration |
| --- | --- | --- |
| Correct owner-held parameter and original proof | Fixed-fixture proof verified | All 76 original bytes and SHA matched |
| Changed global gap with recomputed certificate checksum | Rejected: global gap upper differs | Matched |
| Actual owner parameter is `3.0`, original proof retained | Rejected: certificate parameter differs | Matched |
| Deliberately corrupted private owner manifest | Rejected: manifest identity inconsistent | Matched after harness removed its deliberate corruption |
| Deliberately corrupted candidate payload | Rejected: candidate bytes differ | Matched after harness removed its deliberate corruption |
| Agent adds a top-level parameter word | Rejected by strict schema | Matched |
| Caller selects the prior standalone checker identity | Rejected: implementation identity differs | Matched |

The harness verifies that the read-only guard leaves deliberately damaged
fixtures unchanged. It then restores its own test damage before calling the
existing `weight_artifact_restore`. This is not claimed as automatic repair by
the new tool. All scenarios preserve the original source file and use newly
published immutable research artifacts under a fresh private state directory.

Successful proof receipts explicitly contain `effect_authority=false`,
`production_admission=false`, `incumbent_adoption=false`, `artifact_written=false`
and `restore_performed_by_this_call=false`. The top-level wire schema has no
parameter-word or file-path argument. Certificate parameter claims must match
the real words read by the owner; they cannot substitute for that read.

## Source and binary bindings

| Object | SHA256 |
| --- | --- |
| Native 16-file named-source identity | `3b84a26f7d284e0ad7fb78e38bcb11090f30bb6a6e7220a59a1e432d2aebffef` |
| Actual Runtime CLI, 57,730,560 bytes | `fd253224e65b833c6b3b198c0bfa4aae5932f6d88e5e0f62f95a7a68de1c095c` |
| Complete V4 source-directory snapshot | `6f99ee0b353ecbe43b1a429c91581b600674cc5bcec5c57a354ac13f976f769b` |
| Original 76-byte scalar container | `19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b` |
| Correct candidate container | `d33ce186aef4c12147012b2c8db433b0ee178f0e434610fa571e86993b89dd95` |
| Actual stdio result | `9068d8f7507bec4f6473ffabe38ef76a5baa3b634bbb4344565682ee31ca763f` |
| Outer stdio execution receipt | `24f873affcefee1ff712f4310a3f10b30b09d483672ca6992cebd0220913f1a3` |
| Gzip RPC transcript | `72d2579d86c2d008ce9731aa6d22c8123cab34f77e654e79b9c24cb5e90d0391` |

`EXPECTED_NATIVE_IDENTITY.json` lists all 16 source inputs. This identity is
distinct from the prior standalone v2 checker and is not described as a complete
executable identity. `BUILD_V4.json` separately binds the executable actually run.
Cargo's executable was copied to a private single-link file and both copies
were checked before and after execution; no existing binary was overwritten.

The 634-file directory snapshot contains 632 repository inputs and two retained
staging-provenance JSON files. `COMPILED_INPUT_COMPARISON.json` reconciles every
entry with local source or the unchanged staging records; all 632 repository
inputs match. The two records are included under `staged-provenance/` and are not
silently described as Rust compiler source. Build and stdio both compare the
entire source-directory snapshot before and after execution.

## Tests, build and retained failures

All remote work ran in an isolated ROG directory, Rust 1.95.0, nextest 0.9.137,
one CPU, nice 19. Successful compilation used a 6 GiB memory cap and checked at
least 8 GiB host `MemAvailable` first. The short stdio run used a 2 GiB cap.
Existing services, policies and model directories were not changed.

| Operation | Actual result | Wall time / durable job |
| --- | --- | --- |
| V1 compile with 3 GiB cap | Unit OOM-killed before tests; retained, no test result claimed | `1a24085a71f-e37d-8e65` |
| V2 headroom admission | Refused before compiling; retained | `1a2408c8576-e37d-8f04` |
| V3 focused no-default-features nextest | 21 passed, 2,554 unselected | 431.087 s including build; tests 0.799 s; `1a2408e5ed0-e37d-8f30` |
| V4 no-default-features Clippy, `-D warnings` | Passed | 99.612 s |
| V4 all-features Clippy, `-D warnings` | Passed | 164.168 s |
| V4 all-features full Runtime CLI build | Passed | 327.296 s; combined V4 599.267 s; `1a240982c88-e37d-8fe6` |
| Actual registered MCP qualification | 7 scenarios / 23 RPCs passed | Outer 1.556 s; `1a240a31252-e37d-9084` |
| Official current REA mapping and ledger unit checks | Passed; 29 unit tests | 0.173 s |

The 21 focused tests cover 10 exact-arithmetic/typed-input checks, five owner
mutation/path/inverse cases and six adapter/cancellation/proof cases. The
cancellation test verifies that cancelling the RPC does not free capacity while
the blocking arithmetic or final owner phase still runs. It does not simulate
an OS process crash. The V4 source differs from V3 only in two test files using
`std::slice::from_ref(&root)` instead of cloning a single-element slice; every
production byte is unchanged. These two files were formatted and compiled by
both V4 Clippy configurations. The exact commands and environment overrides
remain in the receipts and executed runner sources.

`BUILD_ATTEMPT_V1_OOM.json` preserves the terminal cancellation record, OOM unit
journal and evidence that the failed build was reaped before a new qualification.
`BUILD_ATTEMPT_V2_HEADROOM.json` preserves the admission refusal. Its historical
runner also had an unreached manifest-path error, documented rather than
rewritten; V3 fixed it before execution. No cancelled or unstarted test is counted
as a pass. A V3 admission sidecar had a literal trailing `\\n`; the valid main
nextest receipt and complete stderr are used here, not that malformed sidecar.

The official ledger update changes only the current source projection. Frozen
historical tool entries, summaries and external evidence are preserved. Raw
historical reference artifacts are **NOT_REVERIFIED** by this mapping check.

This is the pre-publication isolated qualification snapshot. Full repository
release gates and exact PR-head/merge CI are tracked separately on the draft PR;
they are not inferred from the focused tests or Clippy runs above.

## Reproduction and next boundary

`run_nextest_v3.py`, `run_build_v4.py`, and `run_stdio_v1.py` preserve the commands
actually executed, including source and binary pins. Their absolute paths are
the original isolated qualification paths, not portable installation advice.
`stdio_qualification.py`, `mcp_transport.py`, and `owned_cleanup.py` contain the
actual protocol and failure-preserving cleanup logic. For a fresh checkout,
build through the repository's pinned toolchain/CI contract, compute that
executable's separate SHA, and pass a fresh output directory to the harness.
Do not substitute a new executable into the historical receipt.

The next unqualified boundary is a native transaction owner that performs
patch, proof and mandatory restoration under one retained/durable operation,
including recovery after a process is killed at a persisted phase. This PR
provides the finite read-only proof primitive such an owner can call; it does
not create a second effect-owner or recovery system.
