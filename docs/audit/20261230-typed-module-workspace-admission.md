# Typed module workspace admission regression — 2026-12-30

## Result and scope

The Runtime now recognizes both `core-workspace-json.v1` and
`module-workspace-json.v1` as Typed workspace imports in request admission and
completed-result binding. The public catalog already advertised both formats.
The fix changes neither the catalog nor administrator profile selection, execution
permissions, patch admission, adoption, or rollback.

The tested Runtime baseline is
`41091c355af0eb91dc3d9eff1bc72ef3944e4ac2`. During the audit, upstream advanced to
`2bfd1fcc39d8a58b34117bfff0be40978bba4353`; the complete comparison contained only
15 added files under `research/wsp_native_chunks_20261230_a9c0/`. None changed the
five fix/documentation files or the Rust build inputs exercised here.

This evidence covers controller admission, request identity, and report validation.
It is not an end-to-end qualification of a deployed Typed Worker or its emitted
native artifacts. No running service was modified.

## Reproduced defects

With the original provider and two new regressions, `declared_module` selected
three tests: the existing retained-catalog control passed and both new tests
failed. A valid declared-module import under the selected Typed profile was
rejected with `HIA Typed workspace request requires a canonical workspace import`.
A synthetic, schema-valid completed report for the same format under an ordinary
profile was incorrectly accepted by the controller's result-binding check. The
real Worker still rejects an unselected Typed workspace; the second regression
does not demonstrate arbitrary execution.

The shared `is_typed_workspace_import` predicate in
[`hia_provider.rs`](../../src/mcp/hia_provider.rs) fixes both classifications.
The regressions in [`hia_provider_tests.rs`](../../src/mcp/hia_provider_tests.rs)
also retain the format in the request digest while preserving the original
idempotency key. Independent static review checked that current and retained
catalog validation still runs before the relevant profile checks. In particular,
the old C703 schema does not admit the new format.

## Exact tested source identities

| Input | SHA-256 |
|---|---|
| RED provider | `bdf66940cf830542c28edd08d22785a6e916ef7a4c4a992c9b8610fcf817a78d` |
| RED test source | `96dec2b981b25acb69dedf2e301e7196d009f90ce5d6e5565cc7c2b859514700` |
| GREEN provider | `96fda6c716784fddcd27824034e6545c6e1bf7b0ef2959174e953380149473b7` |
| GREEN test source | `60ebea5434fa82c8bcb010393fc442939c236c61e897693a53efbbfe17d762c7` |

The two test-source hashes differ. Between RED and GREEN, the C703 branch was
corrected to check `prepare_request(...).is_err()` directly instead of invoking
a helper that first requires schema acceptance. Neither recorded run selected
C703, and the executed default-contract assertions did not change. The exact RED
test input was restored from the retained reverse patch and checked against its
already-recorded execution hash; no test result was reconstructed.

## Validation

Rust 1.95.0, locked dependencies, `--lib --no-default-features --jobs 2`, and
`--test-threads 1` were used in an isolated Linux checkout. GREEN disabled Cargo
incremental caching with `CARGO_INCREMENTAL=0`; optimization and debug settings
remained the repository's test profile.

```sh
cargo +1.95.0 fmt --all -- --check
CARGO_INCREMENTAL=0 cargo +1.95.0 test --locked --lib --no-default-features --jobs 2 declared_module -- --test-threads 1
CARGO_INCREMENTAL=0 cargo +1.95.0 test --locked --lib --no-default-features --jobs 2 typed_workspace -- --test-threads 1
CARGO_INCREMENTAL=0 cargo +1.95.0 test --locked --lib --no-default-features --jobs 2 hia_contract::retained_tests -- --test-threads 1
```

| Check | Observed result |
|---|---|
| Original provider, new `declared_module` regressions | 1 passed, 2 failed; exit 101 |
| Modified source formatting | exit 0 |
| GREEN `declared_module` | 3 passed, 0 failed |
| GREEN `typed_workspace` | 17 passed, 0 failed |
| GREEN `hia_contract::retained_tests` | 16 passed, 0 failed |

There are **35 unique passing Rust tests**, because one retained-catalog control
appears in two filters. GREEN compilation took 6 minutes 13 seconds; the three
test executions took 0.05, 0.23, and 0.34 seconds respectively. The original
process completed with exit 0. The Python source-pair, catalog-sync, and rewrite
coverage suites also passed with 4, 23, and 13 tests respectively.

The initial offline build lacked a cached dependency; a subsequent sparse-checkout
build lacked a tracked `include_str!` input. Those preparation failures were
resolved before RED. The first GREEN build then failed with
`rustc-LLVM ERROR: IO failure on output stream: No space left on device`, before
running tests. Only this audit's expired test binary and incremental cache were
removed. The successful run above used the same candidate source identities.
After archiving results, only this audit's `target` directory was removed to
release space for the separate cold qualification. Raw logs and source inputs
remain in the audit work bundle.

The complete all-feature/no-default-feature check, Clippy, pinned nextest 0.9.137,
release-binary, and C703 build-profile gates **were not executed in this focused
regression run**. In particular, static review and the explicit C703 test branch
are not represented as an executed C703 result.

### Retained original log identities

| Log | SHA-256 |
|---|---|
| `runtime-red-test.log` | `f4131def94a3f1c05ddcf0df585804a45a80b5299d94ab57ec3a04e8a3e7e557` |
| `runtime-green-test.log` | `104baa2a5aef2ee4578775db7d8a3a3997f00b3b6e7463f3d736c4b005c576c2` |
| `runtime-green-typed-test.log` | `1ef9b049b8c9adf0ed969223872d46920d997b195a0c389910c170fdf5239881` |
| `runtime-green-retained-test.log` | `38ffbf5738e2ac01825ad0f53246ef2420cba603f87d75fe4e33d01ed5581ebb` |

## Source pairing and the live discovery gap

This fix does not advance the source pair. The
[`hia-source-pair.json`](../../config/hia-source-pair.json) manifest still selects
Hepta `e8e4620c38ddad64a57a8fc54aed027fb85b82b7`. The audited Hepta main
`809f3523b585a33f2229db941de052cce9b35be8` is 58 commits ahead, even though its
catalog matches Runtime byte for byte: 451,950 bytes, SHA-256
`e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9`.
The three current usage documents now read or reference the manifest instead of
retaining a stale current-source literal; historical execution SHAs are preserved.

The coordinated live audit observed only 11 callable HIA tools in the session's
client schema, without `hia_slot_status`, and a `hia_candidate` format enum limited
to `hia-asm.v1` and `core-json`. Live Worker discovery reported the current catalog
and newer source formats. This establishes a mismatch between the callable client
schema and live discovery. Without the actual deployed `tools/list` response, it
does not identify which of client caching, Facade, or deployment pairing owns the
drift. This source fix does not claim to resolve that live gap, deploy a new
Worker, or qualify the newer Hepta/Runtime pair.
