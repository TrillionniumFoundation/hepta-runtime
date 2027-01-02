# Hepta Runtime — CI and private release validation

The checked-in workflows under `.github/workflows/` define this fork's current
behavior. README links the original Octofs installation and distribution material as
upstream reference; it does not describe a Hepta publishing pipeline.

## Runtime CI

`.github/workflows/ci.yml` runs on pushes to `main` and the development branches
listed in its filters, on pull requests targeting its listed base branches, and
on manual dispatch. It cancels superseded runs for the same branch or PR.

- The source job checks out the exact PR head or pushed commit. A second job on
  pull requests checks the prospective merge with the base branch.
- Both jobs use GitHub-hosted Ubuntu 24.04, Rust **1.95.0**, and
  **cargo-nextest 0.9.137**. Rust checks, Clippy, and tests cover all features and
  `--no-default-features`; the latter validates library use without `remote-fs`.
- The full runtime tests use nextest with `--test-threads 1 --retries 0
  --no-fail-fast`. Some tests change process-global state, so each test needs a
  separate process; running the complete suite with `cargo test` is not the
  equivalent gate.
- Additional steps check descriptor-relative file safety, frozen REA mapping,
  evidence and control-plane regressions, release binaries/examples, and
  controlled local MCP/parser behavior. Preserve failures and skipped platform
  capabilities as such; a source mapping check does not requalify old evidence.
- Repository permissions are `contents: read`. This workflow does not write a
  coverage badge branch or publish packages.

The same workflow also invokes `hia-pending-native.yml` for the exact source
head and, on a pull request, its prospective merge. These additional jobs select
`HEPTA_HIA_PENDING_VIEW_PROFILE=native-pending-v1` and retain the complete locked
all-target check, Clippy and isolated nextest matrix in both feature modes,
plus the release binary/example build. Build-selector controls execute the
real `build.rs` for accepted values and unsupported ABI/profile refusals. The
native candidate admits only Linux x86_64 with 64-bit pointers. Merge jobs bind
both Git parents to the supplied head and base SHAs. The original reference
jobs and their budgets remain unchanged.

This candidate uses linked HIA instructions for typed pending transitions and
checked counts inside the existing archive snapshot. Legacy JSON records
outside the typed wire domain retain the original Rust transition before any
native invocation. Database transactions, locks, cohort bounds and snapshot
fences remain with their existing owner. Candidate CI does not install a
service, qualify other platforms, or establish whole-runtime replacement.

`hia-pending-native-v2.yml` adds separate exact-head and prospective-merge jobs
with `HEPTA_HIA_PENDING_VIEW_PROFILE=native-pending-v2`. They preserve the same
150-minute budget, both locked feature configurations, unfiltered isolated
nextest with zero retries, Clippy, source/refusal controls, descriptor-relative
and REA checks, and release binary/example build. The reference and v1 jobs
remain required. All lanes use the current source successor; its controls also
restore and execute the unchanged predecessor source controls.

The v2 candidate carries complete original legacy strings into HIA, validates
the pending key before row lookup and retains the original codec error order.
It has no eligibility fallback to the Rust transition after a native call.
Linked-consumer tests include 821 complete original Rust oracle responses and
actual redb/legacy JSON cases. The separate component comparison does not
qualify these new consumers or a new binary. A v2 qualification or binary driver
must explicitly select `native-pending-v2`; a prior v1 result is not a v2 gate.
Transactions, decoding, locks, bounded cohorts, deadlines and final snapshot
fences retain their existing owner.

`hia-native-storage.yml` adds four independent Linux x86-64 LP64 lanes for the
reviewed storage consumers: `native-har1-v1`, `native-record-json-v1`,
`native-history-v1`, and all three together with `native-pending-v2`. Every lane
sets all five build selectors explicitly; unselected consumers use `reference`
and the catalog build contract remains `default`. The existing reference,
pending-v1, pending-v2 and manual private release workflows are unchanged.

Each lane retains the original 150-minute full matrix: Rust 1.95.0, nextest
0.9.137, both locked all-target feature configurations, strict Clippy, unfiltered
isolated tests with one thread and zero retries, release binaries/examples, and
the original source, historical fixture and package-list controls. Pushes bind
the exact source; pull requests bind the actual prospective merge and both
parents. The paired candidate branch runs only its `[hia-cloud-qualify]` child,
preserving the separate source-generation parent. Each lane retains evidence
under its profile, source/head SHA and attempt.

Unconditionally discovered Rust tests compare the compile-time `option_env!`
selectors with the actual compiled `cfg!` values. A CI lane additionally requires
all five explicit compile-time values, so a missing native cfg or dropped
selector cannot silently pass as reference. The independent build-script and
small Rust tests check selection and refusal only; full lane results are still
required to qualify linked consumers. These jobs do not install or activate a
Worker and do not qualify other platforms.

Path-filtered REA workflows obtain public reference dependencies and run fixtures
on GitHub-hosted runners. The cross-host preview transfers an artifact between
two such runners. `cloud-compute.yml` runs offline unit tests when its paths
change; it does not submit Colab or Kaggle jobs. Their individual path and branch
filters remain significant when changing CI.

Historical `operator-parity.yml` retains source-specific evidence pins and its
original branch filters. It is not a `main` gate. Do not replace an expected
source digest solely to make a historical qualification pass. The retired
[ROG SMU workflow](https://github.com/TrillionniumFoundation/hepta-runtime/blob/151d74efcf252314e57cb6e1a5542401ff68f362/.github/workflows/rog-smu-ab-20261002.yml)
and its [experiment script](https://github.com/TrillionniumFoundation/hepta-runtime/blob/151d74efcf252314e57cb6e1a5542401ff68f362/ops/rog-smu-ab-20261002.py)
remain in Git history. They required the dedicated ops branch and actor before
using the self-hosted runner; they were not a `main` deployment workflow. The
[runner-allocation diagnostic](https://github.com/TrillionniumFoundation/hepta-runtime/blob/151d74efcf252314e57cb6e1a5542401ff68f362/.github/workflows/runtime-runner-availability.yml)
also remains in history: its only trigger was a push to its retired diagnostic
branch. Removing these expired entries does not change host services or runner
configuration.

`repository-hygiene.yml` runs the retained V9/V10 successor contract suites in
the exact `69b34953bc4fd3bedc2170374a993df08c2fad69` source tree, with their
original helper pins. It first checks that the corresponding retained scripts
and contracts in the candidate remain byte-identical.
The published custody document is the one declared exception to byte identity:
its exact public blob must match the fixed publication record, and that record's
original blob must match the document in the retained source tree. It is never
used to replay original execution; the original suites still read their original
document from the retained tree. This historical run does not qualify the current
shared MCP helper. A separate
step checks the reviewed current helper digest and runs the current HIA catalog,
full-operator facade, gateway-policy and Mac-activation protocol suites. These
are offline protocol checks, not installed-service or platform qualification.

## Manual private Core and Runtime release artifact

`release.yml` remains manual and private. The tracked `deploy/contracts/hia-release-pair.json` selects one immutable Core commit/tree, default Runtime features, the reference pending view and default build contract. Runtime identity is the dispatched workflow source, avoiding a recursive commit field.

The original 90-minute Rust release-test job remains. The new bundle tool captures every tracked file in both repositories before build and verifies actual Git blobs, hashes, sizes and modes afterward, including build.rs, vendor and HIA inputs. Both release binaries are bound to that source, the common catalog and the original workflow run/attempt. Their complete bytes are verified before executable modes are restored after artifact transfer. The root helper's extra-argument refusal is checked without privileged control.

Cargo may retain a hard link from its top-level output to `target/release/deps`. Capture permits this only for the two fixed original Cargo executables: it holds read-only descriptors, checks original identity, bytes and 0755 mode, and creates private single-link release copies. The original objects are never chmodded. The private root-helper copy is used for the original argument-refusal probe. All other ordinary source, transfer and package inputs continue to require a single link.

Six parallel jobs also replay the fixed Core workflow selected by `deploy/contracts/hia-release-formal.json`. The exact original YAML is parsed with PyYAML 6.0.3; duplicate keys, aliases, unknown expressions, altered actions, conditional run steps and changed profile budgets are refused. The original 22/2/3/3/3/3 run bodies and declared environments execute with the original Linux `bash -e` behavior. Core-head expressions bind to the selected Core, while release identity remains the actual Runtime workflow run and attempt. The original 15-minute profile limits and 20-minute counted profile limit include setup through GitHub's job deadline. Original inner proof and owner deadlines are unchanged.

Each profile starts with absent proof outputs and captures the complete Runtime and Core source before and after execution. Every original step retains its literal script, declared environment, complete stdout/stderr, exit and owner-cleanup outcome. Failed, interrupted or incomplete execution retains partial evidence and cannot produce a passing receipt. All original upload roots, including checker installation records, are retained without rewriting their claims.

Project helpers load captured current source bytes directly, without accepting cached project bytecode. Each run step has its own Linux child subreaper; the release caller's process policy is unchanged. The owner observes terminal children without reaping them before identity checks, cleans direct and adopted descendants (including other sessions), and must reap every observed child and obtain kernel ECHILD within one three-second cleanup deadline. This is process-lifecycle custody, not a security sandbox for privileged processes or PID namespaces. The original profile deadline is never extended, and an unconfirmed cleanup remains refused. Owner requests retain only fixed command, file-descriptor and source identities; inherited environment values are not copied into artifacts.

The qualification job requires the original Rust job and all six formal jobs to succeed. It runs original source controls, fresh cold replay at 180 seconds plus 3 seconds cleanup, current language witnesses and ten native assertions. The transferred release binary then executes the original object/shared/leaf MCP, CLI, consumer, lease and restart scenarios. Missing checks, unknown results, cleanup errors or mismatched source/binary/cold identities prevent packaging.

The v3 tar includes both binaries, tracked deploy files, complete Core source, original cold B3, qualification reports, and the six complete formal evidence sets. Admission requires exactly the six original profiles from this same run and attempt, unchanged complete sources matching the binary build, original commands/environments, successful reaped step owners, original time limits, and every retained byte. Artifact transfer modes are observations; packaging restores only recorded modes on newly created files and never executes the transferred proofs. Every byte and mode is checked again from the finished archive. Re-running only failed jobs cannot borrow another attempt's successes; the complete release workflow must run together.

The Linux x86-64 profile explicitly retains the hosted Python JSON/journal adapter; whole-Worker HIA, whole-language formal correctness, other-platform releases, service activation and cross-boot recovery remain unqualified. The six profiles retain their selected theorem and concrete-execution scope; their receipts do not authorize execution. Native Read keeps its separate domain. Private artifacts last seven days; a new private release regenerates proofs instead of requiring an expired historical artifact. Failed diagnostics are retained without ephemeral SSH private directories. No public package publication or service deployment occurs.

## Documentation and version metadata

Use the Hepta build and deployment instructions at the beginning of README and
the source/binary qualification receipts under `docs/qualification/`. Linked upstream Octofs packages, bundles and registry entries are upstream
references. Neither `server.json` nor a Cargo.toml
version change enables a publishing workflow.

Describe any new packaging or distribution behavior in the same change that
implements it. Preserve the identity and stated scope of historical receipts;
new source, current source-mapping checks, and qualification of an installed
service require their own evidence.

## Source package identity

The supported Git checkout uses a local `[patch.crates-io]` decoder under
`vendor/ruzstd`. Ordinary registry packaging omits nested packages and does not
apply the root patch to consumers. Its file list is not a supported release
contract. Historical retirement reduces that list without changing the manual
release workflow's tracked `deploy/` payload.

`src/mcp/weight_guard_journal.rs` embeds the complete Cargo manifest in persistent
request identity. Packaging-only manifest edits can therefore change journal
selection after rebuilding. The repository cleanup preserves `Cargo.toml` and
`Cargo.lock` byte-for-byte; future packaging changes need their own identity
compatibility assessment.

## Standalone manifest-v2 compatibility

The independent `scripts/build_private_release.py` entry remains available for a clean, pinned Runtime checkout and already-built default Linux binaries. It uses the closed `deploy/release_package_v2.py` manifest-v2 consumer. Its source, Cargo.lock, version, binary and complete member records are declarations and byte checks; they do not substitute for the six formal profiles, fresh cold replay or actual MCP qualification required by `release.yml`.

The public `deploy/release_package.py` operator intake selects exactly the caller-pinned manifest schema. A malformed v3 package cannot fall back to v2. Both domains retain explicit digest selection, original install/upgrade authority, no-Git package intake and captured Client source loading. The v3 workflow and its complete original limits remain the release qualification route.
