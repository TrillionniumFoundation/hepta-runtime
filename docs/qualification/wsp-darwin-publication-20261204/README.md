# Darwin qualification for native weight artifact publication

This change ports the existing native weight artifact, cohort and guard-journal
owners to macOS without replacing their exclusive-publication, retained-identity,
quota, cancellation or replay contracts. It also closes a Darwin permission gap:
extended ACLs can grant access while BSD modes still read 0700 or 0600.

The implementation is a candidate against Runtime commit
`0d6496483b0119bc8a55ee08779ac4e4d4ec0366`. It has not been installed into a live
controller. This qualification evaluates storage behavior with synthetic model
bytes and the actual checked-in owner tests. It makes no claim of neural-model
quality, trading performance, live-pointer activation, or physical power-loss
qualification.

## Full-service followup found a separate parser blocker

The [deployment bridge qualification](../wsp-darwin-deployment-bridge-20261204/README.md)
subsequently built the actual Mac CLI and ran its stdio MCP path. Five math tools
and 15 checks passed, while four model-parser-dependent paths refused at the
original 768 MiB `RLIMIT_AS` gate. A native C/Mach probe confirmed that current
virtual mappings already exceed that cap. The gate was not relaxed. The 45 owner
tests here use test-build parsing and do not prove shipped parser availability.
The usable editing route keeps the existing Mac controller and runs a pinned
Linux Runtime owner through the authorized durable process route. Full Mac
editing and the incomplete legacy-source migration are not claimed.

## What changes

`src/mcp/weight_atomic_publish.rs` supplies the two existing exclusive-rename
semantics: Linux `renameat2(RENAME_NOREPLACE)` and Darwin
`renameatx_np(RENAME_EXCL)`. It also supplies the platform-specific errno reset
needed to distinguish a `readdir` error from end of stream. Unsupported operations
return errors. There is no check-then-rename or ordinary-overwriting-rename fallback.

The artifact and cohort owners retain their existing path-based publication
semantics, including `AT_FDCWD`. The guard journal retains its descriptor-relative
directory walk and publication. Adding a wrapper does not turn path-based callers
into descriptor-confined callers. No owner currently requires `RENAME_SWAP`.

Private Darwin storage receives an additional check on the held file descriptor:
the volume must enforce ownership, its extended ACL property must be absent, and
full relevant inode metadata must remain unchanged across the query. Errors are
rejections. The helper never clears an ACL. This gate is attached to existing
private directories, retained members, private REA reads and the final flock
descriptor. Public checkpoint input reads retain their previous admission policy.

The flock descriptor is checked before waiting for the lock and after acquiring
it. The latter check also reopens the current root with `O_DIRECTORY|O_NOFOLLOW`
and compares its identity. Every blocking asynchronous check owns a `File`; raw
descriptor integers are not carried across an await boundary.

The complete macOS test build exposed a pre-existing platform mismatch:
`rea_evidence_checkpoint_order` is portable, but its pure string `array_index`
helper was Linux-only. Only that pure helper becomes portable. The three tests
which depend on the Linux native parser stay Linux-only, and a separate portable
sidecar/index-boundary test is added. The parser itself is not enabled on Darwin.

The current REA source ledger was regenerated with the repository's official
assembler. Only `runtime.source_files` and `runtime.source_manifest_sha256`
changed. Tool rows, summaries and historical qualification fields were asserted
identical. The check reports `raw_reference_authenticity=NOT_REVERIFIED`.

## Evidence and boundaries

The test machine uses macOS 26.6.2, build 25G83, arm64 and an ownership-enabled
APFS volume. The compiler is Rust 1.98.0, cargo-nextest 0.9.143, and Python 3.9.6.
Repository CI instead specifies Rust 1.95.0 and nextest 0.9.137. This local
qualification does not substitute for that CI matrix or its all-features,
all-targets, Clippy and release gates.

| Layer | Observed result | Exact scope |
| --- | --- | --- |
| Native primitive probe | PASS | Real file and directory `File::sync_all`, explicit `F_FULLFSYNC`, exclusive rename, and post-rename parent sync on this APFS volume |
| Standalone storage harness | 28/28 PASS | 102 subprocess records; exclusive races, crash points, injected failures, replay, confinement and complete-byte inverse |
| Standalone privacy harness | 11/11 PASS | Real explicit/inherited ACLs, absent ACL, observed zero-entry normalization, and a native non-filesystem descriptor error |
| Actual Runtime owner subset, earlier two attempts | 44/45 PASS each | Fixture used a `/var` symlink, then mixed physical and logical source/root spellings; both refusals were preserved |
| Actual Runtime owner subset, final | **45/45 PASS** | Actual artifact, cohort, guard journal, private readers and sidecar; 2114 unrelated tests skipped |
| Linux owner regression | **39/39 PASS** | Independent Rust 1.95.0 / nextest 0.9.137 run; QR commit `f8fef63c` plus the exact 13 Rust files from this port; 2524 unrelated tests skipped |
| Current source ledger | PASS; 29/29 tests PASS | Source projection consistency only; historical raw references were not reauthenticated |

The final actual-owner run took 153.139437291 seconds including the incremental
build and 13.899 seconds in nextest. Its 82,407,488-byte test binary has SHA256
`d8d6c66120f335585bca832397f9421a4ec100def0675263c46b151a0381687d`.
The final standalone binary has SHA256
`69e013d6c41376153579e6effbdac26b9f5c1b29f624f3213977b0148d24be35`;
its build took 0.28857425 seconds, storage checks 1.70317225 seconds and privacy
checks 0.911582375 seconds. These are measured process/test times, not a claim
that earlier builds, source preparation or review had zero cost.

The independent Linux run used the complete 623-file manifest in
`evidence/linux/source-complete-manifest.json`. Every Rust file changed by this
port matches its candidate digest. The starting tree also contains the separate
QR change at `f8fef63c51564386f16c7b07d9b0eda1829a8b04`, and 73 original base
compile-time fixtures were restored. This is a combined-source regression, not
an exact build of this PR alone. The noncompiled REA ledger was excluded; its
combined-source projection still needs regeneration if both PRs are merged.

Linux compilation took 441.714459840 seconds. The final nextest driver took
40.104364498 seconds including locked registry metadata preparation; the 39
tests took 11.081 seconds. Its 100,877,512-byte test binary has SHA256
`9a5bf043d44c3ec238b5aaa1ab7aa638c9532b4034ddc9dc7050395094bce363`.
The full file set, file digests and binary digest were unchanged after testing.
An earlier offline metadata attempt failed before running tests; the successful
driver allowed locked registry downloads. The original failures and cancellations
are recorded in [LINUX_QUALIFICATION.md](LINUX_QUALIFICATION.md) and the evidence.

The final test receipts, source manifest and binary hashes are the authority for
the exact candidate used. `runtime_patch_manifest.json` binds every production
file to its base and candidate digest. `runtime_portability.patch` is reviewable
against the fixed base. The standalone copy of `weight_atomic_publish.rs` must
be byte-identical to the production helper; the package verification checks this.

### Storage cases

The 28 storage checks include full original-source preservation and exact inverse
restoration; seven real SIGKILL points; six injected EIO/ENOTSUP barriers; a
noncooperating source writer; a noncooperating destination creator; parent-inode
and parent-symlink replacement; cross-process flock; five retained-state tamper
cases; and three eight-process exclusive-publication races. Each race admits one
winner and leaves all seven losing sources intact. One check groups nine smaller
syscall/permission/budget assertions. These are bounded synthetic fixtures.

The standalone harness demonstrates one storage recovery protocol. Actual owner
tests separately cover their own protocols: the guard journal deliberately keeps
an interrupted evaluation unverified, even when a fresh evaluation could pass.
The harness's resumed storage request must not be substituted for that rule.

### Privacy cases and the observed counterexample

On the real APFS filesystem, a 0700 directory carrying an inheritable `everyone`
ACE produced a new 0700 directory and 0600 file that inherited additional access.
Both modes stayed unchanged. The new helper rejects the root and inherited
objects. A zero-entry ACL setter on this APFS volume normalized to *absence*;
the test independently queried the kernel before deciding the expected result.
The helper accepts absence, rejects an explicitly present property even if empty,
and rejects API errors. A socket descriptor exercises a real kernel error.

The ignore-ownership flag is checked using the SDK/libc constant and was absent
on the observed volume. No ignore-ownership volume was mounted for a negative
test. No other user's access was exercised, and no operating-system permissions
outside disposable fixtures were changed.

## Reproduce in an isolated checkout

Apply the patch only to the pinned base, or use this PR's source tree. Do not point
the qualification scripts at a controller's state directory or a real checkpoint.
Both Python runners require a new, nonexistent fixture directory and create only
synthetic content beneath it.

```sh
cargo +1.98.0 build --locked --manifest-path docs/qualification/wsp-darwin-publication-20261204/Cargo.toml
```

Run `run_qualification.py` and `run_privacy_qualification.py` with `--binary`
pointing to that crate's `target/debug/hepta-darwin-publication-qualification`
and `--root` pointing to distinct new child directories of an isolated private
temporary directory. The privacy runner is Darwin-specific. These commands use
the qualification crate's own lockfile; they do not build the Runtime owner.

For actual owners, run from the Runtime repository with `umask 022`:

```sh
cargo +1.98.0 nextest run --locked --no-default-features --lib \
  -E 'test(/^mcp::weight_artifact::/) | test(/^mcp::weight_guard_journal::/) | test(/^mcp::weight_atomic_publish_tests::/) | test(/^mcp::rea_files::rea_files_tests::/) | test(/^mcp::rea_evidence_file::checkpoint_order::tests::/)' \
  --test-threads 1 --retries 0 --no-fail-fast
python3 scripts/rea_compatibility_ledger.py check-mapping
python3 -m unittest discover -s tests -p rea_compatibility_ledger_tests.py
```

The initial reduced build archive omitted
`scripts/rea-source-map-content-reference.mjs`, which an existing test embeds.
That exact tracked file was restored from the base commit; it was not mocked or
modified. `build_inputs_manifest.json` records its digest. Failed build and test
attempts are retained as failures, not counted as passed checks.

## Remaining scope

Worker admission in `weight_config.rs` and worker-record publication in
`weight.rs` still have separate Linux-only contracts. This change does not make
the Python worker protocol portable or qualify all WSP entry points on Darwin.
There is no deployment, service restart, controller replacement, or live model
switch in these results. Artifact restoration publishes verified original bytes
as a separate immutable artifact; a running model's pointer is not switched.

Real process crashes and injected sync errors are not physical power cuts. The
observed APFS volume does not qualify every Darwin filesystem, remote mount, or
storage device. x86_64 SDK preprocessing verifies the FFI symbol spelling, but
only arm64 executed the helper. The retained metadata checks address ordinary
concurrent mutation; they do not establish a complete defense against a malicious
same-UID actor capable of restoring metadata or controlling the process.

See [DESIGN.md](DESIGN.md), [official_sources.json](official_sources.json), and
[official_acl_sources.json](official_acl_sources.json) for the source-level
reasoning. Exported evidence replaces operator home prefixes and the Linux host
name with explicit placeholders and records both captured and exported hashes; model bytes
are synthetic and no private trading data are included.
