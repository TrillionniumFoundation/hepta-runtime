# Hepta Runtime

Rust owns the MCP server, policy checks, native filesystem and artifact operations,
and durable process lifecycle. Optional document, remote-operator and model routes
also use Python helpers; Ghidra/JADX routes use Java. Those configured engines are
part of their routes even though the primary application is a Rust binary.

## Repository guide

| Area | Purpose |
| --- | --- |
| `src/`, `Cargo.toml`, `Cargo.lock`, `vendor/ruzstd/` | Current Rust crate, embedded Python/Java helpers and patched decoder |
| `deploy/`, `config/`, `workers/weight/` | Deployment assets, configuration and optional model worker |
| `tests/`, `scripts/`, `.github/` | Regressions, independent references and build/release workflows |
| `tools/cloud-compute/` | Colab/Kaggle orchestration and offline tests |
| `tools/x230/20261028`, `20261029`, `20261030`, `a27` | CI qualification harnesses and pinned resource sampler |
| `docs/`, `experiments/`, `qualification/` | Architecture, retained evidence and reproducible research |
| `archives/` | Exact Git history indexes for retired source copies and campaigns |

See [repository layout and language boundaries](docs/REPOSITORY_LAYOUT.md) and
[the cleanup audit](docs/audits/repository-cleanup-20261115/README.md). The complete
pre-cleanup tree remains in Git, with per-file source commit, path, blob and mode
records for every retired file.

## HIA language tools for agents

The optional [HIA agent-native integration](docs/HIA_AGENT_NATIVE_MCP.md) exposes
twelve typed MCP tools through the default build contract, including the keyed
`hia_slot_status` observation. The separately selected `c703-native-v1` build
keeps its original eleven-tool contract. Configure a pinned worker using
[the installation template](config/hia-worker.example.json), then begin with
`hia_describe` and `{"section":"manifest"}`. The returned definitions, examples,
backend profiles and proof scopes let an agent discover the installed language
before authoring code. The tools remain disabled without that configuration.

The agent selects program changes and machine plans; `hia_emit` uses the HIA
direct machine-code backend without an implicit profitability optimizer, LLVM
code-generation fallback or external assembler fallback. Verification, emission,
measurement and adoption have separate receipts and claims. Repeat unchanged
requests to observe their existing operation after an uncertain response.

The default provider uses a configured Linux worker and emits x86-64 machine
code with ELF objects or shared images. Explicit ARM64 object profiles also
deliver finite macOS or Android objects; those object-only profiles stop before
target linking, loading or execution.

Separate operator selections expose additional finite execution routes.
[Ordinary macOS ARM64 scalar slots](docs/HIA_MACOS_SCALAR_ORDINARY_SLOTS.md)
select the four-tool `macos-arm64-scalar-executable` contract for pure wrapping
scalar programs. The `linux-owned-native-v1` contract has fourteen tools,
with four read-only tools enabled under its `observe_only` operator access.
The independent Linux-resident Android scalar adapter exposes
`process_android_scalar_call` and `process_android_scalar_observe` for its
pinned device installation. Each route has its own program domain, installation
identity and execution qualification.

Read the installed manifest's target, backend and validation resources before
authoring a program. Portable Core source needs an admitted backend, ABI and
runtime for each target. The standard worker path is Python-hosted; native
helper selection alone does not establish a wholly native worker. See the
integration guide for exact source, installation and qualification boundaries.


## HIA rewrite coverage

Run the current source audit from this repository:

```sh
python3 -B scripts/check_hia_rewrite_coverage.py
python3 -B scripts/check_hia_rewrite_coverage.py --require-source-complete
```

The audit reads the production tool declarations, the complete retained native
registration and its migration binding. It checks each direct HIA owner against
its recorded source identity and includes newly added production tools in the
remaining work. The second command returns 2 while source coverage is incomplete;
invalid source identities return 1. Both CI lanes and the local qualification
runner execute the source audit and its regressions. Native execution, installed
routing and old-owner retirement retain their separate qualification gates.

## Concurrent execution

Independent requests have no Hepta Runtime execution-count ceiling. SSH,
durable-job I/O, search, document and artifact workers, PTYs, model workers,
metadata queries and audit synchronization no longer reserve fixed global or
per-host execution slots. `effective_config` reports
`limits.concurrent_execution: "unbounded_by_runtime"`.

Same-operation reconciliation, shared-store transactions and original-child
cleanup still preserve their owners. Data size and retained-history quotas are
separate from concurrent execution. See [Concurrency policy](docs/CONCURRENCY_POLICY.md)
for the removed gates, preserved invariants and external transport boundaries.

## Native artifact and weight integration

The [unified REA/runtime integration](docs/rea-native/UNIFIED_RUNTIME.md) combines
the native runtime owner and R9/R10 concurrency work with large GGUF/safetensors
directories, bounded tensor reads, ZIP application-container indexes, pinned
GNU analyzers, JADX and versioned Ghidra providers, native JS/TS AST inspection, bounded
Rust CDP browser capture, immutable native weight patches and a scoped Rust F32
Linear forward operator. Each report states its coverage and identity scope.
Native artifact operations work without a resident Python model or Node REA process.
Operator-mode durable jobs retain the existing Python launcher and runner.
Ghidra/JDK and Chrome remain explicit engine dependencies for their routes.

- [Verified native analysis increment and evidence](docs/rea-native/NATIVE_ANALYSIS_INCREMENT_20261104.md)
- [Static providers and original-job lifecycle](docs/rea-native/STATIC_PROVIDERS.md)
- [Versioned Ghidra function analysis and decompilation](docs/rea-native/GHIDRA_ANALYSIS.md)
- [Native JavaScript/TypeScript and Electron AST observations](docs/rea-native/JAVASCRIPT_AST.md)
- [Local browser capture through the existing job owner](docs/rea-native/LOCAL_BROWSER_CAPTURE.md)
- [Exact native weight artifacts and restoration](docs/weight-runtime/NATIVE_ARTIFACTS.md)
- [Native F32 Linear calculation and independent comparison](docs/weight-runtime/NATIVE_LINEAR.md)
- [Native semantic replay joined to exact continuation certificates](docs/weight-semantic-certificate.md)

The [frozen REA 6.8.0 compatibility ledger](docs/rea-native/compatibility/README.md)
tracks all 229 upstream tools, their implementation scope and remaining behavior
gates. CI checks its source bindings and mapping consistency; complete upstream
behavioral parity remains OPEN.

Use the CI's isolated runner for the full runtime suite:
`cargo nextest run --locked --all-targets --all-features --test-threads 1 --retries 0 --no-fail-fast`.
Some historical tests intentionally modify process-global state and require
separate processes. The pinned toolchain, CI gates, and manual Linux artifact
packaging are documented in [CI and private release validation](.agents/release.md).

## Weight-space research workbench

The optional `hepta-weight` domain runs a resident CPU model under the existing
process owner. It supports internal probes, temporary causal interventions,
bounded numerical analysis and exact typed weight patches. Candidate artifacts
retain base/backend identity, realized dtype changes and costs.

- [Enable profiles and use the six MCP tools](docs/weight-runtime/RUST_OWNER.md)
- [Compose probes, SVD and writer-column edits](docs/weight-runtime/ANALYSIS.md)
- [Python worker protocol and model adapters](workers/weight/PROTOCOL.md)
- [Implementation qualification and closed defects](docs/weight-runtime/QUALIFICATION.md)
- [Separate frozen paired evaluation](experiments/weight/evaluation/README.md)
- [Public MIT Qwen reconstruction and measured mechanism replay](experiments/weight/mit_replay/README.md)
- [Fresh complete-episode NDU comparison with an HIA arithmetic core](experiments/weight/paired_ndu_gate_20261217/README.md)
- [Pinned WSP toolkit reproduction and controlled editing comparison](experiments/weight/toolkit_reproduction_20261217_77ebb/README.md)

Profiles default to disabled. The research worker does not train, replace an
active checkpoint, grant production eligibility, or place an order. Confirmation
outcomes and production selection remain with their existing independent owners.


**Current capabilities:** [CHECKPOINT_LIFECYCLE.md](docs/CHECKPOINT_LIFECYCLE.md) describes the native, pinned Linux checkpoint API with bounded thread groups and separate stopped-restore/resume actions. [PROTECTED_AND_COMPLEX_PARITY.md](docs/PROTECTED_AND_COMPLEX_PARITY.md) covers native protected PDFs, explicit certificate anchors, complex workbooks and inode-preserving patches. Earlier failed/withdrawn experiments remain historical evidence, not the status of the current implementation; exact installation is established by its dated receipt.
Policy-enforced, multi-host MCP runtime for durable process execution, interactive PTYs, read-only hardware/service/network inspection, and exact administrator-approved privileged actions.

This project is derived from [Muvon/octofs](https://github.com/Muvon/octofs) at commit `37b5d3d02be511bae86d91fa980996a5fe257d7b` under Apache-2.0. See the [original Octofs documentation](https://github.com/Muvon/octofs/blob/37b5d3d02be511bae86d91fa980996a5fe257d7b/README.md) for upstream reference and [`docs/HEPTA_RUNTIME.md`](docs/HEPTA_RUNTIME.md) for the fork-specific architecture, policy, deployment, and recovery contract.

## Hepta operator deployment

The optional [two-phase process checkpoint API](docs/CHECKPOINT_LIFECYCLE.md) separates memory restoration from explicitly authorized execution; host capability pins remain opt-in.

See [local handoff, restart and format completion](docs/LOCAL_HANDOFF_AND_FORMATS.md) for the current maintenance and parser capabilities, qualified scopes, and local native CLI.

See [native binary/remote document/page/range tools](docs/NATIVE_TRANSFER.md) for the current local replacement APIs and their explicit preservation limits.

See [the v5 native DC-replacement candidate](docs/DC_FUNCTIONAL_V5_NATIVE_CANDIDATE.md) for bounded multi-file UTF-8 reads, configured-host SSH health and durable cancellable search. The [optimized six-host stage receipt](docs/qualification/dc-functional-v5-release-staged-20261013.json) records a staged artifact, not an installed catalog or full replacement. The installed v4 service and Desktop Commander remain active; [the Work handoff](docs/WORK_HANDOFF_DC_REPLACEMENT_20261013.md) lists caller/resume, model-origin, business and recovery/cutover gates.

Current bounded metadata/configuration candidate: [native v6 audit and configuration](docs/DC_FUNCTIONAL_V6_METADATA_CANDIDATE.md). Installed v4 and Desktop Commander remain unchanged; native receipts do not grant full replacement qualification.
Bounded request cancellation: [native v6 facade candidate](docs/DC_FUNCTIONAL_V6_FACADE_CANCELLATION.md), with actual six-host native/facade receipts; ChatGPT model-origin and production cutover remain open.




The upstream Octofs packages do **not** install this fork. Build Hepta with `cargo build --release --locked --bin hepta-runtime` and use the configuration and deployment assets in this repository.

For trusted-account shell, external-PID signalling and temporary sudo, see [Operator mode](docs/OPERATOR_MODE.md). For complete operator output archives and target-owned terminals that survive controller restarts, see [Persistent terminals](docs/PERSISTENT_TERMINALS.md). The isolated default remains separate; arbitrary operator execution is not a sandbox.

Follow the exact source/binary qualification receipts under `docs/qualification/`. Source implementation, a parallel installed service, and a completed Desktop Commander cutover are different states. Preserve DC for existing sessions and rescue; cloud/ChatGPT registration is the final, separately authorized step.

## Durable inventory pagination

`process_list_page` observes the complete private job registry before returning
its first page. Continue the returned opaque cursor with the same host filter;
page limits are independently selectable from 1 to 128, with a 64 KiB response
bound. Only the final page has `inventory_complete: true`. Job metadata remains
an observation; use `process_status` for authoritative live status.

The controller prunes idle snapshots toward a four-entry cache target and
accounts for at most 32 MiB of owned snapshot payload. The entry-count target
does not refuse additional active readers. Strict namespace cursors expire five
minutes after the observation. Captured membership cursors use the independent
`captured-membership-v1` protocol with a five-minute idle lease. Only consuming a
successful complete original-byte validation renews that lease, anchored to when
the validation finished, never the later poll time. Pending polls, completed but
unclaimed results, failed pages and expired observations cannot extend it. The
response reports the lease policy, remaining duration, anchor and renewal count.
Consumption means constructing a successful server response; it does not prove
that the transport delivered that response to the caller.
Expired idle entries are removed on subsequent access.
In-flight entries remain charged until their readers finish. Independent scans
and render operations have no fixed worker admission ceiling, including cold
observations not yet published in the cache. A continuation is bound to its original state root,
host filter and controller-local handle. Expiry, eviction, restart or a detected
source change requires a fresh first page. A fresh first page always rechecks
the source; it cannot silently resume an older observation.

Every continuation reads and hashes all original receipt bytes on every host.
The cache reuses the checked public projection and digest. Filesystem timestamps
and directory content watches do not prove unchanged content; in particular,
Linux inotify does not report writes through an existing shared memory mapping.
Directory names and compact source proofs are admitted against the same 32 MiB
retained-payload budget as public rows. The count guard is derived from the
minimum per-record storage, so inventories above 65,536 originals can proceed
when their actual retained bytes fit. Host filtering reduces retained public
rows after complete schema validation; every original remains covered by the
source proof. Continuations share the immutable name table. Strict namespace
observations check complete membership with one bit per original instead of
allocating another name table.
Source work retains its 128 MiB/five-second chunk budget, 4 MiB + 64 KiB per-record
bound and independent 30-second observation deadline; a refusal returns no
partial inventory.

An initialized controller holding both original lifetime ownership locks uses
`captured_membership`: it briefly shares the registry publication gate while
enumerating the complete member list, then releases the gate before reading
receipt contents. The response reports the membership capture interval and the
separate content observation interval, plus the number of original source
records. New names published after capture are explicitly excluded until a
fresh first page. A publication replacing any captured member invalidates that
observation, including changes to private fields or unselected hosts. Root and
lock-file identities remain pinned and checked; another process cannot gain
this mode by taking its own unrelated process-local gate.
Before renewing a lease, the controller briefly shares the publication gate to
recheck ownership, directory identity and captured-member events, finalize an
already bounded page, and commit its lease. Large page preparation runs outside
the gate. Both preparation and this fence use the exact remaining original
30-second work budget, capped by the original five-second chunk limit. The
worker measures the remaining budget with its monotonic deadline after completion
accounting; displayed milliseconds never grant extra time. Waiting for a caller
to claim a completed result is idle time, and neither consumes that work allowance
nor renews the lease. The controller does not reread the entire inventory while
holding the gate. An expired, invalidated,
evicted or restarted observation is never revived. Renewal does not exempt a
session from the same idle-entry and retained-payload bounds.

Linux captured observations retain a dedicated directory event stream and
reject captured-member events, watch loss and overflow; events for later names
do not alter the frozen cohort. All platforms retain the complete original
byte hashes, safe-file metadata checks and final named-inode fences. macOS has
no directory content watcher in this implementation, so supported publications
also invalidate captured members through the shared writer gate. Neither mode
claims an atomic content snapshot. External read-only observations and roots
without current controller ownership keep `strict_namespace` semantics, where
any membership change requires restarting the observation. These source
semantics do not establish that a previously installed runtime has been updated.

## Native library builds

The default `remote-fs` feature includes the existing SSH/SFTP filesystem backend.
The `hepta-runtime` CLI requires this feature, so its default build and host-key
verification remain unchanged. A trusted native process consumer can depend on
the library with `default-features = false` to omit `russh` and `russh-sftp`.

Without `remote-fs`, local filesystem access and the existing native durable job
owner, original-request reconciliation, policy checks, and system-SSH process
transport remain available. All remote filesystem APIs reject `ssh://` and
`sftp://` operations, including the runtime's descriptor-relative file helper;
they do not interpret those URLs as local paths. The `native` API still requires
the embedding host to validate final-use authorization independently.

`native::execute_or_observe_with_entry` accepts an owned `Send + 'static`
callback and guard. Move the host's owned capability into the callback; the
independent transport owner invokes it immediately before the original SSH
spawn and retains its guard until that original child is reaped, including
after caller cancellation. Reusing an existing binding only observes it and
does not consume the callback or submit another launch.

## Development

For this Hepta checkout, use the pinned Rust toolchain and isolated test runner:

```bash
# Install CI tool versions
rustup toolchain install 1.95.0 --profile minimal --component rustfmt --component clippy
cargo +1.95.0 install --locked --version '=0.9.137' cargo-nextest

# Build both runtime binaries
cargo +1.95.0 build --locked --release

# Run tests
cargo +1.95.0 nextest run --locked --all-targets --all-features \
  --test-threads 1 --retries 0 --no-fail-fast

# Lint (zero warnings policy)
cargo +1.95.0 clippy --locked --all-targets --all-features -- -D warnings

# Format
cargo +1.95.0 fmt --all

# Run locally
cargo +1.95.0 run --locked --bin hepta-runtime -- mcp
```

### Running Tests

```bash
# Library configuration without remote filesystem support
cargo +1.95.0 nextest run --locked --all-targets --no-default-features \
  --test-threads 1 --retries 0 --no-fail-fast

# Specific tests, still isolated by process
cargo +1.95.0 nextest run --locked --all-targets --all-features \
  --test-threads 1 --retries 0 -E 'test(test_view_file)'

# Include output from successful tests
cargo +1.95.0 nextest run --locked --all-targets --all-features \
  --test-threads 1 --retries 0 --no-fail-fast --success-output immediate
```

## Distribution and standalone bridge

Build from a Git checkout so Cargo uses the checked-in `vendor/ruzstd` decoder
patch. The supported Linux artifact is produced by the manual private-release
workflow in [CI and private release validation](.agents/release.md). Ordinary
registry packaging omits the root patch and nested crate, so its file list is
not a supported release contract. Historical retirement reduces that file list
without changing Cargo metadata or the private-release deployment payload.

The [selected private release guide](docs/PRIVATE_RELEASE_INSTALLATION.md)
describes the checked extracted-package operator path and the bundled HIA
source-pair checker. The exact Hepta checkout and actual installation/acceptance
receipts remain separate prerequisites; packaging alone enables no tools.

For a standalone read-only MCP bridge, copy
[`deploy/readonly-bridge/bridge.py`](deploy/readonly-bridge/bridge.py). The existing
`deploy/chatgpt_mcp_bridge.py` checkout entry delegates to that implementation.
Its stdio/HTTP API and the installed standalone service path are unchanged.

## Contributing, security and license

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and the
[Apache-2.0 license](LICENSE). Original Muvon copyright notices remain in derived
source. Upstream package names, installation commands and badges belong to
[Octofs at the imported revision](https://github.com/Muvon/octofs/blob/37b5d3d02be511bae86d91fa980996a5fe257d7b/README.md).
