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

The current source guard uses `current_registry_source_v3`. It retains the full
3385-source v2 binding while adding the separately reviewed 78dc Worker source
selection and documentation. Its 18 controls restore the complete physical v2
predecessor and run the original 18 v2 controls, including the retained 16 v1
controls. Original registry/qualification receipts are not relabelled. All
reference and native-pending lanes run this current guard before Rust checks.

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
original helper pins. It first checks that the corresponding retained scripts,
contracts and source-custody record in the candidate remain byte-identical.
This historical run does not qualify the current shared MCP helper. A separate
step checks the reviewed current helper digest and runs the current HIA catalog,
full-operator facade, gateway-policy and Mac-activation protocol suites. These
are offline protocol checks, not installed-service or platform qualification.

## Private release artifact and current HIA pair

`.github/workflows/release.yml` keeps `workflow_dispatch` and also runs on PRs
that change the release workflow, the private packagers, the installed MCP entry
and qualifier, their source
controls, this release guide or `docs/PRIVATE_HIA_RELEASE_PAIR.md`. Version tags
do not publish a release. It uses `contents: read`, checks out the exact PR head
or dispatched source, and disables persisted Git credentials.

On the selected source revision it:

1. Installs Rust 1.95.0, cargo-nextest 0.9.137, and the integration test tools.
2. Runs the locked all-target, all-feature Rust suite in isolated processes and
   the descriptor-relative file capability checks.
3. Builds the Linux `hepta-runtime` and `hepta-runtime-jobctl` release binaries
   with the default features and records their SHA-256 digests.
4. Packages both binaries and the tracked `deploy/` files. The v1 manifest binds
   the artifact to the source commit and tree, Cargo.lock digest, compiler/Cargo
   versions, build command, and each staged file's digest, byte count and mode.
   The complete materialized source is checked against immutable Git bytes
   before and after the build; the original receipt/stdout/stderr are retained.
   A tar archive preserves executable permissions and is read back before success.
5. Retains the tar archive and manifest as the workflow artifact
   `hepta-runtime-linux-<source SHA>` for seven days.

This is source-bound packaging on one Linux runner, not a six-platform release
matrix or a deployment receipt. It does not publish to crates.io, npm, the MCP
registry, GitHub Releases, or a Homebrew tap. It does not install the artifact on
an operator host or change active services.

The original build/test job retains its 90-minute budget. A separate 45-minute
downstream job verifies that same-run artifact, runs the original current Hepta
source-only cold/language/common MCP gates with the **retained release binary**,
and packages a source-bound HIA pair. The original current-author contract check
and complete captured author source replay also run; the archive retains their
original report and every regenerated source, without granting native-route
qualification. Cold remains 180 + 3 seconds. The separate
sdist/wheel/install/fresh Worker discovery chain uses the original process owner
with 60 + 3 seconds. The new pair archive retains actual Runtime binaries,
complete source archives, wheel and pinned solver wheel, the three native helper
components and relative bundle, current twelve-tool contract and original
evidence. After the original installation owner has completed, the same retained
Runtime binary must pass a separate complete ordinary MCP gate against the actual
installed wheel and relative native bundle. Worker and consumer use a pinned
Python -I -S -B executable entry in an external cwd. Original Worker argv/stdin,
request/profile/key bindings, all loaded Hepta origins, complete installed/native
inventories and original terminal owners are retained. The original lease alone
authorizes consumer execution. Worker, transport and consumer response budgets
remain 120, 180 and 30 seconds within the unchanged outer 45-minute job.
Source MCP and installed MCP have separate reports; byte relocation and fresh
discovery alone cannot promote the installed MCP scope. Installed cold and
combined-profile routes remain unqualified.
Before these gates, a separate fixed 120-second preparation copies the complete
setup-python prefix into a protected task-owned directory. Its initial copy
preserves every file byte and internal relative link. A shared ELF interpreter
with one exact absolute source-prefix library path then receives one explicit
task-copy string derivation to `$ORIGIN/../lib` within the original capacity.
Headers, dynamic entries, instructions and all library bytes remain unchanged;
aliases, duplicates, overlapping ranges and unsupported layouts are refused.
Original/derived ELF bytes, hashes and the exact permitted range are retained.
The private inode stays bound and is protected again before execution. The
mapped comparison recomputes this one executable derivation; it cannot excuse
a changed library or external dependency. Complete source and post-derivation
private inventories are checked. Preparation actually probes original and
copied Python with `-I -S -B` and no loader or
Python environment overrides. Mapped device/inode identities bind libpython and
external system dependencies. This avoids modifying a shared world-writable
toolcache executable while retaining both original `07022` admission checks.
Its raw receipt and refusal controls are retained; preparation is not an
installed MCP result. The original job and component budgets remain unchanged.
Both private-release preparation steps explicitly select
`--derive-timestamp-pyc`, while the preparer's default command still preserves
all copied cache bytes. The original prefix controls run unchanged, followed by
`tests/test_hia_private_timestamp_cache.py`. Only existing stale timestamp caches
that map to the same interpreter's original source files are recompiled, at their
recorded optimization levels, by the actual bound private interpreter. Complete
original cache bodies are retained before any private cache can change. The
separate plan, request, child receipt/raw streams and complete original/derived
cache bytes are included in both original always-upload evidence whitelists.
Source and native-library bytes remain unchanged. Copy, ELF derivation, optional
cache derivation and probes share the original 120 seconds. This explicit
selection still requires that candidate's actual prefix, cold and installed MCP
gates; source controls and copied-byte metadata do not grant those results.
See `docs/PRIVATE_HIA_RELEASE_PAIR.md`. Historical Mac activation and its eleven
tool release-lock protocol are unchanged. Outputs are private Actions artifacts;
the new PR trigger does not deploy or publish a service.

The packaged `deploy/install_hia_pair.py` is an explicit non-root Linux x86_64
operator entry. Its generated INSTALL command binds the independent manifest
digest, complete Git source pair, exact retained binary/solver/native bytes and
already completed local original cold/common MCP report. It can safely unpack a
closed pair archive into a new private directory or check an already unpacked
pair without executing a product. Its private-loopback authorization is separate
from the original GitHub environment admission; neither is silently substituted.
The exact package wheels and native executable bytes are consumed. Genuine local
build receipts are separately retained from historical package receipts.
The original 60+3 installation owner and twenty installed MCP controls, including
120/180/30 component limits, remain required. This new operator command has a
separate 2700-second limit and does not count reused source execution as one
continuous CI gate. Only actual success followed by new-path discovery creates
an inactive profile candidate without host authority or service activation.
The release workflow also executes its archive/identity/cleanup refusal controls
and the distinct private-operator admission suite; no source test grants an
installed-MCP qualification.

The separate explicit profile `installed-primitive-v8-object-v1` is qualified
only after the original complete pair artifact has been retained. Its new gate
readmits the exact source pair, same Runtime binary, original cold, installed
wheel and completed twenty-control helper qualification. It then combines the
three installed helpers with the existing public primitive-v8 native compiler,
using unchanged executable/manifest bytes in a new local native directory.
The actual issued capability projection bounds source formats, Core, target,
plans, proofs and execution. Complete original Worker stdin/stdout, all owners,
module origins, wrong-pin UNKNOWN and controller restart are retained.
The original twenty controls and all component/job limits remain unchanged.
New build and MCP elapsed time is recorded separately. The candidate remains
inactive; it grants no host, lease, object execution, M3 or complete-pipeline
authority. See `docs/PRIVATE_HIA_INSTALLED_OBJECT_COMPILER.md`.

## Explicit four-profile private Python selection

The explicit performance profile `task-private-python-four-profile-v1` is
selected by this workflow candidate. Its own preparation and four-profile CI
qualification remain pending; original prefix failures and cancellations remain
separate recorded outcomes. No measured improvement is implied.
It adds the required `python_prefix` step after the original dependency step.
The original forty-three steps retain their relative order and all four
observer argument tails, object-only scopes, positive and refusal controls,
same-PID ownership, cold 180+3 seconds and job limit of sixty minutes. Preparation
and its source controls consume that same job window; the preparer's copy,
optional timestamp-cache derivation and probes still share its original
120-second limit. No measured improvement is implied by these source changes.

The job uses the same setup-python 3.14 interpreter as the observed source for
a task-owned protected prefix. It runs the original prefix and timestamp-cache
controls, explicitly selects `--derive-timestamp-pyc`, and only after preparation
succeeds adds the private `prefix/bin` to the job's `GITHUB_PATH`. Clearing the
job-local `LD_LIBRARY_PATH` follows the existing release route. No shared
toolcache, host policy, service or credential file is changed.

Each of the four wrapper calls explicitly receives `--python-preparation`
before its original observer path. The wrapper checks the preparation and
inventory bytes, resolves the invoked Python alias through the prepared
symlink inventory, and reads the controller's actual `/proc/self/exe` and
executable/libpython map identities. It then uses the original same-PID exec
with the complete original observer argv. Other shared libraries and the
complete standard-library tree are not continuously rescanned by this wrapper.

After the original controller exits, stable capture joins the selected
interpreter to the three original Runtime configuration files and the exact
raw JobRecords referenced by the twenty-three original owner observations.
These are original requested-executable/configuration/record joins, **not
independent Worker process-map samples**. A missing or changed record,
configuration, map binding or prefix input keeps the explicit capture incomplete.
Both original state/jobs directories remain bound to read-only directory
descriptors throughout the join. Selected owner records are read relative to
those descriptors; directory and leaf identities are checked again after the
final prefix check. Symlink substitution, replacement, open or read failure
retains an incomplete capture, and this join closes only its own descriptors.
The original default wrapper and outcome APIs remain available without this
selection; the new workflow explicitly requires the frozen prefix join in all
three original outcome consumers.

Always-upload evidence includes preparation, source/private inventories, loader
original/derived ELF records, original/derived cache records and compiler
streams, controller receipts, original MCP reports/streams and the bounded
selected raw owner records. It excludes the whole private prefix, disposable
SSH keys/configuration and unrelated owner inventories. The existing
capture-only workflow controls remain checked through an exact inverse
projection to the frozen original workflow digest; this performance version
has additional selection and negative controls. A stable capture, prefix
selection or source-control result does not grant native execution, installed
MCP, complete-language or production authority.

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

## Explicit installed M3 successor and process observation

The current Hepta source and unselected default Worker identities are read from
`config/hia-source-pair.json`. The packager binds that exact source commit and
its Git tree, and each qualification retains the Runtime commit containing the
manifest. Read the public tool count and catalog identity from the same manifest;
this guide does not carry a second source or tool-count authority.

The separate `hia-installed-m3.yml` job builds the original cold, M0, M3 and
Core lineage in the same job, prepares a fresh package, and admits only the
explicit `installed-module-m3-native-core-object-v1` Worker. It retains original
compiler stdin, actual Worker owners, source origins, controller restart and
fresh-Worker replay. Its own complete outcome is required. Existing four-profile
workflows and their component budgets remain intact. See
`docs/HIA_INSTALLED_M3_PROFILE.md` for the new source and installed boundaries.

The optional `private-full-operator-observe-original-v1` facade uses a separately
pinned complete upstream catalog and routes `process_observe_request` to the
original legacy process owner. Its preparation joins original build/source and
configured owner files; actual catalog and installed-owner qualification remain
required. The existing release source stage runs its refusal controls. See
`docs/PROCESS_REQUEST_OBSERVATION_PAIR.md` for its explicit admission inputs.

The release catalog stage now explicitly selects
`private-full-operator-observe-original-current-v1`. Its v2 pair pins the complete
115-tool catalog observed from the original 4a release and projects the exact
current 50-tool original-owner route, 69-tool native views and 110-tool retained
composition, preserving all 41 computer/DC definitions. The separate observation
tool makes the optional public view 111; none of these counts is interchangeable.
The two new required idempotency keys and all seven complete definition changes
are retained. The old v1/v11/v12 profiles and cloud allowlists remain unchanged,
including the default historical SDK selection. New source, binary and installed
owner qualification are not inherited from that captured catalog. See the
versioned inputs, full hashes and explicit current selection in
`docs/PROCESS_REQUEST_OBSERVATION_PAIR.md`.
