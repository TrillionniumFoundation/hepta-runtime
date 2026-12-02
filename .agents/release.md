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

## Common native source qualification

`.github/workflows/hia-common-native-integration.yml` reaches exact candidate
heads on `main`, all `codex/hia-*` branches, and relevant pull-request source
changes. Automatic events select only the reviewed current tuple in
`.github/hia-common-source-tuple.json`. An absent distribution or unequal
Runtime/Hepta catalog bytes produces a retained `HOLD`, without selecting a
historical compiler or distribution. Manual dispatch still requires both full
commits and labels a retained historical tuple separately. Source admission
records the Runtime commit/tree, the selected Hepta and distribution identities,
the tuple file digest, and the separate unexecuted installed acceptance scope.

After admission, the actual distribution must have the selected source as its
sole parent. The historical six-field bootstrap manifest retains its original
add-only bootstrap-directory relationship and complete inventory checks.

The current nine-field manifest has a separate strict reader. It allows changes
only to the thirteen declared bootstrap/frontend publication paths, preserving
every other frozen Git entry and all inherited historical evidence. It checks
every physical file and directory, modes and Git blob identities, reconstructs
the complete native source manifest from frozen source bytes, and binds both
frontend executables to their fourteen source inputs and all nine bootstrap
inputs. Foreign producer paths are retained references only; they are never
opened or treated as fresh execution evidence. Staging still copies every
admitted native source and initial executable, enforces modes 0400/0500, and
independently reads the staged bytes again.

Both readers establish source and artifact custody only. The native prebuild
must freshly reconstruct all seven roots and the entry before the cold
180-second plus 3-second cleanup gate, post-cold build, 1800-second release
owner, language witnesses and real MCP/SSH campaign. Their original checks and
deadlines remain mandatory. Updating the current F/D tuple does not inherit
qualification from a historical source or from source derivation. These
helper/hosted-Worker checks do not qualify a whole native Worker or an installed
running image; those require their own exact-source execution records.

## Current native installation and lifecycle

`.github/workflows/hia-current-native-campaign.yml` consumes the reviewed Hepta
commit, tree and complete shared catalog in
`.github/hia-current-native-source.json`. It uses the current committed
seven-root and derived-frontend distribution profile. The historical add-only
F/D workflow above remains unchanged and retains its own outcome.

The campaign runs the existing public-default/explicit-false build and installed
consumer, followed by its existing published-job lifecycle consumer. Both use
one temporary SSH endpoint owned by the campaign, which stays available until
the lifecycle consumer has reconciled its original jobs. The lifecycle receives
the exact successful parent report digest and re-reads the same package,
compiler, cold report and installed role bytes. Failed or incomplete parent
acceptance cannot launch the lifecycle phase.

The aggregate workflow has a six-hour observer limit for these complete
campaigns. Existing cold, release, installation, launch, cancellation and client
deadlines inside the original consumers are unchanged. The archived evidence
preserves executable modes and original reports while excluding ephemeral SSH
private keys. Neither workflow activation nor reader controls count as passing
installed execution, historical F/D qualification, whole-Worker replacement or
production deployment.

## Current installed native candidate

The hia-committed-native-campaign.yml workflow consumes the separate explicit
current tuple in .github/hia-current-native-candidate.json. This profile uses
the committed seven roots and derived native frontend. It leaves the historical
source-F/distribution-D reader and its add-only relationship unchanged.

The tests/hia_committed_native_campaign.py owner first requires the exact Runtime
commit, frozen Hepta commit/tree, byte-identical native and Runtime catalogs,
and complete deployment tool contract. It runs the existing current acceptance
and original-job lifecycle scripts unchanged, on the same installed package.
Its temporary SSH owner remains alive across both consumers, and cleanup errors
keep the combined result at HOLD. The parent report is passed by complete SHA256
and read back after lifecycle verification. Exports contain the exact admitted
controller, Worker and service image bytes; private SSH material is excluded.

The original cold 180-second plus 3-second cleanup, component, release, Worker
and lifecycle deadlines remain unchanged. Aggregate campaign observers are
12 hours for installed acceptance and 135 minutes for lifecycle; hosted CI has
a separate 330-minute step ceiling and reserves time for cleanup and artifacts.
A hosted ceiling, missing prerequisite, failed child or unconfirmed cleanup is
not a qualification. The same command can use an already authorized same-host
SSH target under the existing durable operator on a named Linux host.

Neither adding this workflow nor a component control pass qualifies its pinned
pair. Qualification requires retained PASS reports from both actual consumers
and their combined owner, with all source and installation identities intact.
It does not replace all 136 general Runtime routes, qualify the historical 1146
protocol, activate production services, or establish a whole native Worker.

## Complete native evidence transport

The native collection job keeps its original 15-minute limit. After the original
`original-native.json` seal has been produced, the current transport preserves
every regular file, directory and permission in one zstd TAR, independently
decodes and compares every member, and binds the transport to the unchanged
native seal, invocation and exact current Runtime source. Packing and restoration
each have a 60-second owned process deadline with 3-second cleanup.

The workflow passes the resulting transport seal digest to all eight original
groups and the final join. Each receiver restores a fresh complete native tree
and then runs the existing original native admission without changing its
source, location, file, directory, recipe or evidence checks. A transport receipt
alone grants no native or Rust qualification. Unix fixture links and special
files remain inside the original complete fixture archives; the outer admitted
tree must contain ordinary files and directories. Complete original recipes,
source reads, child budgets and enclosing job limits remain unchanged.

Failed transport keeps its original native admission diagnostics and any partial
archive; it cannot advance the downstream original groups. The final-machine
compression experiment is a sizing and byte-preservation measurement, not a pass
for this native collection job. The complete current invocation must execute.

## Manual private release artifact

`.github/workflows/release.yml` has only `workflow_dispatch`; pushing a version
tag or a normal commit does not trigger it. It uses `contents: read` and checks
out `github.sha` with persisted Git credentials disabled.

On the selected source revision it:

1. Installs Rust 1.95.0, cargo-nextest 0.9.137, and the integration test tools.
2. Runs the locked all-target, all-feature Rust suite in isolated processes and
   the descriptor-relative file capability checks.
3. Builds the Linux `hepta-runtime` and `hepta-runtime-jobctl` release binaries
   with the default features and records their SHA-256 digests.
4. Packages both binaries and the tracked `deploy/` files. The manifest binds
   the artifact to the source commit and tree, Cargo.lock digest, compiler/Cargo
   versions, build command, and each staged file's digest, byte count and mode.
   A tar archive preserves executable permissions.
5. Retains the tar archive and manifest as the workflow artifact
   `hepta-runtime-linux-<source SHA>` for seven days.

This is source-bound packaging on one Linux runner, not a six-platform release
matrix or a deployment receipt. It does not publish to crates.io, npm, the MCP
registry, GitHub Releases, or a Homebrew tap. It does not install the artifact on
an operator host or change active services.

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
