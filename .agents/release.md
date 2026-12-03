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
sole parent. The existing complete distribution reader still requires its
original add-only bootstrap-directory source relationship. It does not admit a
current Hepta source that already contains that directory by deleting or
weakening this historical condition. The native prebuild, cold 180-second plus
3-second cleanup gate, post-cold build, 1800-second release owner, language
witnesses and real MCP/SSH campaign retain their original checks and deadlines.
These helper/hosted-Worker checks do not qualify a whole native Worker or an
installed running image; those require their own exact-source execution records.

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

## Fresh Agent on the same installed physical endpoint

The physical observer can explicitly select the existing fresh CLI Agent and
then the independent loaded-byte observer before its owned SSH endpoint closes.
This selection requires the Codex executable, model name and the original outer
work budget. There is no additional default budget. One absolute deadline starts
at physical entry and bounds the original acceptance, lifecycle and both optional
phases. Each original consumer keeps its own limits, including the Agent's
1800-second model window, 192 tool calls, 180-second restart observation and the
loaded observer's original 180-second RPC and 3-second cleanup windows. Exhausted
outer time prevents a successor phase and retains `HOLD`.

All phases select the same `.github/hia-current-native-source.json` admission.
The Agent re-reads the successful installed acceptance, complete package, cold
compiler inputs and installed roles, and compares all three complete tool
catalogs. Each successor receives the exact prior report digest. The physical
owner retains and rechecks acceptance, lifecycle and Agent report bytes, and
keeps the original four-field installation result separate from additional
stage reports. The loaded observer proves the original Agent candidate's actual
executable bytes without a second model turn.

The separate fresh-owner consumer remains a distinct installation/state test and
requires its complete successful physical parent, including confirmed cleanup.
Protocol controls, synthetic sequencing receipts and any earlier source-specific
success do not qualify the current installation, a real model task, whole-Worker
replacement or the held-out maintenance comparison.

## Owned native prerequisite scheduling

The original native preparation job keeps its fixed compiler
`d3e2c90173cf733e42b299d0c4274df4b593a12f` and 15-minute enclosing deadline.
After the exact checkouts, one foreground process owns the complete command
graph with pidfds and a child subreaper. The unchanged materializer, the original
current-source controls, isolated venv creation and original toolchain pack can
overlap. Pip still reads the original qualified requirements only after complete
materialization and venv creation have succeeded.

The unchanged native preparation waits for every original prerequisite. Its
fresh complete source-map checks, 180-second cold work plus 3-second cleanup,
native image construction, controls and source transport remain intact.
Any failed prerequisite, interruption, descendant left alive or exhausted owner
deadline prevents successor admission. Every original command retains its full
stdout, stderr and exit status; the current scheduler receipt grants no
historical, native or Rust qualification. Artifact retention stays in the same
15-minute job. The complete original invocation still has to execute.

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
