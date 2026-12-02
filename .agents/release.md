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

The common qualification observer explicitly uses the runner's existing
noninteractive authority for `strace` when observing the non-dumpable native
fault controls. It does not change sudo policy, ptrace policy, the native target's
ordinary account, or the native dumpability controls. The root-owned tracer and
sudo executable are pinned before and after execution. The trace is an ordinary
account-owned file, and the native entry receives the original four-item
environment. An unknown extra environment item remains a rejection. The
observer records only the caller's environment key names and known sudo keys,
removes them from the traced entry, and then supplies the four fixed values.
This covers machine-image variables restored by sudo/PAM without reading or
retaining their values. Later readback validates the retained key list and
command independently of the reader's own environment. The actual
controls verify the ordinary target's UID/GID, zero effective/permitted/ambient
capabilities, the literal empty-path descriptor execution, and termination of
both entry and child after timeout. Default direct tracing remains available
and continues to reject opaque descriptor paths.

The waited sudo supervisor and the native entry have separate recorded PIDs.
The supervisor PID is an external observer capture; the native entry PID is
independently bound to the complete execution trace and native owner receipt.
Authorized tracing never converts an incomplete, opaque, timed-out, or foreign
execution into acceptance, and all original native deadlines remain unchanged.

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
