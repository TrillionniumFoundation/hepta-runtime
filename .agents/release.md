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
- Both jobs also select the exact current Hepta source from the admitted Runtime
  tuple and construct its Worker encoder through the original seven bootstrap
  inputs and sixteen native calls. They explicitly run the ignored
  `native_admission_errors_match_the_original_rust_owner` test in both feature
  modes, with zero retries and an empty test selection treated as failure. The
  complete construction records and Rust output are retained. This component
  differential does not replace cold, release, installation or MCP qualification.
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
sole parent. The reader admits two explicit profiles. The historical profile
keeps its original add-only bootstrap-directory relationship. The current
source-derived profile admits exactly thirteen declared delivery paths from a
source that already contains its preceding delivery; every other source path
and all six retained historical records must remain unchanged between F and D.
It checks the complete delivered bytes and Git modes, native source manifest,
exact frontend source inventory, root derivation and entry binding table.
These transport checks do not grant construction or execution qualification.
The native prebuild, cold 180-second plus
3-second cleanup gate, post-cold build, 1800-second release owner, language
witnesses and real MCP/SSH campaign retain their original checks and deadlines.
These helper/hosted-Worker checks do not qualify a whole native Worker or an
installed running image; those require their own exact-source execution records.

Current historical preparation supplies the original inode reader with its
complete 1,539-source input. The current catalog relation reproduces all source
bytes before the private copy restores the retained binding and public builder.
Only the explicitly reviewed catalog validator and SSH native source tuples are
omitted from that historical copy; their full current identities remain in the
source inventory. Unknown members, mixed tuples, changed modes and changed
reference bytes are refused. The migration target follows the independently
reviewed main source, while a separate two-file relation supplies the old
migration reader with its exact original inputs. These mappings preserve the
original readers, assertions and budgets and do not qualify current products.
The provider and runtime configuration reference relation also restores three
complete preimages required by the frozen 131-path reference authority. The
unchanged deepest reader still checks its entire original reference domain;
the current provider and configuration remain subject to current Rust tests.


The post-cold language and MCP consumers derive their exact installed tool
inventory from the selected source's cold-source-bootstrap recipe and its full
source authority. The additional `hia-release-set` publication is therefore
admitted only when that frozen recipe declares it. The build receipt must bind
the exact recipe stage count, tool inventory, file sizes, digests and published
modes; a self-consistent output manifest cannot choose extra or missing roles.
The required consumer roles and original native budgets remain enforced.

The MCP consumer selects the format from the exact Git source's build plan when
that file exists. Historical sources without it retain the original ordinary
package path and its admitted `hia-release` recipe role; removing a tracked plan
cannot select that historical path. A collection uses its source-bound `hia-release-set`
role and complete upstream format reader, including canonical member and volume
ordering, digests and terminal bytes. The reader admits at most four 256 MiB
volumes and a 128 KiB collection manifest; the ordinary-package limit remains
256 MiB. After collection installation, all members are compared with the complete package,
including bytes, modes, owner and single-link identity. Verification executes
the checked installed successor and repeats the member readback. Both native
operations retain their original 180-second deadlines.

The cold observer explicitly selects the original ordinary runner account and
captures all of that caller's resource limits before invoking the external
observer through sudo. Only that observer and its detached strace process retain
ptrace privilege. Strace's named-user mode executes the native entry with the
original UID, GID and supplementary groups; the observer restores the original
limits and still supplies the same four-variable native environment. This lets
the original six non-dumpable fault cases remain intact while collecting their
actual empty-path execveat strings. Opaque pointer arguments remain inadmissible.

The privileged observer holds its new evidence directory open, writes and
publishes only through that descriptor, and passes strace a path through the
observer's proc descriptor. No evidence descriptor is inherited by the native
entry. Replacing the named directory keeps the result at HOLD. One absolute
three-second external cleanup window covers the native entry and detached
tracer. A dedicated subreaper retains and reaps the tracer without changing any
system ptrace policy. The language and MCP readers explicitly select the same
ordinary account and independently compare its current original resource
limits; a receipt cannot opt itself into the privileged mode. Actual compiled
non-HIA controls retain the original unprivileged refusal, credential/limit
comparison, ignored-SIGTERM cleanup and directory-replacement refusal. These
controls do not qualify a native product or change its 180-plus-3 deadline.

## Fresh current public graph build

`.github/workflows/hia-current-public-build.yml` checks out the exact Runtime
head, runs the complete current source reader, and selects the service compiler
only from `native/public_hia_service_compiler.json`. A changed compiler requires
an explicitly reviewed profile and regeneration of the current native source
binding by its original generator. A missing or mismatched source, profile or
cold receipt fails; this lane cannot select a historical fallback.

Two dependent Ubuntu 24.04 jobs use CPython 3.14.4 and each retain a separate
15-minute hosted ceiling. The first invokes the selected compiler's original
`tools/replay_hia_native_cold.py` with a fresh output. Its native owner keeps the
180-second cold and three-second cleanup limits. The existing adapter keeps
its original stage observers and 756-second outer limit. The second constructs
the separate fixed d3e development bootstrap and invokes the original default
`scripts/hia_native_runtime_mcp_build.py` with no reusable module manifests.
The original builder checks all 325 runtime images, including 151 fresh direct
compiles, 64 fresh service compiles, eight fresh service helper compiles and
eight freshly packed Worker images. Passing source inventory alone is not this
build result.

The graph job explicitly selects the GNU hash layout used by the original
retained health actor. It copies the complete resolved system GNU linker into a
private read-only input directory and builds a small native ELF entrypoint that
executes that exact copy with the default argument `--hash-style=gnu` followed
by every original argument. An original explicit option, including the seed
compiler's `--hash-style=both`, retains its precedence. Only the original build
subprocesses receive this private directory at the front of `PATH`; that
directory contains only `ld`. The native entrypoint preserves the environment
and process identity through `execve`.

The configuration records the full original and copied linker bytes, resolved
paths, modes, version output, native entrypoint, assembly and construction
commands. Its complete manifest is bound to the selected Runtime source and
this workflow run/attempt. The driver physically rereads those inputs before
and after each original bootstrap or graph command and records the exact
command, effective configuration and exit status. The real linker copy must
work with the runner's existing dynamic loader; no replacement library or
alternate linker fallback is selected. Historical source projections and
complete actor byte expectations stay unchanged. Linker configuration controls
do not qualify a compiler or product.

The first job reads the complete cold inputs through `CurrentServiceCompiler`
before archiving every cold file, hidden file, empty directory, original path
and permission mode. The transfer manifest binds the exact Runtime commit/tree,
full source check, service profile, original absolute cold root and workflow
run/attempt. The consumer uses only the dependent job's complete manifest digest
and the same run's artifact. It rejects symbolic or hard links, special files,
duplicates, missing or extra members, changed bytes or modes, and unreviewed
archive metadata. After restoring to the identical absolute path, it executes
the original `CurrentServiceCompiler` constructor and terminal readback again.
All report paths and complete phase archives remain original; transport does
not grant a qualification or rewrite native receipts.

The four CI implementation and contract files are outside the native graph's
source manifest. Their physical bytes and executable modes, the source manifest,
compiler profile and original reader entrypoints are separately checked against
the selected Git tree before the source reader runs and at terminal readback.
Index flags cannot hide a changed input from this check.

Cold failures retain their complete files without a success seal. Build
failures retain the original stdout, stderr and available process receipts.
The fresh graph result does not qualify the complete public runtime, an
installed Worker, a production service, or the historical acceptance lanes.
Those existing consumers and their original deadlines remain separate gates.

## Current installed native candidate

The hia-current-native-campaign.yml workflow consumes the separate explicit
current tuple in .github/hia-current-native-candidate.json. This profile uses
the committed seven roots and derived native frontend. It leaves the historical
source-F/distribution-D reader and its add-only relationship unchanged.

The tests/hia_current_native_campaign.py owner first requires the exact Runtime
commit, frozen Hepta commit/tree, byte-identical native and Runtime catalogs,
and complete deployment tool contract. It runs the complete current acceptance
and original-job lifecycle cases on the same installed package.
Its temporary SSH owner remains alive across both consumers, and cleanup errors
keep the combined result at HOLD. The parent report is passed by complete SHA256
and read back after lifecycle verification. Exports contain the exact admitted
controller, Worker and service image bytes; private SSH material is excluded.

The current D13 workflow explicitly selects `--service-profile job-control-v1`.
The ordinary native package publishes `hia-mcp-service-jobs-v1` separately from
the retained fourteen-route `hia-mcp-service`. The versioned service admits the
operator configuration with its original directory bounds. Before starting it,
the reader binds an exact admitted D11, D12 or D13 commit/tree, normal native release author, all
74 source files, both complete product families, the catalog extension, and
the installed v26 manifest with all nineteen role names. It requires the exact
sixteen public descriptors and rereads every bound input at completion. The
original eleven HIA tools, three audit tools, custody cases, job lifecycle
checks and deadlines remain in force. The additional status/cancel descriptors
alone do not qualify execution of those two routes. Direct commands retain the
`original-14` default; a parent from either domain cannot silently select the
other. No executable is renamed or substituted, and no cwd bound is removed.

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

The current mode-8 installation reader keeps the exact D10
`f021ba67f1bda1c433359304ae729b5e24da8fad`, D11
`53e240fdf392353b3a0a00956d130c9d9e47dbb2`, and D12
`5bf4a0d37461a2d773210c5f062296c7b4e4595c` receipt domains unchanged.
The current candidate selects D13 `527263f6427c0f510907bc140ebc3c776e659262`
with its sole source parent F13 `2dd846a689ba495d6599ac79fb3f5ecae204f3e5`.
Its normal protocol-03 installation recipe publishes the complete capsule-role
union in `worker-capsule-roles-v1`, including the selected root bootstrap under
the logical name expected by the capsule and the four complete Store modules
selected by the normal build plan. Both the embedded entry and all six capsule
manifests name that directory. The ordinary store and retained protocol-01/02
products keep their original paths and bytes.

D13 has a separate exact commit/tree and twenty-five complete Git source
endpoints, including the normal Store build plan. A pinned data relation and
the two complete original byte-inverse functions reverse and replay four whole
source changes. Exact complete-prefix checks recover the prior source-history
reader and supervisor. These operations restore all twenty-four original D12
reader inputs, each with its fixed complete-file digest, before entering the
unchanged D12 relation. That retained relation still reconstructs all fourteen
F11 source endpoints and replays its six changes before the unchanged D11
reader checks its five receipt inputs. The source-history test hooks are never
imported or executed by these readers.

The original receipt-history fixture and whole-author relation still bind the
three native protocol-03 success fields. The adapter validates their exact
types and values, then passes every other field to the complete original
validator. Unknown fields are retained for that validator to reject; the real
native receipt is returned unchanged. The original default report shape is
unchanged when no current receipt generation is selected.

All complete source inputs and both pinned Runtime reader dependencies are
reread at the end of installation and successor admission. Original stdout
ownership, package, installed ELF, source and capsule checks remain in force.
Neither the physical sources nor receipt bytes are rewritten. This source
relationship does not execute a historical suite, qualify installed roles or
Store modules, or grant an installed/public campaign result. Those require the
complete original consumers to pass on the newly selected D13 installation.

## Fresh Agent on the same installed candidate

The independent `tests/hia_current_native_agent.py` consumer requires an actual
passed current acceptance report and its complete SHA256. It binds the same
exact Runtime/Hepta source pair, three tool catalogs, original cold report and
generation files, nineteen installed roles and full package bytes. It starts
the actual native Codex 0.144.1 executable with an explicitly selected model,
records original MCP wire bytes and CLI events, and requires the Agent itself
to use all eleven HIA tools, independently verify its emitted candidate,
evaluate, adopt and roll back its private slot.

The Agent observer retains the original 1800-second model window, 192-call
limit and observed token accounting. Model or monetary costs that are not
known remain unknown. The scalar 256-input functional exercise is not unseen
repository maintenance, NDU evidence, or proof of model training exposure.

After the model exits, a fresh service process must replay an original
request without a new native job. The observer then executes the Agent's same
candidate under a fresh private request key, preserving the original context,
workload, artifacts and remaining budget. One shared 180-second observer
window covers evaluation and full readback of both original and new receipts,
measurements and cost ledgers. Actual native execution must complete every
registered input. The separate final-loaded-byte gate still has to bind the
same release; an encoding receipt is not a memory readback.

A named host must provide an already authorized persistent same-host SSH
endpoint (for example the campaign's `--ssh-target localhost`) when this
consumer follows the combined campaign. The disposable hosted SSH endpoint
is owned only through the acceptance/lifecycle campaign and is closed at its
end. The hosted scripted campaign does not run or qualify a model Agent.

The separate Agent control workflow installs the same pinned JSON schema
verifier. Passing parser, transport or cold-observer controls does not imply
an actual fresh Agent, installation, cold execution or loaded-byte result.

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
