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

## Current installed native candidate

The hia-current-native-campaign.yml workflow consumes the separate explicit
current tuple in .github/hia-current-native-candidate.json. This profile uses
the committed seven roots and derived native frontend. It leaves the historical
source-F/distribution-D reader and its add-only relationship unchanged.

The tests/hia_current_native_campaign.py owner first requires the exact Runtime
commit, frozen Hepta commit/tree, byte-identical native and Runtime catalogs,
and complete deployment tool contract. It runs current acceptance, the original-job lifecycle, and the actual fresh
Agent with independent installed-machine consumers on the same installed package.
Its temporary SSH owner remains alive across the consumers, and cleanup errors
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
pair. Qualification requires retained PASS reports from acceptance, lifecycle, the
real model Agent and both independent current-slot consumers, with all source
and installation identities intact.
It does not replace all 136 general Runtime routes, qualify the historical 1146
protocol, activate production services, or establish a whole native Worker.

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
The selected model and the existing medium reasoning setting are retained with
the actual CLI identity; the observed token ceiling is not a provider-enforced
generation cap and does not admit the separate frozen P1 experiment.

The Agent must obtain a proved `lowering_refinement` result with method
`checked_supplied_machine_bytes` on its exact emitted native artifact and build
receipt. Conditional canonical/plan results cannot satisfy this requirement.
Before forwarding the original successful adoption response, the proxy closes
and reaps the original service, initializes a new process, and replays the exact
original adoption. The separate installed consumer reads the actual current
native Store slot under a read transaction that rolls back without a commit;
its complete Store bytes must remain unchanged. It requires the current
generation, epoch and artifact, independently proves the supplied Core/object/
final triple, seals and loads that final image, reads actual executable mapping
bytes before and after all 256 native calls, and verifies every result.
Only then does the Agent receive its original adoption response and continue
to rollback. The rollback response is likewise withheld until the restored
current baseline is independently proved, loaded and executed. Each barrier
stays inside the existing 180-second tool window and 1800-second model window;
each semantic proof remains at most 60000 ms.

`tests/hia_current_native_loaded.py` runs in a fresh bubblewrap namespace with
no network route or source checkout, under the selected installed interpreter
with `-I -S -B`. It reads the full pinned native package, companion and solver
wheel RECORDs, actual installed bytes/modes, proof bundle owners and actual Z3
DSO mappings. Python modules execute captured wheel-verified source buffers
with compiler option inheritance disabled; producer imports are refused.
Native decoder/CNF and ELF-binder capabilities must actually load from the
companion. The consumer attests its own mapping and current-slot execution;
the earlier Worker `hia_evaluate` mapping remains a separate unproved capability.

After the model exits, a fresh service process must replay an original
request without a new native job. The observer then executes the Agent's same
candidate under a fresh private request key, preserving the original context,
workload, artifacts and remaining budget. One shared 180-second observer
window covers evaluation and full readback of both original and new receipts,
measurements and cost ledgers. Actual native execution must complete every
registered input. This original replay/evaluation scenario remains in addition to the two
ordered independent current-slot execution barriers.

A named host must provide an already authorized persistent same-host SSH
endpoint (for example the campaign's `--ssh-target localhost`) when this
consumer follows the combined campaign. The campaign now retains its disposable SSH endpoint through the actual model
Agent as well. Missing CLI/model configuration or a same-release checker
manifest leaves the campaign at HOLD; scripted receipts alone cannot qualify it.

The checker release schema is `hepta.runtime.independent-checker-release.v1`.
Its source commit/tree, original compiler/cold report and native store/wheel
must match `distribution_inputs[0]` of the actual acceptance. The explicit
reference companion provides the hosted independent checker; it does not
replace or relabel the default native wheel. The solver remains pinned to
`z3-solver==4.15.4.0` with actual installed DSO identity. Native and checker
installations occupy separate roots under this one release definition.

To build the companion from the exact acceptance cold/compiler/package, first
run acceptance on a persistent authorized same-host SSH endpoint, then build
and install the companion using its original inputs. The campaign can continue
with `--acceptance-report` and `--acceptance-report-sha256`; it refuses stale
Runtime/Hepta identities, partial PASS claims, changed catalogs, cold inputs,
whole native wheels/packages, depot membership/modes or installed controller/
Worker bytes/modes. It runs the original lifecycle and fresh Agent after that
readback. The default path still executes acceptance itself. The required
model options are `--codex` and `--model`; checker options are
`--checker-release` and `--checker-release-sha256`.

The separate Agent control workflow installs the same pinned JSON schema
verifier. Passing parser, transport or cold-observer controls does not imply
an actual fresh Agent, installation, cold execution or loaded-byte result.

## Explicit remote CLI actor

A configured CLI may reside on a different named Linux x86-64 host from the
installed service and checker. Pass `--actor-config` and
`--actor-config-sha256` to the campaign or fresh-Agent observer. The private
0600 JSON document must use exactly these fields:

```json
{
  "schema": "hepta.runtime.remote-cli-actor.v1",
  "actor_host": "desktop",
  "service_host": "ai395",
  "checker_host": "ai395",
  "actor_target": "desktop-ts",
  "service_target": "ai395-lan",
  "actor_python": "/usr/bin/python3.12",
  "actor_base": "/home/actor/HeptaRuntimeTasks/fresh-cli-actors",
  "codex": {
    "path": "/absolute/path/to/the/native/codex",
    "bytes": 1,
    "sha256": "<complete actual ELF SHA256>",
    "mode": 365
  }
}
```

Those paths and image fields are placeholders; the document must contain the
actual ordinary paths, byte count, full digest and permission mode from the
selected actor. The `--codex` argument must be the same remote image path.
Both SSH aliases must already resolve through existing authorized account
configuration. The observer pins the two SSH executables, checks the actual
service host identity on the return path, and captures the exact Runtime
Agent/helper and original Hepta process-owner source buffers. It neither reads
credential values nor copies authentication to another host. The default
local-actor path remains available when no actor document is selected.

`tests/hia_current_native_actor.py` uses one original 1800-second window for
preparation, connection setup, model work and both owned cleanup phases. A
remote monotonic probe and the remaining local monotonic time produce a
conservative deadline without comparing wall clocks. Each process owner
reserves eight seconds inside that window for its unchanged bounded cleanup;
no phase receives a new model budget. The original 192-call, token, stream,
JSONL, proof and native-tool limits remain in force.

The remote side durably creates a run intent before dispatching the model.
Repeating the same actor identity cannot launch another process. Original CLI
JSONL bytes are framed in exact order and rebound to the raw remote capture;
heartbeat/output failure stops the original owned group. The report keeps
actor/service/checker placement, both process outcomes, setup time, remaining
model window, deadlines and observed cleanup completion. Missing or unknown
remote termination is HOLD. Reconciliation only reads the original identity
within the remaining common window; it never resubmits the model or adoption.
A deferred inspection also remains HOLD.

The remote owner controls use a frozen real Hepta process-owner module and
synthetic child output, including an actual descendant, pipe disconnect and
deadline. They do not invoke a model or qualify a native package. The control
workflow checks that module's full Git blob identity. Actual qualification
still requires the selected model, common installed checker, original MCP
traffic and both ordered current-slot proof/execution barriers.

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
