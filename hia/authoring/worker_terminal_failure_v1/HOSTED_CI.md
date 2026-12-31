# Hosted Linux qualification of original Worker custody

The `hia-worker-terminal-native.yml` workflow executes the original production
`START_CODE`, sealed entry capture, supervisor and same-keeper recovery route
in independent GitHub-hosted Ubuntu 24.04 and Ubuntu 22.04 jobs. The controller authority, installation
subject and tiny native business programs are explicit test fixtures. This
qualifies neither a complete HIA business Worker nor the default MCP route.

## Current connected-exec-v2 qualification

The separate `hia-worker-connected-v2.yml` workflow is the versioned CI entry
for the current connected execution protocol. It runs on relevant `main` pushes
and pull requests targeting `main`, and retains its experiment-branch and manual
entries. Each run selects the exact Runtime event commit and the Core recorded
in `config/hia-source-pair.json`. It passes
`--worker-execution-protocol connected-exec-v2` explicitly; the qualifier's
omitted-argument default remains `sealed-v1`.

The connected job retains all six original steps and its 25-minute budget:
connected source controls, hosted admission refusal controls, sealed diagnostic
controls, bounded kernel-window controls, the original eight lifecycle cases,
and the final Ubuntu 24 context assertion. The final assertion requires actual
connected execution, both original `unprivileged_userns (enforce)` observations,
`NoNewPrivs=1`, release of the first business instruction and no release after
the original deadline. The three qualification stages retain their original
600-second limits and three-second cleanup. Complete evidence is retained even
when an earlier step fails.

The Rust selected Legacy release path freezes
`hepta.hia.worker-connected-exec.selection.v2` in the private
`hia_worker_exec_protocol` field when admitting a new owner. Observation of an
existing owner retains its original selection. An explicit manager selection
continues to use its own authority. This does not describe every unselected
Python call or the separate NativeRead protocol; NativeRead uses
`hia_native_read_exec_protocol` and needs its own qualification.

The sealed Ubuntu 22/24 matrix above remains a separate gate with its original
commands and assessor. Retained Ubuntu 24 sealed-exec failures remain failures;
a successful connected job does not resolve or replace them. This workflow's
finite connected fixture result is not a sealed-inode execution result, a
complete HIA business Worker result, cross-boot recovery, or whole-stack
qualification. New Runtime or Core revisions require a new same-pair run.

## Environment and execution admission

The runner must already have an unprivileged, same-UID systemd user manager,
private runtime directory, owned user-bus socket, Linux x86-64, cgroup v2,
memfd and pidfd support. The driver reads the existing manager state. It does
not start a manager, enable linger, select a different identity, change host
security policy, or weaken the original unit properties.

The official runner-image source at
[runner-images fcb8dfea](https://github.com/actions/runner-images/blob/fcb8dfea3825c8b71bc5a8a9a3a553f2ead7a319/images/ubuntu/assets/post-gen/systemd-linger.sh)
contains user-session preparation. That source motivates using an existing
session; it is not a guarantee about the VM allocated to this job. The actual
`ENVIRONMENT.json` records the image version variables, kernel, interpreter,
runtime directory, bus identity, manager query and read-only kernel facts.
An absent required facility produces `ENVIRONMENT_UNAVAILABLE` and exit 78.
A probe alone can report only `ENVIRONMENT_READY_ONLY`.

Execution must still succeed through the original sealed-file mechanism.
Captured entry bytes, the expected-exec-refusal control, and an available
manager cannot substitute for crossing exec. A refusal is retained as a
failed qualification. Existing host refusal evidence remains unchanged.

## Explicit platform matrix

Both matrix entries run all eight original cases, with the same sealed image
and stdin requirements, unit constraints, original-keeper recovery and
retained-lease controls. `fail-fast: false` lets each platform finish even if
the other refuses execution. Neither entry permits an expected exec refusal
to count as a successful execution. The Ubuntu 24.04 entry keeps its original
job name, interpreter selection, commands and artifact name. The Ubuntu 22.04
entry uses Python 3.12 to satisfy the fixed compiler's Python 3.11-or-later
requirement and appends `-ubuntu-22.04` to its artifact name.

Ubuntu 22.04 is a deprecated-image capability comparison. The
[official runner-image retirement notice](https://github.com/actions/runner-images/issues/14254)
sets its retirement to April 17, 2027. This entry does not establish a
supported production platform, qualify Ubuntu 24.04, or resolve the retained
Ubuntu 24.04 AppArmor refusal. No global host policy is changed. Each result
is limited to the exact Runtime and fixed development Core revisions, runner
image, kernel, interpreter, effective namespace and LSM observations retained
in that run's `ENVIRONMENT.json` and original Worker evidence. An image label
alone does not establish those properties or predict the next allocation.

The separate `hia-worker-hosted-comparison.yml` remains an explicitly selected
historical comparison with Python 3.14, Core
`e8135d70116bd9894dd738e5cf7aca4a6b6cdca9` and `--source-profile historical-e813`.
It retains its own read-only context controls and artifacts. Its results are
independent of the active matrix; an old pass does not qualify a current pair.

## Exact paired source and compiler profiles

The automatic matrix checks out the exact Runtime event commit and the Core
commit recorded in `config/hia-source-pair.json`, using `--source-profile current`.
The source controls require the same Core in the release-pair contract, the
current profile and all three explicit manager profiles, and both Worker
workflows. This binding must be regenerated for each new source pair; no old
execution result follows the source change. `source_profiles.py` keeps the
historical and current compiler build inputs explicit:

| Input | Historical e813 profile | Current paired profile |
| --- | --- | --- |
| Terminal selector | `same-boot-native-terminal-development-v1` | `same-boot-native-terminal-development-v2` |
| Complete compiler source bytes | 471,232 | 468,872 |
| Compiler source SHA-256 | `aa97df7c4e635a6723ed4074f1b794ec8a2beab920754d055b8181ed94ac5b8c` | `30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35` |
| B1/B2/B3 image bytes | 627,843 | 628,108 |
| Compiler image SHA-256 | `515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a` | `b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96` |

The qualification driver checks the complete compiler source and all eight
captured Core helper/ledger bridge files against the selected Core commit. The
bridge records must match the original source-restoration manifest before
compilation and after qualification. Source agreement alone is not a fresh
compiler or Worker result. The same original keeper and all eight real Worker
cases must execute under the new pair. The Runtime Rust selector and isolated Python loader both bind
each terminal profile to its one exact compiler image; a v1/v2 crossed compiler
or compile receipt is refused. Existing v1 owner captures retain their original
selection and are not upgraded.

Both tracked and untracked checkout changes are refused. Every ordinary tracked file is also read through a
nonblocking, no-follow descriptor and compared with the original commit's Git
blob, independently of index flags and stat caches; the complete comparison is
repeated after qualification. The driver rebuilds the foreign B0 seed and native
B1/B2/B3 fixed point from the complete pinned HIA source, then builds the
terminal policy and installed-release ledger. It checks the exact source and
image identities used by this development profile and retains complete
compiler inputs, outputs and receipts. The freshly compiled terminal image must
still be the original 56,303-byte `65e07083bb99c4466ba8e939f1467345e1d8e66a54749ee6799d0c7be35fda8d`
and the ledger the original 99,429-byte `b8c912b75456ed0858f71c770cca7b4f1355d7f5236c7175080552602290d1c3`.
The independent Core 6d build reproduced all three current compiler generations
and those two policy images before the current-source migration; that build
observation establishes no Worker or new-pair execution result. Every matrix
job must rebuild and execute its own exact pair.

This is a new execution of a fixed development profile. It does not transfer
historical native results or any cold qualification to current source. The
report keeps cold, default routing, cross-boot recovery, installed production
lease consumption, complete HIA business execution and whole-stack closure
false.

## Actual finite controls

### Explicit installed manager selection

The separate `hia-worker-installed-manager.yml` workflow selects
`current-system-manager-installed-gateway`. It uses the same pinned current
Core and original eight cases with a new non-admin fixture operator. An explicit
administrator installation grants only one exact SHA256-bound gateway with zero
arguments; broad sudo and direct privileged manager commands remain unavailable
to that operator. The terminal manifest additionally binds the returned
`manager_installation` path and full canonical-byte SHA256. Other profiles refuse
this extra authority, and no failed original route selects it automatically.

The production install/remove interface, root record bounds, operator path,
source/tool freshness and unknown-outcome rules are documented in
[`deploy/worker-manager-gateway/README.md`](../../../deploy/worker-manager-gateway/README.md).
This source addition is not an installed/native qualification result. The
original default Ubuntu 24, default Ubuntu 22 and existing-manager jobs remain
separate actual lanes. The installed lane must pass its own original reports
and exact grant/account cleanup with AppArmor and global sysctls unchanged.

On retained default-route failure, the read-only kernel denial index can report
`HIA_WORKER_SEALED_EXEC_LSM_PREREQUISITE` after matching the original sealed
capture, Popen-child identity, boot and reported-denial time window. An errno or
kernel line by itself supplies no execution, kernel-birth or lease-release
authority. Missing/ambiguous original evidence remains unavailable.

All eight original cases must run in order. The failure, cancellation and
timeout cases must execute a sealed native fixture, release their original
lease using the original keeper through a fresh client, and read back the
same proof idempotently. Live-descendant, incomplete-cleanup, lost-keeper,
pending-intent and unknown-launch controls must execute the fixture and retain
their original bound lease. No new keeper or recaptured descriptors authorize
recovery after original custody is lost.

The outer gate also checks complete integer image/stdin seals, original
`NoNewPrivileges`, `ProtectControlGroups`, delegation, kill mode, restart and
retained-unit properties, exact terminal outcomes, original proof identity
and negative-control refusal. A missing, duplicate, reordered or incomplete
case list fails.

The sibling `qualify_ci_tests.py` checks these admission decisions with
explicit hosted fixtures and temporary Git repositories. Its source
controls include the original loaded-unit and bounded-origin-wait checks plus
complete original transport-byte retention, explicit compiler/profile separation,
changed bridge-source refusal and compile-receipt binding. They do not execute HIA or a Worker. Its entry rejects an empty or partial
suite, skips, expected failures and unexpected successes. Native qualification
requires the separate real workflow execution.

## Retained historical Ubuntu 22.04 execution

The original [run 50807458261](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50807458261),
[job 156796739808](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50807458261/job/156796739808),
actually passed all eight sealed Worker cases with Runtime
`6a1003e0303ceb5c9d7e5967b39b2a93768dcbed` and historical Core
`e8135d70116bd9894dd738e5cf7aca4a6b6cdca9`. Its original artifact
`17440891248` contains the complete report, compiler receipts and environment.
It records three same-original-keeper terminal releases, five retained negative
leases and no expected-exec-refusal substitution.

The retained environment is Ubuntu 22.04 image `20261213.390.1`, kernel
`6.8.0-1077-azure`, systemd `249.11-0ubuntu3.23` and Python `3.12.16`.
No host security policy changed. These historical facts qualify neither the
current source pair nor Ubuntu 24.04, and the report's complete HIA business
Worker, cold, default-route, installed production lease and whole-stack flags
remain false. The original artifact and source revisions remain authoritative.

## Running and retaining evidence

On a supported existing user session:

```sh
python3 -B hia/authoring/worker_terminal_failure_v1/qualify_ci.py \
  --runtime /absolute/runtime-checkout \
  --hepta /absolute/pinned-Hepta-checkout \
  --expected-runtime <complete-runtime-commit> \
  --source-profile current \
  --output /absolute/new-output-directory
```

The output directory must be new. Each external qualification stage has a
finite deadline and keeps its original exit or timeout, duration and complete
log; the complete job also has a finite deadline. The job always uploads
the output tree and source-control log, including environment refusals and
partial failed-stage evidence, for 14 days. This workflow publishes no release
and changes no active installed service or production selection.
