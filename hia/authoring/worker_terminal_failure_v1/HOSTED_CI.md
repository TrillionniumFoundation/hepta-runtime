# Hosted Linux qualification of original Worker custody

The `hia-worker-terminal-native.yml` workflow executes the original production
`START_CODE`, sealed entry capture, supervisor and same-keeper recovery route
in independent GitHub-hosted Ubuntu 24.04 and Ubuntu 22.04 jobs. The controller authority, installation
subject and tiny native business programs are explicit test fixtures. This
qualifies neither a complete HIA business Worker nor the default MCP route.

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
comparison with Python 3.14 and its own read-only context controls and
artifacts. Its results are independent of this matrix. A successful fixed
development Worker run does not qualify the active Core/Runtime product pair;
the exact fixed Core scope below remains required.

## Fixed development source profile

The workflow checks out the exact Runtime event commit and Hepta
`e8135d70116bd9894dd738e5cf7aca4a6b6cdca9`. Both tracked and untracked checkout
changes are refused. Every ordinary tracked file is also read through a
nonblocking, no-follow descriptor and compared with the original commit's Git
blob, independently of index flags and stat caches; the complete comparison is
repeated after qualification. The driver rebuilds the foreign B0 seed and native
B1/B2/B3 fixed point from the complete pinned HIA source, then builds the
terminal policy and installed-release ledger. It checks the exact source and
image identities used by this development profile and retains complete
compiler inputs, outputs and receipts.

This is a new execution of a fixed development profile. It does not transfer
historical native results or any cold qualification to current source. The
report keeps cold, default routing, cross-boot recovery, installed production
lease consumption, complete HIA business execution and whole-stack closure
false.

## Actual finite controls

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
explicit hosted fixtures and temporary Git repositories. Its 27 source
controls include the original loaded-unit and bounded-origin-wait checks plus
complete original transport-byte retention. They do not execute HIA or a Worker. Its entry rejects an empty or partial
suite, skips, expected failures and unexpected successes. Native qualification
requires the separate real workflow execution.

## Running and retaining evidence

On a supported existing user session:

```sh
python3 -B hia/authoring/worker_terminal_failure_v1/qualify_ci.py \
  --runtime /absolute/runtime-checkout \
  --hepta /absolute/pinned-Hepta-checkout \
  --expected-runtime <complete-runtime-commit> \
  --output /absolute/new-output-directory
```

The output directory must be new. Each external qualification stage has a
finite deadline and keeps its original exit or timeout, duration and complete
log; the complete job also has a finite deadline. The job always uploads
the output tree and source-control log, including environment refusals and
partial failed-stage evidence, for 14 days. This workflow publishes no release
and changes no active installed service or production selection.
