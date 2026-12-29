# Explicitly installed Worker manager

This development installation grants one existing nonroot operator permission
to call one exact, digest-bound, zero-argument gateway. It supports the explicit
terminal profile `same-boot-system-manager-installed-gateway-development-v1`.
The default Worker route and both existing system-manager profiles remain
separate selections. No automatic fallback selects this installation.

## Why installation is explicit

The original Ubuntu 24 default qualification for Runtime
`660af32e440bcaf780dbbc05b276bad26c9ef978`
([original job](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50963627830/job/157331859668))
retained an actual sealed procfd
execution failure with errno 13. Its matching kernel report named the
`unprivileged_userns` AppArmor profile and a disconnected
`/proc/self/fd/20` lookup. The image had the original seals and executable mode;
changing ordinary file permissions would not establish the required LSM
execution permission. The read-only retained denial index reports
`HIA_WORKER_SEALED_EXEC_LSM_PREREQUISITE` when its original identity and time
joins match. That report is not proof that a Worker executed or a lease released.

This route uses an administrator-installed, bounded system-manager gateway.
The system manager creates the requested service, then runs its supervisor and
Worker with the original nonroot UID/GID and original namespace, capability,
resource, and terminal constraints. It does not change AppArmor profiles, global
sysctls, user-manager configuration, or SSH authentication. Existing AppArmor
policy must permit this separately selected route as well; actual refusal is
retained if it does not.

Installation and removal require an administrator. Runtime callers cannot install
their own policy, choose another UID/GID, supply root command-line arguments, or
add a systemd property. The gateway is not a general `sudo systemd-run` grant.

## Reviewed installation package

The production entry point is `install.py`; `qualify_installation.py` is solely
the explicitly selected disposable CI fixture. First run the side-effect-free
plan from the exact reviewed Runtime checkout:

```sh
python3 -I -S -B deploy/worker-manager-gateway/install.py plan
```

An administrator places the reviewed `install.py` and `gateway.py` bytes in a
root-owned package directory with root-owned, non-writable ancestry. The
installer requires the complete externally reviewed SHA256 values of both files
and checks them before loading the policy. The example below uses placeholders
that must be replaced by that approved package and the exact intended source
tuple; it is not an automatic host configuration step.

```sh
sudo -n /usr/bin/python3 -I -S -B /root/approved-package/install.py install \
  --operator-uid OPERATOR_UID --operator-gid OPERATOR_PRIMARY_GID \
  --runtime-commit RUNTIME_COMMIT --runtime-tree RUNTIME_TREE \
  --core-commit CORE_COMMIT \
  --installer-sha256 REVIEWED_INSTALLER_SHA256 \
  --policy-sha256 REVIEWED_GATEWAY_POLICY_SHA256
```

The original account must exist and have the selected primary GID. The installer
uses the existing root-owned Python, C compiler, `systemctl`, `systemd-run` and
`visudo`. It compiles only the fixed C trampoline, validates the complete
sudoers configuration, then publishes one new grant and immutable configuration.
The default administrative caps are three active jobs for this installation,
100 percent CPU quota, 256 MiB memory, and minimum nice value 10. Lower-priority
requests and tighter resources remain explicit request fields. The CLI accepts
only the documented bounded administrative cap selections.

The returned `installation` path and `installation_sha256` pin complete canonical
configuration bytes under
`/usr/local/libexec/hepta-worker-manager/uUID/INSTALLATION_ID/`. The random
installation ID is a locator, not a self-authenticating hash. The configuration
binds the operator, source tuple, actual gateway/policy/tool bytes, and caps.
Root-owned modes and all actual bytes are checked again on every request.

The sudoers rule names only that compiled gateway, includes its SHA256 digest,
requires an explicit empty argument string, and sets `NOSETENV`. The trampoline
requires root real/effective UID/GID, preserves only the original sudo caller
UID/GID, closes extra descriptors, and invokes the fixed Python policy with
`-I -S -B`. Requests arrive through bounded canonical JSON on stdin.

## Runtime selection and complete Worker binding

The read-only `effective_config` result reports the selected terminal profile
under `hia_worker.terminal_deployment`. It names the existing profile enum and
manager scope, the Linux x86-64 operator requirement, same-boot restriction,
immutable Worker release and original ledger requirements, and whether that
selection permits the job-observation pool. The installed gateway selection
explicitly requires the installed gateway; it does not select another route if
that authority is absent.

This is a projection of already validated configuration, available before a
Worker can start. It performs no SSH, manager, filesystem or LSM probe and
publishes no private paths, installation pins or sudo arguments. Target
prerequisites, sealed execution and the whole business Worker remain explicitly
unqualified in this configuration result. Absence of `terminal_deployment`
means no explicit terminal profile was selected; it does not establish that
the default sealed execution route is usable.

The existing operator configuration field remains the selection entry:

```json
{
  "hia_worker_terminal": {
    "profile": "same-boot-system-manager-installed-gateway-development-v1",
    "manifest": "/absolute/immutable/terminal/manifest.json",
    "manifest_sha256": "COMPLETE_MANIFEST_SHA256"
  }
}
```

The terminal manifest must retain all original policy source/image and compiler
input/output/receipt pins. The installed-gateway profiles additionally require
`manager_installation`, containing the returned absolute installation path and
complete SHA256. Its capture is frozen in the original request and retained job
owner. Other profiles reject that authority field. The explicit manager scopes
remain incompatible with the optional job-observation pool.

The ordinary product selection still requires the actual immutable Worker
release subject and installed-release ledger, with their original full source,
inventory and request bindings. An installed gateway or eight sealed fixture
cases do not supply those business Worker artifacts. The native terminal
manifest keeps `cold_qualified` and `whole_stack_closure` false.

The closed gateway supports only original parent start, original Worker launch,
original Worker stop, and original parent stop. Every mutation stores its intent
under the root registry lock before submitting a command. Unknown results never
authorize another launch, adoption of a replacement, guessed cleanup or lease
release. Both actual returned bytes and post-dispatch authority remain required.
Read-only manager observation is unprivileged and also rechecks installed
authority before and after its original observation.

## Removal and retained ownership

Use the same reviewed administrator package and exact returned pin:

```sh
sudo -n /usr/bin/python3 -I -S -B /root/approved-package/install.py remove \
  --installation /absolute/original/INSTALLATION.json \
  --installation-sha256 ORIGINAL_INSTALLATION_SHA256 \
  --installer-sha256 REVIEWED_INSTALLER_SHA256 \
  --policy-sha256 REVIEWED_GATEWAY_POLICY_SHA256
```

Removal refuses while any original active or unknown operation owns the
installation. Under the same root lock it revokes only the exact original
sudoers grant, removes only the pinned installation members, and validates the
remaining sudoers configuration. The gateway reloads installed authority inside
that lock, so a request read before removal cannot regain authority afterwards.
The production installer never deletes the operator account.

Root ownership records live under `/var/lib/hepta-worker-manager-gateway`.
Completed records remain replay-blocking tombstones. The registry admits at most
256 active records, 4096 total retained records, and 64 MiB of retained record
bytes, plus at most one bounded temporary publication. Record growth is checked
under the same lock. Capacity exhaustion refuses new work; the installer never
deletes history to create capacity. Unknown intents require independent
administrative investigation and are never reset by this command.

## Separate original qualification

`.github/workflows/hia-worker-installed-manager.yml` selects a fresh Ubuntu 24
runner and new non-admin fixture account. It confirms enabled AppArmor and
restricted unprivileged user namespaces, installs only this exact grant, tests
that broad sudo and extra gateway arguments are refused, then invokes the
original Worker qualifier with the explicit installation pin. The eight original
cases, source/compiler/ledger binding, fresh recovery, owner identity, seals,
and 8/25/20-second case budgets are unchanged.

The original `257911ce` installed lane stopped before grant publication because
the runner image's existing `/etc/sudoers.d/runner` failed the unchanged global
`visudo -c` permission check. This CI workflow explicitly selects
`--tighten-hosted-runner-sudoers-mode` together with the ephemeral fixture. It
requires the original hosted-runner metadata, repository, run/attempt and sudo
caller to agree. Environment metadata scopes this administrator-selected action;
it does not itself grant administrator authority. The fixture captures the
fixed file through root-owned, non-writable directory descriptors, retains its
original bytes and identity, and only removes permission bits to reach `0440`.
Symlinks, multiple links, writable authority, missing required read permissions,
or changed bytes/identity refuse preparation. No authorization text is changed.
The complete original global `visudo -c` then runs, and the production installer
still independently performs its own original global check. This preparation
is not offered by the production installer and does not run on existing hosts.
The retained preparation report records the actual before/after mode, original
file bytes, exact descriptor identity and the global command's original streams;
the less restrictive old mode is not restored on the disposable runner.

The job retains original command streams, all eight case reports, the original
root records, three release/five retained decisions, exact removal, and kernel
policy before/after. The fixture account is deleted only after confirmed removal
and a fresh match of its original UID/GID/home. Unknown installation or cleanup
results preserve the account and state for evidence. The old default Ubuntu 24,
default Ubuntu 22 and existing-manager jobs remain independent qualifications.
Source tests alone, or an earlier commit's successful qualification, do not
qualify this newly installed route.

## Explicit NativeRead success selection

The NativeRead business reader has a separate terminal selection:

`same-boot-native-read-system-manager-installed-gateway-success-development-v1`

Its frozen manager scope is
`system-manager-installed-gateway-success-v1`. Select it only through the
operator's existing `hia_worker_terminal` configuration together with the
actual `hia_native_read` release subject, authority, installed artifacts and
retained lease. Public process-start arguments do not accept this manager
scope. The ordinary CLI and MCP use the same Runtime configuration and first
admission; neither route installs a gateway or silently changes a prior owner.

This terminal manifest uses
`hepta.hia.worker-terminal-success-native-manifest.v1`, the original NativeRead
success policy source/image, and all five original policy/compiler pins. It
also pins the complete returned `INSTALLATION.json` as the sixth member.
The installation itself retains
`same-boot-system-manager-installed-gateway-development-v1`; that administrator
authority does not become a different installation profile. The terminal
selection and installation configuration must each match their own exact
profile. Configured deployment summaries expose those requirements with all
execution and business qualification flags false.

Runtime derives this new seven-source closure from the complete original
NativeRead success sources. A closed declaration pins full input and output
bytes and unique identity substitutions in manager, policy and custody.
Protocol, terminal transport, journal capture and directory custody are
unchanged. The existing sudo success and Legacy installed closures keep their
original bytes. Missing source bytes, unknown declarations, ambiguous
substitutions, changed output or a failed full inverse refuse before launch.

The first NativeRead owner freezes the complete terminal manifest and new
manager scope. This installed route uses the original sealed Worker and omits
the connected execution-protocol field. Status, read, cancel and terminal
consumption keep that original owner selection; a later configuration cannot
upgrade an earlier job. Existing installed binaries, policy, tools, source
closure and physical identities are rechecked on each manager entry.
Management mutations use only the installed zero-argument gateway grant;
read-only observations remain unprivileged. Failed or unknown operations have
no fallback or replacement launch.

Success consumes only outcome 4 under the original success policy. The
original keeper must retain the unit and parent descriptors, observe the
required empty states, stop those original objects, verify their removal,
replay the same complete policy result, and then release the original lease.
A replay requires that same keeper and proof. The old failure-only profile
still accepts only its original outcomes 1 through 3. The new route does not
enable legacy retirement, change the Worker deadline or relax seals,
NoNewPrivileges, PrivateUsers, cgroup ownership, AppArmor, or kernel policy.

Source controls and the separate eight-case installed fixture do not prove
this business route. Acceptance requires a new Rust binary from the selected
Runtime commit, an installation recording that Runtime/Core pair, the actual
qualified NativeRead subject/domain/ledger, real Rust MCP requests and recovery,
and the matching installed-success terminal proof and cleanup. The earlier
default Ubuntu 24 sealed rejection remains a separate retained result. No
full-business qualification is asserted by adding this explicit selection.

## Legacy Worker physical-success selection

The distinct private profile
`same-boot-legacy-worker-system-manager-installed-gateway-success-development-v1`
selects physical-success custody for the original Legacy Worker and its v1
installed-release journal. It requires the same explicit root installation,
original immutable Worker release, complete ledger configuration, and frozen
request owner. The installation configuration retains
`same-boot-system-manager-installed-gateway-development-v1`; its digest is an
additional terminal-manifest member, not a replacement Worker authority.

Use the existing private `hia_worker_terminal` configuration field with the new
profile and the full SHA256 of a canonical immutable terminal manifest. That
manifest uses `hepta.hia.worker-terminal-success-native-manifest.v1` and the
existing physical-success policy source/image and actual compiler
input/output/receipt pins. The fixed source/image identities are
`794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632`
and `1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872`;
the compiler identity is
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
These declared identities still require the complete actual artifact bytes and
compiler receipt, plus the current `manager_installation` path and digest.
`cold_qualified` and `whole_stack_closure` remain false.

This selector projects exactly two successful-terminal guards in the complete
original Legacy launcher. It does not change the original launcher constant or
upgrade already frozen owners. The new manager scope is
`system-manager-installed-gateway-legacy-success-v1`. NativeRead owners, other
manager scopes, old or already projected launcher bytes, failure outcomes, and
the optional observation pool are refused. Existing Legacy failure profiles
still accept only outcomes 1–3; NativeRead success remains its separate v2
journal selection.

For an eligible physical success, the original keeper observes the owned parent
empty before and after the native terminal decision. It then removes the
original service and parent, verifies removal, durably publishes the complete
cleanup proof, and submits the original journal RELEASE. Repeated consumption
replays that proof and observes the same removed original objects. Missing,
unknown, changed, or partially published evidence remains held; it does not
authorize a replacement launch, guessed cleanup, or a new lease.

The selector does not change UID/GID, `PrivateUsers`, capability bounds,
`NoNewPrivileges`, sealed executable requirements, or host AppArmor policy. A
configuration discovery result or finite source control is not a stock-kernel
execution result or complete business Worker qualification. Installation and
removal continue through the original administrator interface and its active
job refusal rules.

## Legacy Worker observed-terminal selection

The private profile
`same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1`
selects one terminal path before the original Legacy Worker starts. The
independently compiled `worker_terminal_outcome_policy_v1` classifies the actual
original child result. A failed child, cancellation, timeout, or normal success
therefore keeps the same frozen owner, installation, policy and manager scope:
`system-manager-installed-gateway-legacy-terminal-v1`.

| Observed original result | HIA outcome | Terminal action |
| --- | --- | --- |
| Valid nonzero child exit | 1 | Retain and verify the original objects, then clean and RELEASE |
| Valid cancellation with matching observed child status | 2 | Retain and verify the original objects, then clean and RELEASE |
| Valid timeout with the required timeout status | 3 | Retain and verify the original objects, then clean and RELEASE |
| Normal exit with no timeout or cancellation and both statuses zero | 4 | Retain and verify the original objects, then clean and RELEASE |
| Missing, inconsistent, changed or unsupported evidence | Refused | Keep the original lease held |

Configure this selection through the existing private `hia_worker_terminal`
field. Its immutable manifest uses
`hepta.hia.worker-terminal-outcome-native-manifest.v1`, the actual policy source,
image, compiler input, full compiler output and compiler receipt, and the
original `manager_installation` pin. The compiled source/image identities are
recorded in `hia_worker_installed_terminal_policy.source.sha256` and
`hia_worker_installed_terminal_policy.image.sha256`; the compiler image is
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
The administrator installation retains
`same-boot-system-manager-installed-gateway-development-v1` and its existing
grant. Manifest admission keeps `cold_qualified` and `whole_stack_closure` false
for this explicit development selection.

The new source projection retains the original Legacy v1 journal, capture,
directory operations, output durability and owner bindings. It removes the
two outcome-prediction guards from the complete original launcher so that the
same supervisor can retain any eligible result. Every projected source member
has complete input/output hashes, bounded exact substitutions and a complete
inverse. Wire messages, policy manifests, keeper records and sockets have their
own outcome domain. The original failure and success selections keep their
existing domains and acceptance rules. NativeRead v2 owners require their own
versioned selection.

The first keeper retains the original parent and service descriptors. Terminal
consumption verifies complete outputs and child reap, obtains the native policy
decision, observes the original objects empty, removes and verifies them,
publishes the cleanup proof durably, and invokes the original journal RELEASE.
Repeated consumption requires the same original keeper, removed objects and
complete proof. Status, read, cancellation and recovery use that frozen scope;
an expired or lost owner remains held. The installed gateway's original
UID/GID, capability, cgroup, sealed executable and host policy checks apply to
each entry.

Acceptance records distinguish source controls, native policy execution, Rust
integration and the physical stock-kernel Worker lifecycle. Complete lifecycle
qualification must identify one Runtime commit, one Core commit, the actual
Rust binary and installation, and successful physical checks for all four
outcomes plus same-owner recovery and RELEASE.
