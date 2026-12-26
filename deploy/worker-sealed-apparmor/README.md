# Explicit sealed Worker AppArmor installation

This is an administrator-selected prerequisite for the original sealed-image
Worker on Ubuntu 24.04. The selection is
administrator-installed-sealed-user-manager-v1. It does not select another
Worker protocol, install a fallback, or change the uninstalled environment's
original refusal.

## Placement and confinement

The observed Ubuntu systemd 255.4 setup creates the original user service's
unprivileged user namespace before its per-unit AppArmor transition. The
distribution's unprivileged_userns profile denies profile changes and rejects
disconnected memfd executable names. An additional per-unit profile name alone
does not resolve that ordering.

The administrator assigns a named enforcing profile to exactly one dedicated
user@UID.service instance before its manager starts. The original Worker unit
retains its user namespace, ProtectControlGroups=yes, NoNewPrivileges=yes,
Delegate=no, original seccomp behavior, deadlines and process owner. No
distribution profile or sysctl is edited.

Execution is allowed only for the selected interpreter/systemd/D-Bus executable
paths and the original memfd:hepta-selected-worker-entry name. Disconnected names
are attached below a task-specific, root-owned, empty, mode-000 directory.
Other disconnected executable names have no execution permission. This reserved
directory must stay empty. The exact root directory also has read permission so
the descriptor-based input checker can open its starting directory; that rule
grants no write or execution permission.

The named profile allows only `sys_admin` in its capability rules. systemd's
unprivileged namespace helper must open the new namespace's `setgroups` file
before writing its single-user GID and UID mappings. The kernel requires
`CAP_SYS_ADMIN` in that owned namespace for this open. AppArmor permission
does not grant a capability missing from the kernel credentials and does not
give the operator account administrative capabilities in the initial user
namespace. No `setuid` or `setgid` capability rule is added. Qualification must
record the helper's initial-namespace capability sets, unchanged host identity,
and the actual one-account mapping; an empty mapping or UID 65534 remains a
refusal under the original keeper and context checks.

**A pathname rule does not authenticate an ELF hash or its seals.** The original
capture/custody implementation still checks complete bytes, expected hashes,
seals and inherited descriptors. The manifest binds those source bytes, tools,
selected image inputs, Runtime identity, account and boot. This is for a trusted
runtime operator account, not a grant allowing tool parameters to choose a new
operator or bypass image custody.

## Explicit installation

Use a fresh task-created VM. Do not reuse unresolved Worker authority. Prepare
the normal exact Runtime source and selected original images. Construct the
closed manifest defined by policy.py using their actual full-byte pins. Keep
its exact digest separately in the administrator request.

First run install.py with --manifest and --manifest-sha256 to emit a plan.
Review the generated named profile and one-account drop-in. An administrator
must establish that the dedicated user manager has no active work and stop
that empty manager through the normal systemd interface. The installer itself
refuses an active manager and never stops work.

Keep the empty-manager check, stop, installation and explicit start in one
administrator session. Opening a separate SSH session between these operations
can cause PAM to start the same user@UID.service again. Recheck the dedicated
manager and its exact process identities in that session; unknown processes or
active work remain a refusal. This requirement never authorizes stopping a
shared or busy manager. The installer itself does not stop or start a manager.

Run the independently admitted installer with the same inputs and --apply.
It syntax-checks without loading policy, then creates only its named profile
and account-specific drop-in. Existing installation targets or profiles are
refused. It does not start the manager, replace another profile, or roll back
an uncertain partial installation.

Start the dedicated manager explicitly. Its installed ExecStartPre checks the
fixed inputs in the named enforcing profile. Before qualification, run installed
preflight.py with the same manifest digest and --require-active-manager. It
checks actual manager UID/PID birth/label, source and tool bytes, and unchanged
enforcing settings. The preflight performs no native invocation.

Installation300 and preflight20 are separate administrative preparation bounds.
They do not extend the original eight-case qualification, case8, launcher25,
stage600, or their cleanup budgets.

## Required actual qualification

Run the unchanged original sealed Worker qualification on the exact tuple.

For the installed selection, invoke qualify_ci.py with --source-profile
current-sealed-apparmor-user-manager, --worker-execution-protocol sealed-v1,
--sealed-apparmor-installation and --sealed-apparmor-installation-sha256,
alongside the original exact Runtime, Core and output arguments. Both manifest
arguments are mandatory only for that explicit source profile. Other protocols
and profiles reject those installation arguments. The qualifier performs the
20-second read-only preflight before work and again on exit, binding the same
installation, captured inputs and manager PID birth. It does not install policy,
start a manager, or replace any of the original eight-case assertions.

Verify actual memfd execution and custody, and refusals for unknown memfd
executable names, missing installation, wrong boot/account/source/image pins,
writable/substituted inputs, a nonempty disconnected prefix and active-manager
installation. Observe actual parent/child profiles, user namespaces,
NoNewPrivs, seccomp state and unit properties.

The earlier sealed24 failure stays failed. Neither installation nor preflight
establishes eight-case qualification. There is no default activation, automatic
downgrade, or inherited qualification in this candidate.

## Primary references

- https://manpages.ubuntu.com/manpages/noble/man5/apparmor.d.5.html
- https://manpages.ubuntu.com/manpages/noble/man2/aa_change_profile.2.html
- https://manpages.ubuntu.com/manpages/noble/man5/systemd.exec.5.html
- https://manpages.ubuntu.com/manpages/noble/man8/apparmor_parser.8.html

The AppArmor manual warns about disconnected-name aliasing. The dedicated,
empty, root-owned prefix and exact executable name narrow this installation's
scope; actual refusal tests remain required. Bind real installed package
versions and their source separately; rolling manual pages are not a binary
identity.
