# Selected private release installation

The manual Linux release workflow produces a source-bound runtime payload. Its
v2 manifest includes both executable binaries, the tracked deployment assets,
the current HIA source-pair declaration, both catalog files, the configuration
template, and the existing source-pair checker with its complete Python import
closure. The operator HTTP acceptance client is included at its original path.

This package does not contain the Hepta compiler checkout, a native compiler
installation, Python third-party distributions, credentials, or a host
configuration. It does not enable HIA tools or change a service by being
downloaded or verified. Optional document, desktop, gateway and platform routes
still need their documented system/Python dependencies.

## Select and check an extracted package

Obtain the expected manifest SHA-256 through the channel you selected for the
release. Preserve the workflow's source, build and acceptance receipts. A hash
read from an untrusted package is not proof of its publisher or build.

Extract the archive into a new owned directory using an archive tool that rejects
path traversal and links. The payload has a single hepta-runtime/ prefix.
The verifier requires a canonical root, regular singly linked files, reviewed
file modes, no unlisted members and the exact expected manifest bytes. It reads
both binaries, every payload member and the complete directory inventory,
then rechecks the original physical inputs.

    python3 -B /absolute/hepta-runtime/deploy/release_package.py \
      --manifest /absolute/hepta-runtime/manifest.json \
      --expected-manifest-sha256 SELECTED_MANIFEST_SHA256

The returned source commit/tree are declarations from that selected manifest.
The receipt explicitly records publisher_authenticated=false,
build_execution_verified=false, native_or_mcp_qualified=false and
production_activated=false. Verification establishes that the selected
payload is complete and internally consistent. It cannot transfer a historical
test, build or installed-service result to the new release.

Keep generated reports and runtime state outside the package. The operator
entry points suppress Python bytecode writes before importing package helpers.
For the other supplied Python CLIs use -B, as shown here.

## Existing operator installation and upgrade paths

The Git-checkout invocation remains the default. Package installation requires
both explicit selection arguments and the runtime member from that package:

    python3 -B /absolute/hepta-runtime/deploy/install-operator-user.py \
      --release-manifest /absolute/hepta-runtime/manifest.json \
      --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
      --binary /absolute/hepta-runtime/bin/hepta-runtime \
      --host main=EXISTING_REVIEWED_SSH_ALIAS \
      --out /absolute/evidence/operator-install.json

The original non-root, trusted SSH alias, user-systemd, create-only installation,
private token/configuration and actual HTTP/remote-UID checks still apply.
An existing installation is refused. A failed final check uses the original
cleanup path for only the newly created unit; it does not overwrite an existing
operator or Desktop Commander service.

Each installation or upgrade attempt records its remote operation keys before
starting validation work. UID checks use the mandatory durable-process key;
Unicode PTY checks and restart probes use their own keys for each configured
host. Restart reconciliation repeats the original request and key and requires
the original job identity, complete output and exactly one execution. Probe
directories are newly created with mode 0700 under each target's installed
runtime state directory. Host names and remote homes come from the installation,
so the controller need not have a host named main or share a target's home path.

A package upgrade additionally requires the same original successful real-host
matrix covering the installed host set. Its binary digest and source revision
must match the selected package. The existing activity refusal, recovery
service, immutable binary, original unit/manifest backup, restart, durable
job replay and final executable checks remain required.

The activity gate traverses every PTY inventory page and reads the original
host/session identity again. A discovery summary does not confirm termination.
Running, unknown, unavailable or malformed observations refuse the upgrade;
the gate does not close another task's terminal.

    python3 -B /absolute/hepta-runtime/deploy/upgrade-operator-user.py \
      --release-manifest /absolute/hepta-runtime/manifest.json \
      --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
      --binary /absolute/hepta-runtime/bin/hepta-runtime \
      --matrix /absolute/evidence/actual-host-matrix.json \
      --exercise-rollback \
      --out /absolute/evidence/operator-rollback.json

--exercise-rollback retains its original meaning: after starting the admitted
candidate it injects the existing validation failure, restores the original unit
and manifest, restarts the original binary and records the restoration result.
It is a real service action when used on an installation; package verification
alone does not authorize that action. Normal upgrades use the same existing
command without that drill flag. Package changes detected before final use are
refused, and a change detected after service switching enters the original
rollback branch. A package declaration never substitutes for the real-host
matrix.

### Independent recovery selection

The default recovery profile remains desktop-commander-user-v1. It requires
the existing Desktop Commander user service to have an independent live PID,
then requires the same PID after the upgrade or rollback.

A controller with an existing system OpenSSH recovery route can explicitly
select system-openssh-roundtrip-v1. Supply the actual ssh.service or
sshd.service unit, an existing peer alias reachable from the controller and an
existing return alias on that peer which reaches the controller login:

    --recovery-profile system-openssh-roundtrip-v1 \
    --recovery-system-unit ssh.service \
    --recovery-peer-ssh-alias EXISTING_PEER_ALIAS \
    --recovery-return-ssh-alias EXISTING_CONTROLLER_RETURN_ALIAS

Add these arguments to the upgrade command above, including the rollback drill
when requested. This profile observes the independent system service, root-owned
unit/drop-in/configured executable files, and daemon PID/start time/control group.
It then performs fresh, strict authenticated SSH connections from controller to
peer and back. The returning process must match the controller's UID, home,
hostname and boot, and its observed parent chain must reach that same system
daemon. A different SSH daemon on the same machine cannot satisfy that binding.

The complete route is observed before switching the controller and again after
the upgrade or restoration. Changed or unavailable recovery refuses success,
even if the original binary was restored. No SSH key, trust record, service unit
or configuration is created or relaxed. Configured executable checks do not
attest loaded process memory. Reports record this OpenSSH observation separately
and make no Desktop Commander verification claim for that profile.

## Check the HIA pair before configuring a Worker

Prepare a complete clean Hepta Git checkout at the exact commit in
config/hia-source-pair.json. The supplied original checker can consume the
package's current catalog and compare all Hepta source bytes, registry/SUPPORT
and actual default Worker discovery:

    python3 -I -B /absolute/hepta-runtime/scripts/check_hia_source_pair.py \
      --hepta-root /absolute/Hepta \
      --observe-default-worker

This uses the original no-follow source-byte boundary and original discovery
budget. It does not fabricate a Hepta checkout from the package or activate
optional module, helper, execution or proof profiles. Configure the resulting
default Worker/backend/catalog pins with the reviewed host and paths; the
template still requires explicit installation discovery and configuration.

The catalog CLI also has both of its original source files available:

    python3 -B /absolute/hepta-runtime/deploy/hia_mcp_catalog.py \
      --output /absolute/evidence/hia-default-contract.json

Its explicitly selected C703 catalog retains the original eleven-tool scope.
The default twelve-tool catalog must match the package's source-pair record,
configuration template and generated deployment contract. A matching default
catalog does not qualify an optional producer or a running installation.

## Retained checkout-specific deployment tools

The release retains the complete tracked deploy/ roster. This does not convert
every historical rollout script into a standalone installer. In particular:

| Entry | Remaining original prerequisite |
| --- | --- |
| install_local_scope_canary.py | Full source checkout, native service-scope harness and the exact original main/recovery receipt |
| dc_replacement_gate.py | Its frozen source crosswalk and original qualification evidence |
| Historical DC activation/rollback scripts | Their selected checkout, installed paths and original service/source receipts |
| macOS activation/upgrade tools | Their explicitly selected macOS installation, source, manifest and platform prerequisites |
| Gateway/document/desktop helpers | Their configured external dependencies and original policy/capability selections |

Use those routes from their documented source/installation context. The package's
Linux operator path does not grant their authority or claim their qualification.
The root-account controller/target scripts also keep their original explicit
administrative prerequisites; this work does not run or modify them.
