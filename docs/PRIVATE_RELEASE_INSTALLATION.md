# Private Core and Runtime package installation

The v3 private release contains the exact selected Runtime binaries, all tracked
Core source, the original cold/compiler, language, MCP and six formal reports,
and the operator install/upgrade client with its complete Python import and
configuration inputs. The package has no Git checkout.

## Select and inspect an extracted package

Select the manifest SHA-256 from the release channel you have chosen, and extract
the archive into a new private directory while preserving its file modes. The
archive root is `hepta-core-runtime/`. Verify the complete archive SHA-256 from
the selected channel before extraction. A generic Python `tarfile` data filter
adds owner-write permission to readonly inputs; that changes the pinned B3 mode
and is correctly refused. Preserve the selected ordinary archive modes (for
example with GNU tar after the complete archive digest check); never repair
permissions on an unverified payload. Run the entry with isolated Python imports:

```sh
python3 -I -B /absolute/hepta-core-runtime/deploy/release_package.py \
  --manifest /absolute/hepta-core-runtime/manifest.json \
  --expected-manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --check-client-import
```

Admission checks every ordinary package file and directory, all byte/mode pins,
both binaries, the exact retained source inventory, all shipped catalogs and deployment
contracts, the fixed Core/Runtime pair, and retained build/proof member bindings.
It loads the Client from captured source bytes without connecting to an endpoint.
It does not execute a Worker, install a service, or authenticate a publisher.
The digest selects bytes; the operator obtains it from their chosen channel.
Original qualification reports retain their original scope.

Original reports remain under `qualification/`, Core source under `core/source/`,
and the admitted cold B3 under `core/cold-B3.bin`. The package's false flags for
service installation, cross-boot recovery, whole native Worker, full-language
formal proof, and Mac/Android release qualification remain unchanged.

## Explicit execution catalogs

The package includes the default and c703 catalogs together with the explicit
Mac ARM64 scalar and Linux owned catalogs and their deployment contracts.
Admission compares each explicit catalog with the same file in the complete
packaged Core source and regenerates its contract from the captured registry
projection. The catalog CLI works directly from the extracted package:

    python3 -B /absolute/hepta-core-runtime/deploy/hia_mcp_catalog.py --execution-mode linux-owned-native-v1 --output /absolute/reports/linux-owned-contract.json

Use macos-arm64-scalar-executable to inspect the Mac scalar selection.
Each execution mode retains its existing configured host, operator, installation
manifest and actual-call requirements. The package's qualification scope remains
the profile recorded in its original release reports.

## Explicit operator installation

Use the existing normal Linux login and explicitly selected existing SSH aliases.
Keep the report outside the package. The original installer still checks those
actual hosts, requires its original user-systemd environment, refuses an existing
installation, and preserves the original rollback behavior.

```sh
python3 -I -B /absolute/hepta-core-runtime/deploy/install-operator-user.py \
  --binary /absolute/hepta-core-runtime/bin/hepta-runtime \
  --release-manifest /absolute/hepta-core-runtime/manifest.json \
  --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --host main=EXISTING_SSH_ALIAS --out /absolute/reports/install.json
```

Use the original `--check-only` to inspect declared hosts first. That inspection
performs original SSH probes; standalone package admission performs no host probes.
Supplying only one package-selection argument is an error. A changed package is
refused before service activation. Omit both selection arguments only for the
original clean Git-checkout path; failed package admission never falls back to Git
or an unbound binary.

## Explicit upgrade

The same package-selection arguments are available on
`deploy/upgrade-operator-user.py`. Its original successful real-host matrix,
installed host set, matching source revision and binary, original active process,
selected independent recovery service, once-only job recovery, rollback checks, and unchanged
configuration/token requirements still apply. Source-only or mocked service tests
are not such a matrix. The receipt labels package source identity as the
caller-selected declaration with its exact retained inventory; it manufactures
no Git HEAD.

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

    python3 -I -B /absolute/hepta-core-runtime/deploy/upgrade-operator-user.py \
      --release-manifest /absolute/hepta-core-runtime/manifest.json \
      --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
      --binary /absolute/hepta-core-runtime/bin/hepta-runtime \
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


A successful admission or `--help` smoke only checks archive/client compatibility.
Actual installation and upgrade remain separate operations with their own
original reports and authority.

## Release workflow client smoke

After the original build, cold, language, MCP and six formal gates, the release
workflow checks the sealed archive receipt against the same source pair, validates
every member, and creates a new private extraction using descriptor-bound writes.
Only newly created files receive the selected ordinary modes. It then actually
runs standalone admission with Client import and both operator entry points with
`--help`, without Git metadata. The retained smoke report and original Python
streams bind the original archive and manifest digests; Runtime execution and
service installation remain false for this check.

The first installer refuses every pre-existing unit/config/token name, including
a dangling symlink. Its initial files are published atomically with create-only
semantics; a name introduced after the initial check also causes refusal.

## Standalone manifest-v2 compatibility

The independent `scripts/build_private_release.py` builder retains its closed Linux manifest-v2 format. The same operator entry points accept this format only by its explicit manifest SHA and exact schema. The standalone manifest declares source/build metadata and verifies complete payload bytes; it does not contain or inherit the v3 formal, cold, language or MCP qualification. A v3 admission failure never selects the standalone consumer as a fallback. Newly built standalone packages include the versioned consumer and the original install/upgrade Python import closure, and can be consumed without a Git checkout.
