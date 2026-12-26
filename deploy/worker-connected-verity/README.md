# Explicit connected fs-verity Worker images

`connected-fsverity-v1` is an administrator-selected Linux Worker mode. It executes a connected regular-file inode protected by kernel fs-verity, while retaining the original sealed image capture as the byte reference. Its installation manifest, frozen owner, execution receipt and qualification result are separate from the default memfd route and `connected-exec-v2`.

An installation or source-control result is not Worker qualification. The earlier Ubuntu 24.04 sealed-memfd failure remains a separate result.

## Platform and administrator contract

The current contract explicitly selects Ubuntu 24.04 and pins the actual kernel, systemd, AppArmor and executable tool versions. AppArmor stays enforcing. Restricted unprivileged user namespaces, the original system policy and the original `user@.service` template remain unchanged.

Use a dedicated inactive user manager and a non-root operator account. The administrator operates in the initial user namespace; the Runtime operator must have no effective, permitted, inheritable or ambient capability there. The named profile mediates only the `sys_admin` capability needed for the exact private UID/GID mapping. It does not add an initial-namespace Linux capability.

The pinned Ubuntu 24.04 `user@UID.service` daemon is distinct from a Worker job unit. Its observed baseline is `ProtectControlGroups=no`, `NoNewPrivileges=no`, `Delegate=yes`, `Restart=no` and `KillMode=mixed`; its process has `NoNewPrivs: 0`. Installation and active-manager preflight require that exact daemon baseline. The named drop-in selects the profile and its preflight without rewriting these properties.

Worker job units retain their separate original checks: `ProtectControlGroups=yes`, `NoNewPrivileges=yes`, `Delegate=no`, `Restart=no` and `KillMode=control-group`, alongside their existing namespace, UID, seccomp and process-identity checks. A daemon observation does not satisfy Worker-unit admission.

The administrator separately provisions an ext4 filesystem with fs-verity support and 4096-byte blocks, mounted at `/opt/hepta-worker-connected-verity/<deployment>`. The installer never formats, changes filesystem features, mounts or remounts. Staging requires a writable `nosuid,nodev` mount without `noexec`. Installation and execution require the same filesystem remounted `ro,nosuid,nodev`, without `noexec`. Unsupported ioctls or a changed mount, path, inode or digest are refusals.

The closed `hepta.hia.worker-connected-fsverity.provision.v1` input binds the mode, deployment, account name/UID/GID, Runtime commit/tree and nine execution sources, one to sixteen original image files, all eight tool roles, exact distribution versions, original policy and manager template. Unknown fields, aliases, symlinks, hard links and substituted bytes are rejected.

## Create-only sequence

Perform administration in one authorized session. For a dedicated manager whose complete state is checked as idle, explicitly stop it before staging and explicitly start it after installation. A second SSH login can cause PAM to start the same manager; separate uncoordinated sessions are unsuitable. Unknown or active work must remain untouched.

Inspect the plan, then invoke the same command with `--apply`:

```sh
/usr/bin/python3 -I -B deploy/worker-connected-verity/install.py \
  --input /root/verity-provision.json --input-sha256 <input-sha256> \
  --phase stage
```

Staging creates each root-owned, mode-0555, single-link image at `images/<sha256>.elf`. It closes writable descriptors, enables and measures fs-verity, and verifies that root write, read/write and truncate opens fail. Record the actual `STAGED.json` SHA256.

After explicitly remounting that filesystem read-only, install with:

```sh
/usr/bin/python3 -I -B deploy/worker-connected-verity/install.py \
  --input /root/verity-provision.json --input-sha256 <input-sha256> \
  --phase install --stage-sha256 <actual-staged-sha256> --apply
```

Installation rechecks the exact inodes and creates only the deployment manifest, its preflight support files, a named AppArmor profile and one `user@UID.service` drop-in. It never replaces existing paths or starts/stops the manager. Parser acceptance precedes profile loading. Each operation is bounded to 300 seconds, including its bounded 20-second commands. Partial failures remain available for inspection; there is no automatic removal or fallback.

The manifest binds all nine inode fields, full image SHA256, kernel fs-verity digest, exact connected image names, policy/drop-in bytes and support files. The profile authorizes fixed tools and those exact image paths, with no directory-wide executable pattern or memfd execution permission. Original cgroup protection, namespace, UID, seccomp and no-new-privileges checks remain in force.

## Operator configuration and recovery

Use the existing Worker configuration and explicit `same-boot-native-terminal-development-v2` terminal profile, plus this top-level operator field:

```json
{
  "hia_worker_connected_verity": {
    "mode": "connected-fsverity-v1",
    "manifest": "/etc/hepta-worker-connected-verity/example/manifest.json",
    "manifest_sha256": "<actual-64-hex-sha256>"
  }
}
```

The path must be permitted by that host's existing read-path policy. Public tool arguments cannot grant this selection. Explicit null, another version, NativeRead, an installed-manager route or a conflicting selection is refused.

First admission validates the complete root-installed manifest before pending intent. The owner freezes the complete selection. Recovery compares that frozen selection and does not reinstall an image or redispatch an old effect.

The launcher opens the exact read-only inode, compares its bytes with the original sealed reference, verifies fs-verity and mount flags, and retains the descriptor through the ptrace execution stop. The observed executable must be that inode. The original caller then completes ordinary custody handoff and bounded cleanup.

## Qualification

Run the original qualifier with the explicit new source profile, execution protocol and pinned installation. Preserve all eight lifecycle cases, 25-second case limits, 600-second stages and the 1500-second whole owner. The new result is `actual_connected_verity_worker_exec`; it must not be reported as original sealed execution.

Actual qualification includes known-image execution, root tamper rejection, unknown memfd and unknown connected-image refusal, original Worker lifecycle cases and recovery without repeated dispatch. Pure controls can be run with `python3 -I -B deploy/worker-connected-verity/test_contract.py -v`; these neither load policy nor execute native Worker code.
