# Private local SSH qualification

The explicit `private-local-ssh-v1` environment lets an administrator run the
existing HIA integration scenes on a Linux x86_64 development host with an
existing user-systemd bus. It starts one rootless loopback OpenSSH daemon with
a private identity and known-hosts file. It does not reuse or modify the user's
SSH authentication, change system services or linger, or inherit a GitHub
qualification result.

The existing GitHub profile retains its original GitHub-hosted environment
checks. The existing-dev profile retains its nonmutating authentication and
effective-policy checks. The private profile is a separate, recorded selection.

## Administrator configuration

`HostConfig.ssh_config_file` is an optional JSON pathname, never an MCP tool
argument. When absent, the original OpenSSH executable selection and arguments
are unchanged. When present, the native system-SSH routes select
`/usr/bin/ssh -F <file>`. This applies to durable jobs, host health, native PTY
transport and remote document transport; the inherited SFTP resolver remains
its separate OpenSSH configuration implementation.

This first private configuration supports one explicit non-root user and one
canonical `ssh://user@127.0.0.1:<port>` target with a port above 1023. Its single
`Host *` scope must name one private identity and one known-hosts file in the same
private directory. The known-hosts file must contain exactly the selected
loopback Ed25519 host entry.

The controller uses the existing descriptor-relative, no-symlink file boundary
to read the configuration, identity and known-hosts inputs. Each must be a
current-account-owned, mode-0600, single-link regular file of at most 16 KiB in
an owned mode-0700 directory. The first admission pins their inode metadata and
complete byte digests. Subsequent use checks the same selection; a clone cannot
accept changed inputs by selecting new pins.

The accepted configuration has a fixed directive allowlist. It requires strict
host-key checking, batch mode, identities-only authentication, no identity
agent, no password or keyboard-interactive authentication, no learned host
keys, no connection sharing, no forwarding and no local or remote command.
`Include`, `Match`, `ProxyCommand`, `ProxyJump`, `LocalCommand`,
`KnownHostsCommand`, duplicate directives and dynamic interpolation are refused.
Unsupported files or platforms fail admission without falling back to ambient
SSH configuration.

## Selecting a qualification scene

Choose an existing absolute canonical workspace owned by the current non-root
user, without group or world write permission. The fixture creates a new
mode-0700 output companion directory; paths containing SSH configuration
metacharacters or whitespace are unsupported.

Add these arguments to either observer's complete existing source-pinned
invocation:

```text
--environment-profile private-local-ssh-v1
--allow-private-local-sshd
--private-local-root /absolute/owned/qualification-root
```

Do not combine these with `--allow-disposable-sshd` or existing-dev selections.
The profile rejects inherited HIA producer overrides. No GitHub environment
variables are manufactured or required.

Before the default twelve-tool observer, make the fixed reviewed catalog
checker available in the selected Runtime repository, including in a shallow
or exact-commit checkout:

```sh
git -C /absolute/hepta-runtime fetch --no-tags --depth=1 \
  https://github.com/TrillionniumFoundation/hepta-runtime.git \
  02c390876d4681ddfb90bb9dd6269bbf4e6f6419
git --no-replace-objects -C /absolute/hepta-runtime cat-file -e \
  02c390876d4681ddfb90bb9dd6269bbf4e6f6419:deploy/mcp_tool_contract.py
```

This adds the exact historical object without changing the selected checkout.
The observer still executes its original reviewed-checker comparison against
that fixed source and the current checker. The common, audited and explicit
product workflows already fetch this object. The separate v9 observers do
not invoke that catalog crosscheck.

For the default twelve-tool scene, use
`tests/hia_native_helper_mcp_integration.py` with its original exact source,
runtime binary and cold-report arguments, plus `--assembly-v2 --native-slot-status`.
This retains the original twelve-tool, keyed replay, restart and native slot
observations.

For each independent v9 scene, use the selected Hepta
`experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py`, with
the original exact installation and newly observed object pins. Run
`module-built-classic-v9-object-development-v1` and
`module-built-classic-v9-native-core-object-development-v1` separately.
Each needs its own fresh output directory. The full compiler subject, worker
limits, MCP limits and refusal controls remain unchanged.

The v9 selection is administrator configuration: `selfhost_module_profile`
selects one of those two profiles and the existing
`selfhost_compiler_manifest` / `selfhost_compiler_sha256` pair binds its
complete installation. Runtime forwards the explicit module profile to the
worker. The native-Core profile additionally binds
`selfhost_module_native_helpers_sha256` to the installation's returned
`native_helpers_sha256`; the module-only profile omits that field. The Core
composition owns its internal helper selection. A separately supplied
`native_helpers_manifest` is not part of this route. The selected helper
identity remains bound in the worker envelope and proof-checker records.
These private fields do not extend the twelve public tool schemas.

The separately versioned capacity-v96 module and native-Core administrator
selections are documented in
[Explicit capacity-v96 module selections](HIA_SOURCE_PAIR_INTEGRATION.md#explicit-capacity-v96-module-selections).
They keep the same private-SSH admission and cleanup requirements. The original
v9 qualification invocations above retain their original profile selections;
their outcomes do not qualify a capacity-v96 installation.

## Original evidence and cleanup

Both observers load the same fixture from exact selected Runtime Git bytes and
record its SHA-256. The fixture creates private Ed25519 keys, authorized_keys,
known_hosts, client/server configuration and logs. A fixed Python execv adapter
lets key generation pass an empty key passphrase while preserving the bounded
capture's original PID and process group; the capture validator remains intact.

Before qualification, real SSH must observe the same current UID, boot,
Python, marker bytes and original marker device/inode. A real user-systemd
transient command must accept the original CPU and memory properties.
These observations establish the environment prerequisite; they do not alone
establish HIA correctness, resource enforcement or MCP qualification.

Retained command records preserve the original argv, bounded stdout/stderr,
return status and capture identity. The observer records
`environment_profile` and the actual surrounding environment observations.
The fixture uses a small explicit environment without ambient tokens or agent
credentials.

Finally, the observer reconciles its original worker jobs and closes the MCP
transport. The fixture then stops only its own daemon session, reaps its
leader, checks the port and removes only the private credential inodes it
created. Changed or foreign inodes are preserved and reported as cleanup
errors. Existing user/system SSH files are checked for changes and never
restored or overwritten. Cleanup errors force HOLD.

A local PASS remains specific to this explicit local profile. It does not
replace the original GitHub pair gate, prove independent refinement, or
authorize production deployment. The v9 scenes remain object-only and do not
invoke the generated compiler objects.

## Explicit capacity-v97 successor

The independent successor adds two administrator values:

- `module-built-classic-v9-capacity-v97-object-development-v1`
- `module-built-classic-v9-capacity-v97-native-core-object-development-v1`

Each requires its actual compiler manifest and SHA-256. The Core selection also
requires the SHA-256 of its internal `core-helpers.json`; the module selection
omits that field. External helpers, delivery and execution remain mutually
exclusive. The original five and both capacity-v96 routes retain their own
identities and refusal rules. Older retained catalogues cannot acquire these
new selections.

The source proposal remains unavailable while artifact or canonical pins are
unknown. A qualified v96 installation does not qualify this successor. The final
Core source closure, installation manifests, Worker/backend/catalog identities,
Runtime source pair, original Rust gates and both ordinary MCP routes require
new actual bindings and results. These administrator fields do not become public
MCP arguments or grant target-execution authority.
