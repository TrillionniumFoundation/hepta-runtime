# Common and Typed qualification on an existing development host

The common MCP integration can use an existing Linux x86-64 development host
through the explicit `existing-dev-ssh-v1` environment. This joins its original
native identity and ordinary Agent scene to the supplied three-owner Typed
workspace. The final Typed artifact is compile-only ELF.

The default remains `github-disposable-ssh-v1`. Its original
`--allow-disposable-sshd`, `GITHUB_ACTIONS=true`, and
`RUNNER_ENVIRONMENT=github-hosted` requirements remain mandatory. The original
GitHub workflow keeps its full stages and limits and also runs the existing-SSH
source controls.

## Select the existing host explicitly

Invoke `tests/hia_native_helper_mcp_integration.py` with Python `-I -B`, the
original Runtime and Hepta source paths and exact commit IDs, the actual Runtime
binary, and the matching original cold report. Add:

- `--environment-profile existing-dev-ssh-v1`.
- `--existing-dev-root` naming an existing canonical directory owned by the
  current non-root user, without group or other write permissions.
- `--existing-dev-ssh-target` naming the existing same-user loopback SSH endpoint
  in canonical `ssh://USER@127.0.0.1:PORT` form.
- `--output` naming a fresh directory beneath that root.
- All seven original `--typed-scalar-workspace-*` fields: the fixed profile and
  the original graph, object and linker manifest paths with their exact SHA256
  values.

The operator obtains the seven fields from the actual Typed producer outputs.
The existing manifest checks preserve the source, compiler, role, image and
manifest identities. This environment requires the complete Typed selection.
The separate scalar execution, ARM-owner and native-slot scenarios keep their
existing GitHub qualification route.

The existing-host selection rejects `--allow-disposable-sshd` and inherited
`HEPTA_HIA_*` or `HIA_TRANSPORT_*` overrides. It records the actual environment
variables without synthesizing GitHub runner identity.

## Preserve the existing SSH and host configuration

The integration reuses `ExistingDevSSH`, which already serves the complete
pipeline producer. It requires the existing effective SSH policy, original
known-host files, current user, boot identity, Python identity and same original
inode to agree. It observes the existing user systemd bus and verifies that the
existing manager accepts the original bounded resource properties.

The profile creates its qualification files and owned transient workload
operations. It creates no SSH daemon, key, agent, host-key entry, user-manager
service or linger setting. It preserves the existing host protection policy.
If a prerequisite fails, the run retains its refusal and original streams.
There is no fallback to disposable setup.

The integration rechecks the original SSH policy and file identities around
ordinary HIA tool calls and at completion. Cleanup reconciles only the new
qualification controller's original jobs. It retains changed external files
and reports a failed cleanup rather than restoring another owner's state.

## Interpret the result by its actual source and environment

The report includes `environment_profile` and the observed GitHub environment
fields. A successful existing-host run establishes that its original common
scene and explicitly selected Typed scene passed through actual stdio MCP and
the existing same-user SSH route for the recorded Runtime/Hepta pair.

All original scene calls, refusal checks, worker limits, compiler checks,
returned-object comparisons, restart recovery and terminal checks remain.
The source controls additionally cover mixed profiles, malformed targets,
foreign or writable roots, inherited producer overrides, unsupported scenarios
and refusal without disposable fallback.

GitHub CI completion, production installation, a wholly native Worker journal,
general machine refinement and measured Agent optimization benefit each retain
their separate qualification requirements. This report preserves those scope
fields and does not grant new execution authority.
