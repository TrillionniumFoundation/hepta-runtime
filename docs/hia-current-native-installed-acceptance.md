# Current native installed consumer

`tests/hia_current_native_acceptance.py` is a separate consumer for the current
Hepta distribution profile: seven committed bootstrap roots and two derived
native frontend products. The historical source-F/distribution-D gate remains
unchanged. A source that already commits bootstrap products must not be passed
off as the historical source-only F.

## Execution prerequisites

Use a clean, complete Runtime checkout containing this consumer and a clean,
complete Hepta checkout. Both arguments require exact 40-character commits.
The driver admits its own bytes, the reused Runtime helpers, all importable
repository Python sources, the Hepta frontend manifest, all ten delivered
bootstrap/frontend images and their source bindings before building.

Run as a non-root Linux x86-64 operator with `git`, Python, `jsonschema`, `pip`,
OpenSSH and `strace`. The existing same-host SSH target must use the current
operator account, verified host keys and batch authentication. The consumer
checks the remote kernel boot ID, a fresh nonce, and the device/inode/UID/mode
of the same private file before installing or submitting jobs. A disposable
sshd is available only on an explicitly selected GitHub-hosted runner.

Wait for the compiler fixes and derived frontend to form one reviewed frozen
Hepta source before launching this expensive gate. In particular, a known
failed `fd79239bb953215417220aa8d61ee218c4168577` cold execution is not replaced
by a historical successful source or a previously produced distribution.

The invocation is:

```sh
python3 -I -B /absolute/runtime/tests/hia_current_native_acceptance.py \
  --runtime-source /absolute/runtime \
  --expected-runtime-source "$HIA_ACCEPTANCE_RUNTIME_COMMIT" \
  --hepta /absolute/hepta \
  --expected-hepta-source "$HIA_ACCEPTANCE_HEPTA_COMMIT" \
  --output /absolute/new-acceptance-output \
  --ssh-target "$HIA_ACCEPTANCE_EXISTING_SAME_HOST_TARGET"
```

Each shell variable must be set to the selected exact identity or existing SSH
target. The output directory must be new and outside both source trees. The
driver creates its own private Worker/controller state and never installs into
the production service location. A failed invocation retains raw output and
original job identities; it does not submit a replacement request key.

## What a passing consumer proves

1. The unchanged public default-distribution qualifier really calls PEP 517
   with omitted settings and with `hia.reference-wheel=false`. Both execute the
   native builder. The second call re-admits the same physical cold evidence;
   both complete distributions, installations, installed-source rebuilds and
   wheels are freshly constructed by their native owners.
2. The consumer reads both complete distribution stage inventories and raw
   captures, cold/compiler inputs, wheel archives, Store packages, every
   ordinary installed member, and byte-identical installed-source rebuilds.
   The original pip installation and seven CLI comparisons pass for each
   public call.
3. The ordinary installed `hia-worker-install` runs with an empty `PATH` and
   an actual `strace` execution capture. The published v26 controller must
   contain all nineteen roles. The installed native Worker entry, profile,
   catalog, config and role images are read and bound without changing the
   supplied host or filesystem policy.
4. The installed `hia-mcp-service` executes the original scripted HIA campaign:
   all eleven HIA tools, candidate verification and emission, evaluation,
   adoption, stale-adoption refusal and rollback. The native catalog is kept
   distinct from the general Runtime catalog.
5. `request_history`, `request_archive` and `usage_stats` execute through the
   actual native MCP endpoint. All pages are retained. Complete independent
   page counts, request states, tool counts and timestamps must agree with
   usage; metadata-only and session scope requirements remain explicit.
6. The installed native job observation role reads the actual original jobs.
   Each terminal result is checked against its same-host remote request,
   terminal bytes and witness. Restarting the MCP process and replaying an
   exact completed original request must return the exact response without
   creating or rewriting a durable job record.
7. The unchanged native process-owner suite executes its custody checks,
   pre-admission cancellation, 64 concurrent schema refusals and descriptor
   recovery. Both source identities and the installed role/config bytes are
   checked again at the end.

On failure, only original jobs under this new private controller and the exact
bound native Worker/SSH/remote-state authority are eligible for cleanup. The
actual installed native observation and cancellation images perform the
operations. Their binary request frames, stdout, stderr and exit results are
retained. Unconfirmed outcomes remain failures.

## Budgets and scope

The original native stages retain their limits:

| Stage | Seconds | Cleanup seconds |
| --- | ---: | ---: |
| bootstrap | 360 | 3 |
| cold | 360 | 3 |
| post-bootstrap | 360 | 3 |
| ordinary-release | 1830 | 3 |
| install | 360 | 3 |
| verify | 360 | 3 |
| installed-rebuild | 1830 | 3 |
| wheel | 3600 | 3 |

These are existing native-owner observer bounds. The original inner cold
deadline remains 180 seconds plus its original 3-second cleanup, and the
original release/rebuild work deadline remains 1800 seconds. The current public
default/false observer sums one fresh-cold call (756 seconds), two provided-cold
distribution calls (8751 seconds each), and the original 60-second installation
and CLI calls. Its total bound is 20178 seconds; it grants no extra time to an
individual native stage. The subsequent native Worker installer retains its
3600-second work limit and 3630-second outer observer. The original owner suite
keeps its per-case waits; its enclosing consumer observer is 3600 seconds.

This long independent profile is intended for an owned operator task. It is
not placed inside or used to extend the historical common gate's 90-minute
budget. A control-test pass or a source/frontend admission pass cannot replace
the full run.

`report.json` reports this component scope explicitly. It does **not** claim
historical F/D qualification, the original 1146-case protocol gate, replacement
of all 136 general Runtime handlers, complete native Worker qualification, or
production activation. The process-owner cancellation suite covers the
pre-admission boundary; it does not stand in for a post-publication cancellation
and crash-recovery campaign.

Run the consumer's evidence-boundary controls with:

```sh
python3 -I -B tests/test_hia_current_native_acceptance.py -v
```

## Explicit current installation result

The command accepts `--worker-install-result-profile legacy-wrapper-v1` or
`--worker-install-result-profile native-mode8-v1`. The default preserves the
previous wrapper contract and its original parser. Select `native-mode8-v1`
for a source that actually publishes the current native binder's mode-8
result and the protocol-03 default/compatibility MCP entries. Profile selection
is explicit; a failed legacy parse does not trigger a fallback.

The mode-8 branch reads the original installer stdout captured by this
invocation and requires its exact 21 fields. It binds the package, configuration,
controller manifest, native Worker image, common Worker profile and all six
specialized Worker profiles. It independently reads all 10 referenced files,
checks their complete hashes and original publication modes, and reads them
again before accepting the result. The native output is retained without adding
`schema`, `installed` or `source_attested` fields that its producer did not emit.

The selected Hepta source's complete profile reader then checks all 74 captured
source files against the exact clean Git commit, both release image families,
the original 19 controller roles, and all default/compatibility publications.
This is an image and source binding, not an execution qualification. The
fourteen-route campaign and original owner controls in this consumer execute
the actual installed `hia-mcp-service-legacy14` bytes and require exactly the
original 14 names. The installed default `hia-mcp-service` has its separate
16-route lifecycle consumer; its presence does not pass those tests.

The result records the explicit receipt profile and complete file bindings.
The same bindings are read again after the original campaign. All original
cold, release, installation, CLI, Worker and owner-suite budgets above remain
unchanged. No current mode-8 installation has qualified until its actual
installer stdout and all subsequent required gates have passed together.
