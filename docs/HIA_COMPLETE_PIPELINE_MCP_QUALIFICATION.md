# Complete source-pipeline MCP qualification

`tests/hia_complete_pipeline_mcp_integration.py` adds a qualification for the
explicit `hepta.hia.agent.complete-pipeline-source-object.v1` profile. It uses
the ordinary Runtime MCP router and original process owner over loopback
OpenSSH. Disposable GitHub SSH remains the default; an explicit development
profile can observe an already configured same-host connection. The caller
uses the existing twelve tool input schemas.
The administrator alone chooses the six source-pipeline configuration fields.

This driver is additional to the existing native-helper qualification. It
does not replace that gate or turn the finite source profile into an installed
Worker release. Passing its source tests does not establish native or MCP
qualification. An actual PASS needs the entire driver to finish on the exact
selected Runtime and Hepta commits, followed by confirmed cleanup.

## Required original evidence

The driver reuses the existing exact-source admission, original cold compiler
admission, bounded process capture, disposable SSH owner, terminal observation
and complete stdout/stderr retention in
`tests/hia_native_helper_mcp_integration.py`. It verifies the actual driver and
support files against their immutable Git blobs. It compiles the exact admitted
support source bytes directly before the private cache exists; an importable
bytecode cache is not accepted as a substitute for those bytes.
The complete importable Python closure is checked before and after tool calls.

The cold report must contain the original successful matching-source cold
qualification, all eleven required checks, the original nested report, and
the same three fixed-point compiler hashes. The original 180-second cold and
3-second cleanup limits are required. Partial B1/B2/B3 output and a report
from another source revision are insufficient, even if compiler bytes match.

From that compiler the driver invokes the actual current
`build_hia_core_workspace_pipeline.build` and retains its original executable
and `build.json`. It obtains worker/backend/catalog pins through the fixed
isolated source launcher. Its environment is preserved; the presence of any
`HEPTA_HIA_*_MANIFEST` selector, including an empty one, refuses the scenario.
The driver never clears another producer selection or fabricates an installed
Worker receipt.

## Actual sequence and retained result

The tool client reads the issued complete catalog, profiles and primitive-v8
example. It retains all input artifacts before creating the compile-only
context, then imports the Core, verifies Core admission and emits one native
x86-64 ELF object. The limits retain the existing direct-worker native
scenario: 600000 ms total context, 20000 ms native call, 256 MiB context memory;
Runtime retains its 120-second worker and 1 GiB worker memory settings. There
are no timeout, source-inventory or gate-reduction switches.

The context-bound sequence finishes before bulk artifact readback. Readback
uses the existing 65536-byte page maximum, the existing 8 MiB per-artifact
bound and a 64 MiB total bound. It preserves exact complete bytes for:

- Original Core, canonical Core, context, issued profile and catalog.
- Candidate binding and all seven observations: operator build, cold report,
  compiler executable, source manifest, workspace, source context and source
  binding.
- Core-admission receipt and its same-subject evidence.
- Outer build receipt, complete raw-file inventory, original `core.o`, original
  `workspace.receipt.json`, and the separately returned native artifact.

Checks bind the exact input, context, candidate, source installation, complete
output files and completed native capture. Duplicate JSON keys and nonfinite
numbers refuse admission. The inner producer's source-only limitations remain
unchanged, including `Agent_MCP_integrated=false`; the external integration
report is separate evidence of this tested transport route. The generated
object is not loaded or invoked, and no machine refinement is claimed.

Four validly shaped unsupported requests must receive their exact Runtime
profile refusal without creating a worker: shared emission, emission without
Core receipts, machine-code verification and slot observation. Budget errors
cannot satisfy these checks.

The candidate, Core proof and emission must each retain a different original
durable owner, a confirmed successful terminal record, and complete worker
stdout/stderr obtained through the process tools. Reusing their exact request
keys and bodies must return the original responses with no new jobs. The
driver then restarts the real MCP process and repeats those observations,
requiring the same original results, jobs and confirmed terminal states.

On HOLD, cleanup reconciles only this fresh controller's original job IDs.
Unknown or failed workers retain actual output; cancellation never creates a
successful result. Cleanup errors keep the report on HOLD. Evidence includes
the fsynced intent/response journal, full protocol sessions, readback index,
original worker captures and `report.json`.

## Running the actual gate

Use a disposable GitHub-hosted Linux x86-64 runner authorized for the existing
loopback SSH qualification. Build Runtime through its original reviewed build
gates from the selected exact commit. Keep the complete successful cold
qualification and all nested originals in place. The driver must be the
tracked file in the selected Runtime checkout. The output directory must be
new and beneath that runner's `RUNNER_TEMP`.

```sh
/absolute/python3.14 -I -B \
  /absolute/runtime/tests/hia_complete_pipeline_mcp_integration.py \
  --runtime /absolute/runtime/target/debug/hepta-runtime \
  --runtime-source /absolute/runtime \
  --expected-runtime-source FULL_RUNTIME_COMMIT \
  --hepta /absolute/hepta \
  --expected-hepta-source FULL_HEPTA_COMMIT \
  --cold-report /absolute/original/cold-report.json \
  --output /absolute/runner-temp/complete-pipeline-mcp \
  --allow-disposable-sshd
```

The source controls can run independently:

```sh
python3.14 -I -B tests/test_hia_complete_pipeline_mcp_integration.py
```

Their receipt-shaped inputs are explicitly inert data fixtures. They exercise
byte custody, capture completeness, scope and source refusals; they do not run
a native compiler, create an MCP worker or establish a native PASS. The Rust
historical-owner control also includes the retained `967184` catalog: none of
the three reviewed historical owner contracts can acquire new source fields.

## Prepared producer bytes and reviewed-object continuation

The default `identity` scene and the reviewed loop/call scene are distinct
programs. A default object's exports cannot satisfy the native consumer's
three `probe_*` entries. The continuation preserves both real scenes.

Add `--prepare-reviewed-continuation` to the default invocation to publish
`prepared-context.json` only after the original MCP scene, three owner
captures, same-key replay, MCP restart, source checks and cleanup succeed.
This selection cannot be combined with `--execute-reviewed-object`.
The producer additionally retains each actual owner's original JSON record,
the exact worker stdin and process request, complete original stdout/stderr,
and the successful terminal observation after restart. The process request
digest binds stdin, executable, argv, working directory, transport-argument
digest and the unchanged 120-second / 1 GiB worker limits. No old record is
reconstructed from the intended request.
Both successful terminal observations must carry the exact original process
request's 32-hex launch nonce and integer terminal-publication protocol 1.

The descriptor pins the frozen original report, journal, configuration,
installation command, all native pipeline build files, complete readback and
three owner capture directories. Its closed inventory permits at most 128
owned regular files in at most 32 directories, 32 MiB per file and 64 MiB in total. Duplicate paths,
links, writable custody, changed bytes or modes, incomplete terminals and
different source or installation bindings refuse continuation. The reader
rechecks original Core admission and delivery through the existing validators.
It checks the original issuing reference of every retained readback, the
original three responses and their two replay observations. It never executes
or repairs a predecessor owner.

For a new reviewed scene, keep that entire original directory in place and
add these options to the otherwise unchanged consumer invocation:

```sh
--execute-reviewed-object \
--prepared-context /absolute/runner-temp/complete-pipeline-mcp/prepared-context.json \
--expected-prepared-context-sha256 ORIGINAL_SUCCESSFUL_PUBLICATION_SHA256
```

The expected SHA comes from the successful producer's publication result.
CI checks it against the descriptor bytes and passes it as the previous
step's output. The continuation requires the same exact Runtime and Hepta
commits, actual Runtime binary, interpreter path/version, Python source closure, cold
originals and environment profile. The installation command runs again and
must return the original three pins. It reuses the already built original
pipeline executable and build manifest; it does not rebuild a replacement.
Changing either source revision requires a fresh matching cold result and a
new producer qualification. An old `e271` record cannot qualify `3ddb` merely
because some compiler or backend bytes happen to match.

Only eight shared input labels can reuse previous actual MCP readback:
backend, catalog, examples, cold report, pipeline compiler, operator build,
source binding and source manifest. Each new issued reference must have the
same SHA-256 as the exact original bytes. The new readback stores both the
new reference and its original reference/path/descriptor provenance. A
different digest takes the ordinary live read path and all existing receipt
checks still apply. The original 8 MiB per-artifact and 64 MiB aggregate
readback limits count reused bytes as well as live bytes. Every original is
read back again at the end; mutation keeps the new report on HOLD.

The reviewed Core, new context, candidate binding, Core proof and evidence,
build receipt, producer receipt and object always come from the new actual
ordinary MCP session. They cannot be satisfied by the shared-input cache,
even if their bytes match a predecessor. The new scene has its own three
actual owners, the original four closed-scope refusals and complete source
checks. It invokes the unchanged reviewed native consumer, then performs
the original same-key and restart replay against those new original owners.
The consumer's exact fixture, three native results, image/ABI checks and
limits remain unchanged. The prior default scene remains fully retained.

These options change neither the original 60-minute CI job budget nor any
context, worker, linker, native-execution or cold-start limit. A source
control PASS, a reusable descriptor or an incomplete native scene is not a
whole CI, installed Worker or current-source product qualification.

## Audited source-pair CI

The audited candidate workflow selects the exact Hepta commit and matching
catalog recorded in [the active source-pair document](HIA_SOURCE_PAIR_INTEGRATION.md).
Its original cold, language, Typed, native helper, terminal and ARM-owner gate
bodies remain in place. The original 60-minute job and all inner limits remain
unchanged. Four additional stages retain their own outcomes:

1. Complete-pipeline source/custody/refusal controls.
2. Public API and ordinary build API/CLI through the actual complete producer.
3. Isolated Agent workers, original native process capture and restart replay.
4. Actual MCP transport, original SSH owners and complete result readback.

The new native stages require the same successful cold result. The MCP stage
also requires the original source controls and exact Runtime build. The stage
summary reports PASS only if every original, Typed and complete-pipeline stage
succeeds; a skipped, timed-out or failed stage remains HOLD. All three new native
evidence directories are included in the retained artifact even on failure.
This wiring schedules the gates; it is not an observed native or MCP PASS.

## Explicit private local SSH profile

`private-local-ssh-v1` uses the existing source-pinned
`tests/hia_private_local_ssh.py` fixture for this complete-pipeline driver.
Select it with `--environment-profile private-local-ssh-v1`,
`--allow-private-local-sshd`, and `--private-local-root` naming an existing
absolute canonical directory owned by the current non-root user without
group or other write access. The new `--output` must be beneath that root.
Omit `--allow-disposable-sshd` and both `--existing-dev-*` fields. Inherited
`HEPTA_HIA_*` and `HIA_TRANSPORT_*` selectors refuse admission before setup.

The fixture owns a temporary loopback SSH endpoint, credentials, known-host
file, and explicit client configuration. Runtime receives that configuration
through `hosts.loopback.ssh_config_file`, preserving the fixture's `-F`
selection. It does not edit the user's SSH configuration, authorized keys,
known-host files, or an existing daemon. It uses the existing user systemd
bus and preserves the original same-UID, boot, Python, source-byte, file
identity and resource-property checks. Every checked call revalidates the
selected private endpoint. Cleanup retains errors and removes only the
fixture's original owned process and credential identities.

For the invocation above, replace `--allow-disposable-sshd` with:

```sh
  --environment-profile private-local-ssh-v1 \
  --allow-private-local-sshd \
  --private-local-root /absolute/current-user-workspace
```

Keep the exact source pair, Runtime binary, original same-host cold paths,
all other arguments, budgets, complete readback, owner replay and cleanup
gates unchanged. This profile is separate evidence for its task-private
endpoint; it does not establish that the existing system SSH service or the
GitHub-hosted environment passed. It does not expand the default source-only
producer or authorize the optional reviewed-object scene implicitly.

## Explicit existing-development-host profile

`existing-dev-ssh-v1` is an independent qualification environment for a
development machine whose existing SSH and user systemd already meet the
requirements. It keeps the source-pipeline producer, exact source pair,
original cold admission, worker limits, owner retention, full readback and
restart gates above. It does not set `GITHUB_ACTIONS`, `RUNNER_ENVIRONMENT`,
`PATH`, `HOME` or authentication variables to simulate the GitHub environment.
The default GitHub route and the original native-helper driver keep their
existing authorization conditions.

Select the profile explicitly, omit `--allow-disposable-sshd`, and supply an
existing absolute canonical workspace owned by the current non-root user
without group or other write permissions:

```sh
/absolute/python3.14 -I -B \
  /absolute/runtime/tests/hia_complete_pipeline_mcp_integration.py \
  --runtime /absolute/runtime/target/debug/hepta-runtime \
  --runtime-source /absolute/runtime \
  --expected-runtime-source EXACT_RUNTIME_COMMIT \
  --hepta /absolute/Hepta \
  --expected-hepta-source EXACT_HEPTA_COMMIT \
  --cold-report /absolute/cold/report.json \
  --environment-profile existing-dev-ssh-v1 \
  --existing-dev-root /absolute/current-user-workspace \
  --existing-dev-ssh-target ssh://CURRENT_USER@127.0.0.1:22 \
  --output /absolute/current-user-workspace/new-mcp-result
```

The port must be explicit and the URI must name the actual current user and
`127.0.0.1`. The driver observes `/usr/bin/ssh -G` with the same options as
Runtime's ordinary `ssh_base`. The effective configuration must already use
batch authentication and strict host-key checks, disable host-key updates,
agent additions, connection multiplexing, X11 and agent forwarding, and have
no configured proxy, local or remote command, known-host command or forwarding
rule. Runtime's ordinary SSH, health and PTY constructors explicitly use
`UpdateHostKeys=no`; the development observer uses the same ordinary SSH
arguments. This disables automatic learning of additional server host keys
while preserving the original authentication sources, strict host-key checks,
batch mode and connection timeout. Operators retain responsibility for host
key rotation. No user or system SSH configuration file is edited.

The effective configuration must also already have `CheckHostIP=no`, because
OpenSSH can otherwise write additional address entries to known-host files.
The [OpenSSH configuration documentation](https://man.openbsd.org/ssh_config)
describes both behaviors. Missing or ambiguous policy fields refuse admission.

The driver retains bounded original command stdout/stderr and unique intent
records before dispatch. It reads the selected SSH configuration and known-host
files without writing them, preserving file identities and effective policy
through the MCP calls. Authentication may use an already available agent;
the driver does not start or alter one. It checks the same UID, boot, Python
executable/version and a newly created private original file's inode and bytes
through the existing connection. The original remains under custody for the
remainder of the gate.

An existing `/run/user/UID/bus` Unix socket is required. One named transient
user unit runs `true` with CPU and memory properties, using the existing bus.
Acceptance of those properties is prerequisite evidence; it is not a proof
that limits were enforced or that HIA executed. No `sudo`, sshd startup,
service/linger change, key creation, known-host update, SSH configuration edit
or global permission change is part of this profile. Cleanup verifies that
observed files remain unchanged and retains any drift instead of restoring
user files. A failed or unknown command remains HOLD with its original capture.

Source controls in `tests/test_hia_existing_dev_ssh.py` exercise selection,
policy refusals, input custody and failure identity without executing SSH.
They establish neither a live connection nor a native/MCP PASS. A connection
from an external controller to a host does not establish that host's own
noninteractive loopback path. Each host must supply its own actual evidence.

## Qualification boundary

A successful report applies to the issued finite Core example, its complete
source-pipeline object, ordinary MCP transport and retained-owner replay on
the selected Linux source pair. It does not prove all-input compiler
refinement, whole-Worker native implementation, generated-object execution,
ARM/mobile delivery, performance superiority or Agent optimization benefit.
Those remain separate qualification gates.
