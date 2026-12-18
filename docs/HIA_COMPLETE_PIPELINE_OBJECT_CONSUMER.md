# Explicit use of a complete-pipeline object

The ordinary complete-pipeline source profile still returns an unexecuted ELF
object and its original producer receipt. The optional
`--execute-reviewed-object` qualification consumes that exact MCP delivery in a
separate, finite native application. It does not add an MCP tool, alter any of
the twelve input schemas, enable `hia_emit` shared output, authorize a machine
claim in `hia_verify`, or make a retained receipt a general execution permit.

The implementation is `tests/hia_complete_pipeline_object_consumer.py`; the
explicit entry is in `tests/hia_complete_pipeline_mcp_integration.py`. The
default source-object qualification remains available without the new flag.

## What executes

The selected fixture is ordinary primitive-v8 Core with a private `sum_to`
function and three exported, zero-argument `u32` functions. It uses a closed
block loop, branches, wrapping arithmetic and ordinary HIA calls. The three
exports evaluate `37 + sum(range(n))` for `n = 0, 5, 8`, producing distinct
Linux exit statuses 37, 47 and 65. The input Core must exactly match this
reviewed fixture; the consumer does not accept arbitrary programs or choose
an arbitrary command from a receipt.

The driver uploads the fixture using the ordinary `hia_candidate` request,
obtains the existing Core-admission proof through `hia_verify`, and emits it
through the actual `hia_emit` object route. All original discovery, source,
installation, build-file, worker-owner, terminal and restart-replay controls
remain in place. The seven original observations, exact `core.o`, and exact
`workspace.receipt.json` are read back through ordinary MCP.

Before the fixed MCP context starts, a bounded child builds the repository's
existing HIA static ELF linker from the same admitted cold compiler. Object
parsing, symbol resolution and ELF layout execute in that HIA application.
Neither a host assembler nor a host linker is used by this consumer. The host
still performs source admission, file custody, evidence capture and execution
supervision.

For each selected export, the consumer sends the same original object to the
newly built HIA linker. The linker returns a standalone ELF executable whose
startup calls that zero-argument export and passes its result to Linux
`SYS_exit`. There are three independent final files and three independent
native processes; the original MCP object is unchanged.

## Checks before execution

The independent Core VM runs the same fixture under 4,096 steps, zero heap
bytes and call-depth 8. Its results must match the elementary arithmetic
oracle. This establishes the finite source-level reference observation.

The object checker accepts one executable, nonwritable `.text`, the exact
three public symbols, no imports, no relocations, an empty nonexecuting stack
note and the reviewed bounded ELF metadata. A relocation, extra public name,
writable text or additional allocation authority is refused before execution.

The final-file checker independently reconstructs the expected layout for
comparison only. It verifies every supplied final byte against the existing
linker's closed layout: the ELF header, three exact program headers, one RX
text mapping, an empty RW data mapping, a nonexecuting stack, a fixed SysV
startup, the exact selected call target, the complete original text and every
padding byte. The actual executable is always the HIA linker's output; the
comparison model is never published or executed in its place.

The actual original final bytes are copied into an owned memfd and the kernel
must report all required write/grow/shrink/seal seals. Execution names the
still-held parent descriptor at `/proc/PARENT_PID/fd/FD`, so no named final file
is reopened as execution authority. The existing bounded process owner
captures the child result and owns process-group cleanup. The same descriptor
identity, complete bytes and actual seals are checked after completion and
then closed. The recorded final ELF file is an evidence copy, not an execution
permission grant.

The process has an empty `PATH`, no input and a zero-byte stdout/stderr budget.
The expected exit status is an exact, nonzero integer. A wrong status, stream
output, policy refusal, expired budget or incomplete observation remains a
HOLD with its first original evidence. The consumer cannot be reused after an
attempt; it does not silently execute a replacement.

## Scope and budgets

| Boundary | Fixed budget or rule |
| --- | --- |
| Existing source context | Unchanged 600,000 ms |
| Existing native producer | Unchanged 20,000 ms |
| Existing worker | Unchanged 120 seconds and 1 GiB |
| Separate HIA linker build child | 120 seconds |
| Each sealed native linker call | 20 seconds |
| Each final application | 5 seconds, zero input/output bytes |
| Reviewed object and final file | At most 1 MiB each |
| Original source/cold/compiler selection | Same exact Git source and admitted cold originals |

The separate build/link/use budgets do not replenish the source context or
change the original producer deadline. The existing dev-SSH and disposable
GitHub environments keep their respective original prerequisites. Adding this
flag does not change SSH keys, agents, known-host files, services, AppArmor,
seccomp or execution policy. A denied existing prerequisite remains a HOLD.

## Invocation and evidence

Add `--execute-reviewed-object` to the already admitted full command for
`tests/hia_complete_pipeline_mcp_integration.py`. Keep the exact Runtime and
Hepta commits, original cold report, source paths, environment profile and
approved output directory. The existing dev profile still requires its actual
same-host SSH proof; this option does not turn a controller/remote-worker
topology into a same-host qualification.

The output's `object-consumer` directory retains the independent VM reference,
the bounded linker-build command and complete build outputs, original object
and producer receipt, each binary linker input, actual ELF output, complete
successful native linker capture, whole-file binding, sealed-descriptor
observations, actual streams and per-case results. Capture failures retain the
actual total stream lengths and explicitly mark whether each retained prefix
is complete. A zero-byte prefix with a positive total is never called complete
empty output. These lengths describe the original post-cleanup file snapshots;
they do not establish that every possible detached descendant has stopped.
A failed existing linker capture can retain only the capture metadata exposed
by that helper; its failure record explicitly says
`stream_bodies_retained: false`. Missing stream bodies are never manufactured.

The outer report separately records `external_object_consumer`. The original
source receipt retains `object_only: true`, `generated_object_executed: false`
and `machine_refinement_proved: false`: those remain accurate statements about
the producer's own operation. The separate consumer records whether its later
execution was actually observed. A later failed result is not relabeled as an
unexecuted object.

## What a passing result establishes

A native PASS requires the real MCP delivery, same-source HIA linker build,
three original linker runs, whole-file binding, three actual expected native
results, complete original owners and restart replay. It demonstrates one
finite, usable object-to-native-program path with original artifact custody.

Core admission checks the source program. Whole-file binding checks the
relationship between the object and the loaded executable file. The three
native results are differential observations. None is an independent proof
that every generated instruction implements every Core program. Accordingly
`machine_refinement_proved`, arbitrary-program execution authorization and
production deployment remain false. The verifier implementation, Python
supervisor, loader, kernel and hardware remain part of the trust boundary.
The process owner is not a sandbox for adversarial arbitrary code and does
not claim containment of detached descendants. The checked fixture has no
source operation to create such descendants, but full compiler correctness
is still an explicit open obligation.

`tests/test_hia_complete_pipeline_object_consumer.py` contains Source controls:
actual Core VM execution, actual HIA-linker execution in that independent VM,
byte/authority tampering refusals, typed capture refusals, real kernel sealing
at mocked process edges, descriptor closure and nonretry controls. These tests
are useful validation and never count as a native MCP qualification.

