# Ordinary macOS ARM64 scalar slots

The explicit `macos-arm64-scalar-executable` mode connects the ordinary HIA
Agent, its persistent slot state, and the Runtime MCP adapter to actual
Darwin ARM64 execution. Select it in the operator's Worker configuration.
The public caller supplies a program and an operation; the operator supplies
the host, compiler, SDK, installed source identities, and state directory.

## Select the installed combination

Use a Core installation and Runtime build prepared from the same reviewed
source combination. The Core declaration in
`hepta/hia_macos_scalar_profile.py` generates
`docs/HIA_AGENT_MACOS_ARM64_SCALAR_TOOL_CATALOG.json`. The Runtime author
embeds that complete selected catalog as
`src/mcp/hia_tool_catalog_macos_arm64_scalar_v1.json` and checks its deployment
contract. Use the resulting catalog, Worker, and backend hashes in the
operator's ordinary `hia_worker` profile.

Set all three selection fields together:

| Field in `hia_worker` | Value |
| --- | --- |
| `execution_mode` | `macos-arm64-scalar-executable` |
| `macos_clang` | Absolute permitted path to the selected compiler |
| `macos_sdk` | Absolute permitted path to the selected macOS SDK |

Retain the ordinary profile's host, Python executable, working directory,
state root, artifact roots, installation hashes, and request timeout. The
configured host must be a writable, executing Mac operator host admitted for
the existing detached SSH transport. The compiler and SDK paths must be
within its allowed read paths, outside its protected paths and mutable state
root. Runtime validates these choices before launching the Worker.

This selection is exclusive with other HIA producer selections, sealed Worker
release selections, native-read owners, legacy observations, and terminal
owners. The `c703-native-v1` build does not admit it. A profile without the
three selection fields continues to select its existing ordinary contract.

Inspect the effective configuration and MCP discovery after startup. The HIA
portion of the selected tools list contains exactly these four tools:

| Tool | Purpose |
| --- | --- |
| `hia_describe` | Obtain the installed catalog, execution profile, and resource references |
| `hia_artifact` | Capture a source artifact through the configured artifact boundary |
| `hia_read` | Read an artifact issued by this Agent store |
| `hia_scalar_slot` | Install, publish, invoke, roll back, recover, or observe the ordinary scalar slot |

Runtime also exposes its other configured tools. Its selected HIA catalog is
the complete four-tool contract. Use the schemas returned by that discovery
for each request. In particular, use the returned catalog hash and execution
profile; a profile identifier or a catalog file by itself does not establish
an installed native image.

## Program and call semantics

The finite producer accepts one pure wrapping scalar Core function, with
zero through six unsigned scalar parameters and one unsigned scalar result.
Its declared scalar types are `u8`, `u32`, and `u64`. Consult the generated
declaration for its accepted Core schemas, operations, source formats, and
current limits. Overflow stays explicit at the declared integer width in
operations such as `int.add.wrap`, `int.sub.wrap`, and `int.mul.wrap`.

Capture either canonical Core JSON or a supported assembly source artifact.
For assembly, the supplied `format` must equal the actual source header.
Assembly is expanded deterministically and the ordinary owner verifies the
resulting canonical Core again. This mode does not infer effects, rewrite
language versions, or introduce an optimization from Agent context.

Supply unsigned native arguments and results as canonical decimal strings.
The selected generation and epoch are also decimal strings; they use the
bounded range declared by the slot profile. Function names follow the Core
identifier rules, including a leading underscore. The actual function and
signature must still match the installed producer output.

## Operate one persistent slot

Each service root owns one `ordinary-scalar` slot. Every
`hia_scalar_slot` request includes the discovered `catalog_sha256`,
`execution_profile`, and an explicit `request_key`, plus the fields for its
action:

| Action | Additional fields | Resulting behavior |
| --- | --- | --- |
| `install` | `program`, `format`, `max_prepare_ms`, `max_live_generations` | Verify and prepare the original program; commit immutable baseline generation `0`, epoch `0` |
| `publish` | `program`, `format`, `max_prepare_ms`, `expected_current` | Prove and prepare an equivalent candidate; publish using the exact generation and epoch comparison |
| `invoke` | `function`, `arguments`, `max_prepare_ms`, `timeout_ms`, `expected_current` | Recover a current process owner when needed and perform one bounded native call through its real lease |
| `rollback` | `expected_current` | Select the immutable baseline; a changed selection advances the epoch |
| `recover` | `max_prepare_ms` | Reopen through a fresh service owner, prove and rebuild the retained selection |
| `status` | None | Read the retained selection without issuing native execution authority |

Use the complete `current` object returned by a successful operation as the
next `expected_current`. Both generation and epoch matter: rollback can
return to generation zero while advancing the epoch. A stale comparison is
refused before the requested invocation or publication.

A rollback already at the baseline leaves the selection and epoch unchanged
and returns no build receipt. A changed rollback returns its baseline build
receipt. Only `invoke` returns a native result and confirms native
termination. Status and recovery return neither a native result nor an
execution receipt.

Slot selection and the completed request journal share the actual AgentStore
connection and transaction. Build and invocation receipts identify the
artifacts retained for their respective operation. Use `hia_read`, or MCP
`resources/read` with a resource URI actually issued by that store, to inspect
them. A well-formed URI issued only by another store is insufficient.

## Reconnect and recover

Keep the original request key and complete request arguments when a response
is lost. Repeating that exact request returns its committed terminal response
when one exists. Reusing the key with changed arguments is a conflict.

An `E_HIA_REQUEST_UNKNOWN` response means the original request does not have
a confirmed terminal outcome. Observe the original key and use explicit
fresh recovery for retained slot state. A new request key is a new operation;
it does not resolve the original outcome. Status describes the selection,
and cannot establish that an uncertain invocation did or did not run.

Recovery validates the installation and retained artifacts, repeats proof
and exact rebuild admission, and obtains a new current-process owner.
Serialized state and old receipts do not recreate an old lease. The ordinary
Worker can restore the selected program when an operation needs a fresh
owner; the explicit `recover` action requires a fresh service owner.

## Qualification and limits

Read execution limits from the selected generated declaration. Preparation,
proof, native wall time, native CPU time, stack use, image size, and retained
generations have separate bounds. This Mac mode does not request Linux
cgroup CPU or memory controls, and it declares no Darwin address-space bound.
The generic Worker configuration's `memory_max_bytes` field does not establish
such a bound on this mode.

The proof scope is the declared finite Core/object model. Actual execution
adds per-call image, mapping, ABI, process, and termination observations.
Whole-ISA proof, general final-image proof, foreign pointers, Core resources
and effects, arbitrary historical-generation rollback, restored
cross-process leases, and detached-descendant containment are outside this
mode's declaration.

Qualify a concrete installation with the selected source hashes, original
budgets, actual Rust MCP and SSH transport, all six slot actions, fresh
recovery, and original-key replay and refusal cases. Keep failed, unknown,
and incomplete observations with their original inputs. A generated catalog
establishes the available interface; qualification records establish which
concrete source, installation, and execution combination was exercised.
