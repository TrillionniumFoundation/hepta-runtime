# Fixed shared-head compiler executed by Runtime

This research route closes server-owned **source → actual configured compiler process → reopened proposal bytes**. Its profile is `shared_cosine_cremad96x256_source_compiler_v1`. It does not patch a PyTorch archive, execute the encoder, decide held quality, issue a generic weight-write capability, or activate a model.

## Administrator configuration and compatibility

The optional top-level runtime configuration member is:

```json
{
  "shared_cosine_compiler": {
    "executable": "/administrator/libexec/hepta-shared-cosine-compiler",
    "executable_sha256": "<exact Linux ELF SHA-256>"
  }
}
```

Absent configuration disables this route and serializes no additional member; old disabled policy digests therefore remain unchanged. Enabling or changing the pin changes the current policy. Root Cargo.toml and Cargo.lock are unchanged. The executable must be a normalized canonical path, outside caller workspaces and Runtime state, owned by root or the current administrator and not group/world writable. The tool caller cannot supply this path, a command, arguments, a method string, an owner, or a candidate.

The separate compiler implementation is the native V4 compiler plus `--source-stdio-v1`, currently qualified on research commit `f6e4fb9e9d3d65f9082fc41744d953c752acd2c9`. It preserves the same original source reader and numerical compiler. Its isolated CI `46274849963` passed twelve unit tests and actual sealed-descriptor, file-open, network and process-creation refusal probes. That worker result does not itself qualify this Runtime integration.

## Source and operations

Use `scripts/package_shared_cosine_source.py` locally to package one of the three complete original parent/basis pairs. Its safetensors envelope has exactly two U8 tensors, `parent_pt` and `basis_npz`; the first contains exactly 3,286,207 bytes and the second at most 4 MiB. The whole retained envelope is at most 8 MiB, its JSON header at most 16 KiB, and metadata is forbidden.

Open the envelope through the existing owner/policy-bound REA model session. All subsequent calls name only that session and its whole SHA. Actual immutable index rows, continuous nonoverlapping payload ranges, full source hashes and original transposed head storage are checked again. The former workspace path is not reopened.

```json
{
  "session_id": "<owned retained session>",
  "capsule_sha256": "<complete source envelope SHA>",
  "profile": "shared_cosine_cremad96x256_source_compiler_v1",
  "operation": {"kind": "shared_cosine_compiler_prepare"}
}
```

Preparation returns the semantic attempt ID and exact actual ELF digest. It performs zero model computations and does not reserve an attempt. Execute requires `shared_cosine_compiler_execute` with `expected_attempt_id`. Status uses `shared_cosine_compiler_status` and `attempt_id`. Completed evidence/candidate reads use `shared_cosine_compiler_read`, `attempt_id`, the fixed `artifact` enum, a byte offset and length 1–16,384. Hex chunks keep the complete response under 60 KiB. Existing 1 MiB requests and generic 1,024-element edits are unchanged.

## One durable semantic budget

The key contains complete original parent/basis/head identities, the fixed tied cosine graph, fixed method and full budget. Capsule wrapping, session IDs, owner strings, policy changes, caller nonces and ELF rebuilds do **not** create another budget. The first claim separately binds its real owner, exact policy, observed ELF and sealed input frame. Every access still checks current session ownership and policy. A different owner receives a uniform refusal and no saved result or path.

The owner-private attempt directory is create-only. Its parent is synced, the original claim file is written and synced, and its directory is synced before the only spawn path. A partial directory, incomplete claim, controller restart, failure or uncertain result can never launch the attempt again. Capacity is one local compiler at a time, acquired before large source/ELF reads. Queue cancellation consumes no attempt.

The retained task owns effect admission and capacity until the actual child has exited or been killed and reaped, including caller cancellation and shutdown. Controller shutdown freezes new compiler admission before draining this owner. A child receives a parent-death SIGKILL binding before exec and repeats it internally. Process output is capped; error/overflow/deadline/cancellation paths kill and wait. A pidfd pins the child lifecycle. An uncertain wait cannot return and release admission: ordinary interruptions are retried, other uncertainty freezes further compiler admission, and the original owner remains until an actual wait succeeds or ECHILD plus pidfd terminal evidence confirms no waitable live child. Cleanup has repeated bounded wait windows but may retain ownership beyond the computation deadline if the operating system cannot establish termination. A complete model result is never inferred from that case. Tokio 1.53.3 keeps drop-kill/orphan-reap state after ECHILD, so only already-terminal exceptional handles are retained in a bounded 64-entry tombstone store to avoid operating on a recycled PID; this does not leak the effect permit after terminal proof. No background retry or compensation algorithm is invented: the original model was never writable.

The configured ELF is copied to a sealed Linux memfd and the fixed request frame to a sealed read-only memfd. Exec uses the sealed ELF descriptor, a cleared environment, root cwd and fixed mode. The child enforces its own memory/CPU/descriptor/file-size bounds and the reused post-read file-open/network/process-creation denial policy. This is not a complete dynamic-library execution closure, hostile same-UID filesystem isolation or general network namespace sandbox.

## Computation and output meaning

The fixed method uses one analytic target CE gradient, rank-16 SVD directions, sixteen exact two-sided JVPs, target plus retained Fisher matrices, a 16-dimensional trust-ball solve and four DEV score contexts. It is derivative-assisted, not gradient-free. There are no encoder forwards or optimizer updates. The process wall budget is 75 seconds, CPU cap 70 seconds and address-space cap 1 GiB; the compiler also retains its original cooperative compute deadline.

After exit zero and actual reap, Runtime parses the bounded output frame, binds source/graph/method/input/selected bytes and the fixed completed cost record, and checks final F32 words with exact integer arithmetic: `25 sum(delta^2) <= sum(parent^2)`. It writes a private candidate and evidence, reopens both, verifies actual bytes and radius again, and publishes the complete proposal marker. Reads reopen and check retained outputs.

`configured_elf_execution_authenticated=true` means Runtime observed this configured, sealed ELF execute to exit zero and read back its output. It does not attest the compiler's source-build provenance, independently recompute DEV selection, establish held quality, or prove general NDU optimality. Those flags remain false. Partial compute counts are unknown after failure; the complete budget remains reserved. The output namespace is a private proposal store, never an artifact mutation grant.

## Qualification status

At initial publication, this combined Runtime implementation awaits its own compiled tests and one bounded positive release-MCP replay using an already-public original parent. Public synthetic envelopes remain rejected by the real source allowlist. The existing three-parent native/Python numerical qualification belongs to its exact earlier source and binary combination; it is not a substitute for transport, owner, cancellation and actual-output qualification here.

Tests cover configuration identity, actual retained source ownership/deletion/tamper, exact byte constraints, nonrefundable unknown directories, cross-owner refusal and actual Linux child cancellation/output-cap reap. Root all-feature/no-default CI, frozen source mapping and release-binary positive execution are separate gates. Full original PT publication, encoder validation, independent future quality and controlled adoption remain subsequent work.
