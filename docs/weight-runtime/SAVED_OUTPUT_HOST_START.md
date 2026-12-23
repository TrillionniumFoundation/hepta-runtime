# Saved-output owned-buffer start route

## Purpose and status

This change adds one explicit MCP host route, `weight_saved_output_start`, to the frozen
`hepta.weight.saved-output-owned.v1` bridge. The existing `weight_saved_output_describe`
remains read-only. The new handler returns an original durable process-owner receipt;
that receipt acknowledges ownership/launch observation, not a completed native check.

This integration proposal is based on Runtime commit
`81bd09f5a9557a9fed54d4e3517f1a4453d89b6e`. A completed finite control run passed all
seven Python file controls without executing the bridge or native image. Five
explicit Rust source files were finally formatted with rustfmt 1.9.0-stable using
`--edition 2021`, matching the fixed Cargo manifest, and `skip_children=true`.
This was not the complete checkout formatting gate. The prior edition-2024
formatting record remains preserved; it is superseded for the final Rust bytes.

The new Rust unit and server-schema tests, the full repository format/check/lint/
test gates, and a separately frozen current-host route qualification remain
pending. Neither the formatting run nor the Python controls establishes native
qualification or successful execution of this MCP route.

The fixed kernel, native image, observer, reference checker, decoder, original bridge,
BUNDLE and ABI files are unchanged. No scalar/slot HIA provider is substituted for the
three-buffer ABI. The route does not change any linear-edit width limit.

## Request

All six fields are mandatory; unknown fields are rejected.

| Field | Meaning |
| --- | --- |
| `host` | One configured Linux host name. |
| `python_executable` | An explicit absolute interpreter accepted by the existing host execution policy. Its resolved identity must match the independently prepared host context. |
| `repository_root` | An independently staged checkout with the exact fixed bridge and bundle. |
| `request_path` | Existing absolute `REQUEST.json`, directly under a caller-owned mode-0700 input directory. |
| `expected_request_sha256` | Complete lowercase SHA-256 frozen before dispatch. |
| `idempotency_key` | Stable identity of this one logical event. |

The writable input directory and source checkout must be disjoint. Request paths with
relative components, duplicate separators, controls, or a different basename are
refused. The bridge separately resolves every path and rejects symlink components.

The handler creates no input packet and never fills in a missing source, profile,
label, model output, mask, host context or custody statement. The existing bridge
request schema remains `hepta.weight.saved-output-host-request.v1`; its exact fields
are `schema`, `profile`, `execute`, `packet`, `custody`, and `host_context`.

There are no caller-provided argv, stdin, environment, source/image/bundle override,
wall/memory/CPU override, adoption flag, or fallback selector.

## Existing process owner

The new Rust handler calls the existing
`runtime::jobs::start_job_with_entry(request, |_| Ok(()))` exactly once. It introduces
no `Command`, `Popen`, socket, independent supervisor, transport, process group,
launch loop, or in-memory job registry.

The existing owner still enforces configured execution policy, the effect-owner
fence, durable original request identity, idempotency binding, logs, status, reads and
cancellation. This internal entry uses `allow_reconcile_launch=false`: reuse observes
the original binding and does not relaunch an uncertain job. It does not change the
separate generic `process_start` semantics.

The handler additionally checks all 13 fixed read paths: the eight original BUNDLE
members, BUNDLE itself, REQUEST, packet, custody, and host-context JSON. It checks the
output `event/` write root and refuses any separately protected descendant in that
new event tree. Dynamic system paths listed inside HOST_CONTEXT remain under the
independently admitted process/host-context scope; the route does not claim it ran a
controller read-policy check for each such dynamic path. There are no new configuration fields. A denied existing
root or disabled host remains denied. An operator must independently provision the
interpreter, source bundle and current host context; the wrapper is not a
pre-execution authenticator of arbitrary executable bytes.

The process owner receives fixed limits:

| Item | Value |
| --- | --- |
| Wall timeout | 180 seconds |
| CPU quota | 100 percent |
| MemoryMax | 768 MiB |
| Nice adjustment | 10 |
| Environment additions | `LANG=C`, `LC_ALL=C` |
| Stdin | None |
| Cwd | The request's owned parent directory |

The unchanged bridge narrows its inherited CPU affinity to one permitted CPU and
applies its original limits: CPU 120 seconds, address space 768 MiB, stack 8 MiB,
single output file 16 MiB, 64 descriptors, and native child wall 20 seconds. It never
widens a smaller owner limit. The owner's whole-job cost includes the new bootstrap,
all original bridge work, its one native observer child, and final bootstrap
postchecks; the bridge's historical inner cost fields retain their original scope.

## Exact entry bytes

The new `start_bootstrap_v1.py` is compiled into the Rust route and passed as fixed
`-c` source. It is not loaded from a caller-selected bootstrap path.

The complete argv is:

```text
<explicit-python> -I -S -B -X
pycache_prefix=<request-parent>/.saved-output-source-cache-disabled-v1
-c <compiled-in-bootstrap-source>
<repository-root> <request-path> <request-sha256>
```

The fixed cache prefix must be absent, including a dangling symlink, before and after
entry execution. Its interpreter startup setting plus `-B` avoids accepting an old
source-cache file at the normal cache location and prohibits writing a replacement.
This does not claim a complete dynamically authenticated standard-library closure.

Before executing project code, the bootstrap reads a single-link, regular,
nonsymlink, bounded entry file through `O_NOFOLLOW`, compares named/open identities
before/after reading, and checks all 27,485 bytes against:

```text
bridge_once.py
236860d852398615c3dddd6d06b7bdb87af728b8b969be6cd11746063374ddcd

BUNDLE.json
9f6e1b3ba1137e9ab317989800c5dc18c962feaea371564bf2aa655b0a24922c
```

It executes those already-read bridge bytes with the original `__file__` and exact
original argv. The original bridge then validates the frozen BUNDLE and all eight
members. The bootstrap rechecks the full entry bytes and integer file identity in
`finally`. A final mismatch causes owner exit failure even if an inner bridge RESULT
was already written. Consumers must therefore join the actual normal owner terminal,
not trust an inner successful JSON in isolation.

The frozen BUNDLE binds the native image:

```text
qualified_v412.image.bin
28,475 bytes
92d0a1cff44b0e1e03b7f023c7311b9c19276f807d4de9fc279531b315ae5f74
```

## Buffer and rollback semantics

The unchanged kernel/observer contract uses three disjoint caller-owned allocations:

| Buffer | Payload bytes | Guard bytes |
| --- | ---: | ---: |
| Source | 28,800 | 64 before + 64 after |
| Output | 30,220 | 64 before + 64 after |
| Workspace | 9,988 | 64 before + 64 after |

The source contains original and candidate complete adapter images, fixed metadata,
32 saved fit rows and 40 saved guard rows. Only the already frozen A-byte interval
is editable inside the ephemeral workspace. The route never writes a checkpoint.

The existing bridge retains complete before/after allocations, all guard bytes,
output, actual workspace snapshots, original native stdout/stderr, source/image
identity and input postchecks.

| Observation | Valid conclusion |
| --- | --- |
| Process owner accepted or returned a job id | The original job is owned/observable; completion is still unknown. |
| Kernel status 14 with full normal owner/bridge evidence | Necessary saved-output checks passed; full quality is UNKNOWN. Only the footer is written; no positive retain path exists. |
| Kernel status 8 with full normal owner/bridge evidence | The kernel copied the original, applied candidate A to its owned workspace, then restored all 9,988 bytes. Three actual snapshots must be retained and checked. |
| Other ordinary rejection | Apply only the original status-specific no-write/restore semantics; no adoption is granted. |
| Timeout, cancellation, incomplete output, changed input or nonzero owner exit | Outcome is not admitted. Preserve partial original evidence and observe the same owner; do not launch a replacement automatically. |

A process-level failure is not evidence that a scientific candidate failed, and an
inner RESULT is not proof of a normal outer owner terminal. Staging/status/transport
errors must remain separate from kernel verdicts.

## Historical fields and present route

The ABI's `registered_mcp_execution=false` and the unchanged bridge RESULT's
`current_mcp_execution_route_registered=false` are frozen statements of the original
v415 artifact contract. They are intentionally not rewritten. This proposal registers
a separate **host-owned wrapper** in the current server. It is not a claim that the
old HIA provider acquired this buffer ABI or that old evidence tested this wrapper.

The descriptor remains the same frozen ABI. Its model-facing description points to
the separate host start tool. The new route stays outside `hia_contract::TOOLS` and
the configured model-worker tool family.

The route cannot establish any of the following by itself:

- authenticity of the external saved model outputs, labels, masks, or quality epoch;
- the original-parent norm condition or original floating-point model evaluation;
- cross-row target semantics, a calibrated holdout gain, or NDU optimality;
- current-host qualification before its normal terminal and complete evidence join;
- positive candidate retention, artifact publication, production eligibility, or a
  complete HIA Agent/planner.

Rust typed Brier evaluation is a separate typed native operation. It is not relabeled
as HIA by this route.

## Functional validation plan

The new tests are finite source/owner tests. They do not rerun the 52 historical
kernel fixtures or execute the host smoke cases described by the existing public
bridge documentation. They create no new native qualification evidence.

1. Ten Rust unit tests cover the exact owner request, immutable bridge/BUNDLE pins,
   unknown override refusal, canonical paths, source/job separation, request/key
   identity, the complete fixed read list, protected output descendants, one successful
   delegation, and one propagated owner failure. The two
   delegation tests use recording closures, never a host or native image.
2. The server keeps its original read-only descriptor test and adds one registration
   and exact schema test for the separate start route. Ordinary non-runtime discovery
   must still hide both tools.
3. Seven Python file controls read the original bridge without executing it: exact
   source, same-length tamper, wrong size, symlink file/ancestor, hard link, a named-file
   replacement during read, and startup cache-policy refusal.
4. Run the existing repository formatting/check/lint/test gates on the required dev
   host. No new dependency or compiler invocation is embedded in the route.

After these pass, a separately frozen integration qualification may use **one**
existing saved-output packet in a new owned directory and one new logical operation
key. It must verify the new MCP route through the actual owner and complete original
evidence. That event is one route qualification, not another model experiment. It
does not compile a new kernel or rerun old 52 controls. Its exact packet/custody/context
and request hash must be provided before dispatch; this source package provides no
guessed live request and makes no claim such an event has run.

If the owner response is lost, recover the same job using the same stable identity and
the original process status/read mechanisms. The route's no-relaunch owner entry is
intentional; an unknown historical result is never converted into a new execution.
