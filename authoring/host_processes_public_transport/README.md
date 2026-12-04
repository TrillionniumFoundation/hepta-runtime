# Native public capture scheduler for host processes

This component supplies a source-bound public capture bridge and pending-task
scheduler for the already qualified host-processes transport. The generated
adapter has passed **13 actual native controls on ROG**: eight malformed-owner
refusals and five lifecycle cases. It has not, by itself, qualified the complete
public service. The enclosing frontend handoff in these controls is explicitly
the private `fixture.S`; the actual capture, original native SSH owner, native
helper, allocations, polling, detach/restore, handler drop and retirement run.

The component changes no shared engine, public tool table or production
installation. The root integrator owns those final changes and their tests.

## Sources and authority

`author.py` derives complete task and bridge fragments from the final current325
combination captured on ROG. Every textual replacement records its occurrence
count; reversing all replacements must reproduce each complete predecessor.
The captured final `combined.S` is 1,059,591 bytes with SHA256
`2ba35a2292f92a1dd095c6342861e246300633a7dcd1322ff544a00f70efb990`.
The capture also includes the original view allocator, task storage, worker,
teardown, publication, policy and trace sources. `INPUTS.json` and
`baseline.json.gz` retain the complete bounded capture. The original instruction
file was absent; that observed absence is retained in the capture metadata.

The final candidate layout is the root-owned
`authoring/host_processes_public/transport_layout.json`, SHA256
`56b485fd70e98dffb2f8a9b8a5eb474939384d307db8f91dbad5b1cb8bc4ea86`.
Missing fields, role aliases, an undersized ownership bitmap, table overflow and
overlapping ownership or singleton cells are refused by the author.

During a local execution-service outage, the remote v2 author, build recipe and
qualification fixture were written under new identities. They do **not** claim
to restore unreadable local script bytes. The resulting task and bridge bytes
are independently checked against the previously observed local derivation.
The local sources now equal the source bytes executed on ROG. The earlier local
source-only scripts are retained in `history/local-source-before-exec-outage.json.gz`.

| Generated source | Bytes | SHA256 |
|---|---:|---|
| `generated/definitions.S` | 446 | `a9c3de208bb5a4adb52ffd0b7c467795b45e0b415c98291204ca8eeb33e4c27e` |
| `generated/task.S` | 11,257 | `a05a3d2f3e7b0915f0f5382b603866126ae97aad107511f53caf8a3dfa52f4ea` |
| `generated/bridge.S` | 5,539 | `58ed4e23d749a51415efece9c7efb766f40fbbbae4f5c767244b3317857da36c` |

`generated/composition.json` contains the full source transformations, all
original PM/PN intervals, added intervals, exact layout, input pins, and
allocator reuse proof. It is the final remote author's receipt, not a receipt
for the earlier source-only preview.

## Candidate layout

The fixed table has 139 rows, each 64 bytes. Its base remains 16,384 and the
engine allocation remains 32,768 bytes. Continuations remain at engine +512.

| Role or allocation | Value |
|---|---:|
| Host-processes gateway | Global 128 |
| Native capture actor ELF | Global 129 |
| Explicit-stdin bootstrap HIA | Global 79 |
| Host-processes wire HIA | Global 135 |
| Fixed native helper bundle | Global 136 |
| Work ownership, 16 bytes | Engine +25,280 |
| Output ownership, 16 bytes | Engine +25,296 |
| Existing service singleton pointer | Engine +25,312 |
| New process singleton pointer | Engine +25,320 |
| New process hub cell | PM +1,256 |
| New pending kind | 11 |

The pair uses bits 0 and 1 of the **second** high ownership word, at engine
+25,288 for work and +25,304 for output. Only gateway output is independently
owned. Capture output is borrowed from its owned context. Both gateway work and
the capture context have owned work mappings.

| New pending-node field | Offset | Bytes |
|---|---:|---:|
| `PN_HP_ACTIVE` | 3,264 | 8 |
| `PN_HP_DESCRIPTORS` | 3,296 | 128 |
| `PN_HP_CONTINUATIONS` | 3,424 | 128 |
| `PN_HP_CONTEXT` | 3,552 | 8 |
| `PN_HP_WORKMAP` | 3,560 | 8 |
| `PN_HP_OUTMAP` | 3,568 | 8 |

The reservation is `[3264,3576)`. The adjacent gaps `[3256,3264)` and
`[3576,3584)` remain untouched. The source checks all 77 original PN intervals
and 41 original PM intervals, including their non-scalar widths. PM data is
4,096 bytes; a pending node is 4,096 data bytes plus a 4,096-byte guard page.
The private fixture uses its own PM fields at 1,280 and above; these fields are
not product layout requirements and are not included by the public integrator.

## Ownership and call contract

The bridge's stable request is `HPCPQ001` followed by the configured target and
the exact 32-byte `HPNQ0001` request. Its original native capture owns the fixed
20-second deadline, helper stdin, both bounded streams and original SSH child.
The bridge returns 64 for an `HPCPR001` result, with the full byte extent in the
capture descriptor; `0xffffffdf` means waiting and `0xfffffff7` means the owned
handler has been dropped. The input pointer and its extent must remain equal
for every resume and drop.

The 4,096-byte capture context binds its pending node at +432 and its engine at
+456. The caller's final-release error remains at +464 until reset. The bridge
accepts only the qualified phase transitions; a failed final request unmap has
already consumed its caller reference. In that case the bridge returns
`0xfffffffc`, leaves phase 3 and handle 0, and retains the exact negative errno
at +464. Another drop refuses the now-complete descriptor instead of releasing
the consumed reference again.

Detaching moves exactly two complete descriptors, two continuations and their
ownership bits into the pending node. Shared rows retain their fixed entry
pointers and lose all request-owned pointers. Restore first clears only settled
gateway preflight mappings, validates each fixed entry and node/engine binding,
then restores the saved rows and bits. A second request can therefore use the
same globals while the first remains detached.

Polling calls the original request owner. A timer observation cannot manufacture
a completed child or resubmit it. The new pending count increases once and
decreases only when the resumed enclosing frontend finishes. Retirement requires
an inactive node and phase 2 or 3, resets the capture, unmaps both gateway
mappings and the capture context, then clears the saved ownership fields.

## Integration contract

The production combination must include only the generated definitions, task
and bridge, the qualified `host_processes_transport/transport.S`, and the actor
constants. The transport already contains `host_processes_capture_step`; do not
append `step.S` a second time. Do not include `fixture.S` or another allocator.

The current325 `view_allocate` and `view_resize` functions already implement the
qualified allocator. The author verifies their entire bodies against the
qualified source after removing only their `_flat` entry aliases and the
`view_allocate_flat` call spelling. `build.py` repeats the function identity
comparison against the actual frozen transport allocator used in the private
link. The full service should reuse its existing functions.

The new low-level transport requires only `view_allocate` and `view_resize`.
The new bridge additionally calls `view_allocate_flat`. The task relies on the
existing `PM_SAVE` and `PM_RETURN` macros, `public_span_fail`,
`pump_restore_frontend`, `pump_detach_frontend`, `pump_handle_frontend`,
`pump_resume_node`, `pump_wait`, and `runtime_grow_suspended_flat`. No other
product helper is supplied by the private fixture.

The root integration must perform these operations in the existing lifecycle:

1. Bind engine +`HP_PROCESS_CELL` to the zero-initialized PM hub cell and preserve
   the original environment pointer at engine +480. Supply the five exact fixed
   image roles above. The capture slot contains the actor ELF bytes; the helper
   slot contains the complete `HPHFIMG1` bundle.
2. Dispatch capture calls through `runtime_processes_public_owned` and resumes
   or drops through `runtime_processes_public_resume`, preserving the original
   request borrow. These functions expect `r15` to be the actual engine.
3. Recognize the gateway-to-capture wait, set `PN_HP_ACTIVE`, and include
   `pump_processes_detach` and `pump_processes_restore` in the corresponding
   complete frontend detach/restore paths. These functions also expect `r12`
   to be the actual PM state and `rdi` to be the pending node.
4. Route the original pending frontend classification to
   `pump_processes_pending`; route a completed owner or handler destruction to
   `pump_resume_processes` with mode 2 or 3. Mode 3 requires the original scope
   to be closing and the node's future-dropped marker to be set.
5. Include `pump_processes_poll` in owner polling and
   `pump_processes_retire` in inactive-node retirement. Bind the new process
   branch without changing existing wait-kind or pending-kind meanings.
6. Call `runtime_processes_public_destroy` before generic engine mapping cleanup.
   It refuses an active capture and resets a completed one. The generic cleanup
   still owns deallocation of any attached capture work mapping. After every
   handler has been dropped and retired, close the singleton through
   `pump_close_processes` until the original owner joins.
7. Apply the root's final complete memory-layout and alias guard, and qualify
   the actual public HIA frontend, rendering, notification cancellation, EOF
   send/drain ordering and resource-error propagation together.

The complete service's final EOF/resource path remains a required integration
gate. A successful private bridge release-fault control does not claim that
the enclosing public frontend has already rendered or drained that error.

## Actor constants and identity

`generated/actor_constants.S` comes from the frozen transport build receipt
SHA256 `71b2c2e2d25b74469d7df79788131e7beefca288649d910a3169b09d63e97596`.
The actor ELF is 568,000 bytes, SHA256
`9e845a4f057727ebd0c9258c6194f285b60bcc0c1713aff07ddcd871d27414e5`.
Its origin, memory size and symbol offsets are also copied into the new build
receipt with the exact source path and original symbol map.

| Constant suffix after `HPS_ACTOR_` | Value |
|---|---:|
| `LIBRARY_ORIGIN` | 4,194,304 |
| `LIBRARY_MEMORY` | 569,344 |
| `START` | 6,497 |
| `SUBMIT` | 7,451 |
| `RELEASE` | 9,270 |
| `SHUTDOWN` | 15,933 |
| `JOIN` | 16,451 |
| `CAPTURE` | 16,794 |

## Actual qualification and retained failures

The source/build job `1a2423683bf-e37d-ad31` exited 0. It executed the new v2
author, assembled three small translation units and linked a 22,248-byte
adapter ELF, SHA256
`66876c04a472ab09b348c1be5ce1166fcacbcaa83642f1f340c74069aa7d7f8f`.
The build receipt is SHA256
`7903dc0e6f0c8648ac617d65c90173b902d157549922f067c5cb37cb743561d1`.
No HIA image or compiler/cold chain was rebuilt.

The final native job `1a24239d75e-e37d-ad52` exited 0. Its qualifier is 29,059
bytes, SHA256 `0675c6908ab6195df469af3d50640935de512be530a1fc9f1fdd0a8db2b59445`.
It verifies eight actual process-fatal native ownership refusals before any
actor is started, then exercises the five lifecycle cases described above.
Every physically started child is reaped, and every ordinary caller request
is freed. The injected final-unmap mapping is intentionally retained by the
kernel fault and reclaimed when the short-lived qualification process exits.

The first v2 run had already passed concurrency, then its test assumed an
immediate drop must have spawned one child. Independent diagnostic job
`1a242380750-e37d-ad42` observed the actual permitted earlier transition:
allocated 1, freed 1, spawned 0, reaped 0, PID 0. The final qualifier starts that
specific borrowed-request cancellation test only after observing its private
child marker and actual PID. No product code, timeout or acceptance rule was
changed. The failed job, diagnostic and their exact source are retained.

`qualification/complete-readback.json.gz` is 84,523 bytes, SHA256
`2c0e2e8c6ce2390f0653190b33be5fc8621abe3785f2883f1b8b60b43f15a629`.
All 42 members and four durable exit witnesses were verified locally.
`qualification/READBACK.json` contains the member identities;
`qualification/RESULT.json` contains the full native results.

The early source-only `generated-v1` directory is not the final receipt. Final
integration should consume `generated/` and `qualification/build.json`.
