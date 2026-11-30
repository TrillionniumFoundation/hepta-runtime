# Shared physical Archive binding

This is a closed native component for the original `request_archive_store.rs` physical owner and process-wide registry semantics. It does not grant authority to a descriptor supplied by public JSON. A Runtime instance must retain one binding context across its sessions and keep every verified image and its fixed entry table alive until all calls and holders have retired.

The source `scripts/durable_audit_archive_binding_engine.S` defines the mechanical component. Its independent GNU extraction is retained as development evidence. The production component bytes are emitted by `native/durable_audit_archive_binding_packer.hepta`; no assembler or Python callback participates in an emitted component's filesystem or child-policy execution.

## Emission

The exact 24-byte request is `HRAABPQ1`, little-endian version 1 and reserved zero. The output is `HRAABPK1`, total length, flat length, then seven offsets in this order: create, open, clone, drop, invoke, inspect, destroy. The final two header words are zero. The header is 96 bytes. Every output byte and entry offset is checked against the independently extracted whole flat image before mapping a sealed, immutable executable image. A wrong request returns u32 0xffffffff without writes; a short output returns 0xfffffffe without writes.

## Retained table

The private 384-byte `HRAABT01` table contains size 384, version 1, reserved zero; registry HIA and identity HIA entries at offsets 32 and 40; registry create/apply/sequence/wait/destroy entries at 48–80; retained owner create/invoke/destroy at 88–104; zeros at 112–127; and the complete 256-byte `HRAAOT01` owner table at 128. The owner table retains the exact Layout, Anchor, Metadata, Publication and Record images and their four fixed descriptor components.

Pointers in this table come only from actual verified images. The component validates its type and fixed nonzero entry positions, not arbitrary executable memory provenance. The outer installer owns provenance, immutable image lifetime and the table construction. Public input cannot construct or alter the table.

## Entry contracts

| Entry | Arguments | Result |
|---|---|---|
| create | verified table | Retained private context, or negative mechanical error. A failed child allocation can be retained as an explicit sticky error context. |
| open | context, borrowed root FD, borrowed legacy FD, output, capacity at least 4512 | Complete framed policy result or exact mechanical/HIA failure. The caller keeps both borrowed descriptors valid throughout the call. |
| clone | context, live token, output, capacity at least 112 | Unmodified 112-byte HIA registry reply. |
| drop | context, live token, output, capacity at least 112 | Unmodified registry reply; a successful last drop destroys the actual retained owner. |
| inspect | context, token or zero, output, capacity at least 112 | Unmodified registry reply; zero is the declared global observer operation. |
| invoke | context, retained token, Layout operation 1–5, output, capacity at least 4480 | Unmodified 256/4480-byte Layout result or exact HIA/mechanical failure. The caller owns a strong token for the entire call. |
| destroy | uniquely owned context after every call has joined and all holders have retired | Zero only after the registry and mapping are actually destroyed. Live holders, quarantine or sticky error refuse destruction. |

All pointers are private trusted runtime spans. Output must not overlap the context; callers also preserve image, table and input storage and do not alias outputs of concurrent calls. The creator PID is retained and use from another process is refused. This is not a general memory-safe foreign-function interface.

## Admission, sharing and filesystem order

Opening first creates a candidate retained owner with duplicated root and legacy descriptors. It acquires the actual original PinnedAnchor before the Archive identity admission, preserving the original caller's order. `durable_audit_archive_identity.hepta` then admits the actual retained root and legacy metadata in two phases, using actual fstat and geteuid results. Directory kind, owner and permission policy remains in HIA. No host-generated identity key is accepted.

The original four-word physical key enters the actual shared registry HIA under a brief native mutex. Its existing pending reservation serializes admission until completion. A waiter captures the real registry generation before the pending check and waits on its actual futex word; a signal or spurious wake repeats admission only, never a filesystem operation.

A new HIA token adopts the candidate owner. An existing token locates the same retained owner, verifies the complete key, and eventually destroys only the unused candidate. The selected owner's own mutex protects its mutable Layout continuation. The actual Layout load, optional initialization and final fence execute through the closed native owner relay. The registry completes the existing reservation with the actual success/failure. A failed first load leaves the original expired weak entry; a later admission prunes it under the original HIA policy. Clone/drop count actual strong reservations, not Python shadow objects.

Different owners have different mutable-frame locks. Same-owner calls serialize; a valid concurrent call is not converted into a busy refusal. The brief mapping mutex does not cover the retained owner's filesystem work. The original registry admission reservation is still process-wide.

## Result framing and failure custody

A complete open result is `HRAABR01`, kind, token, total length, followed by the unchanged HIA body. Kind 0 carries successful Layout output and a live token. Kinds 1, 2, 3 and 4 carry identity, anchor, Layout and registry refusals respectively, with token zero. Mechanical errors are negative signed values. Exact non-length HIA statuses, including fatal status, remain separate from framed policy refusals.

The live mapping is removed only after the real registry reports that the last strong reference was destroyed. Owned descriptors are closed only by the retained owner; borrowed input descriptors are never consumed. Descriptor consumption is not replayed after an uncertain close. Failed node destruction retains its actual pointer in quarantine and sets sticky context failure. Pending or unknown custody is never silently removed. There is no application queue or owner-count cap.

The global context may serve concurrent valid calls. Its destroy entry requires outer exclusive ownership, no remaining references, and every possible caller joined. It must not race open/clone/drop/invoke/inspect. A live token must not be dropped by its own caller while that caller uses it.

## Qualification domains

The new mechanical qualification executes the fixed original full-graph oracle and reuses all 21 original physical registry controls without modifying their bodies or assertions. The second lane substitutes only the private invocation adapter. It additionally tests 32 actual threads sharing the same retained owner, activation visible to all prior holders, 32 serialized actual fences, and real FD closure on final drop. Calls are durably logged as they complete.

The root input in that qualification is admitted by the existing real Root HIA and its HIA-emitted descriptor component. Opening the borrowed legacy descriptor is explicitly private qualification transport. This component does not by itself qualify public request path selection, asynchronous cancellation, content watch, redb transactions or any of the ten public Durable Requests handlers. Those remain separate integration obligations.
