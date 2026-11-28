# Shared watched Archive binding

## Purpose and retained lifetime

This successor connects the existing shared physical Archive registry and retained native owner to actual HIA content watches. One Runtime instance retains one binding context across sessions. That context owns the real composite serial allocator and one lazy flat CONTENT watcher. Each actual physical Archive owner holds its own immutable 258-directory composite after loading a complete layout. Existing holders observe that same retained scope; they do not construct session-local watchers or counters.

The original binding, owner, layout, metadata, publication, anchor and registry source files are preserved. New explicit watched successors add their typed tables and closed child edges. The complete projections accompany the source. All policy decisions remain in HIA; the installed component path uses HIA packers, not an assembler or a Python effect callback.

## Mechanical emission

All four new packers accept the exact 32-byte HRAAWPQ2 request: version 1, role and reserved zero. HRAAWPK2 has a 128-byte header containing total length, flat length, role, entry count, up to eight entry offsets and zero padding. The whole component and offsets must match their complete composition and code records before any entry is installed.

| Role | Component | Export order |
| ---: | --- | --- |
| 1 | Content scope manager | create, invoke, destroy |
| 2 | Watched layout | create, step, child_ack, take, destroy, scope_take |
| 3 | Watched owner relay | create, invoke, destroy |
| 4 | Shared watched binding | create, open, clone, drop, invoke, inspect, content_version, destroy |

The current role 2 code record is durable_audit_archive_watched_layout_code_v2.json and role 4 is durable_audit_archive_watched_binding_code_v2.json. Their earlier development records remain as explicit history. The role 2 successor adds one jump around the new watch validation block to preserve the old publication path's fall-through target; the original failed initialization and the corrected full validation are both retained.

## Private table construction

The 512-byte HRAABT02 binding table has version 2 and reserved zero. The original verified registry/identity/mechanical registry and owner entry positions at offsets 32 through 104 are preserved. Counter create and destroy are at 112 and 120. Offset 128 contains the complete 384-byte HRAAOT02 owner table. Its fields are:

| Owner-table offset | Content |
| ---: | --- |
| 0..31 | HRAAOT02, size 384, version 2, zero |
| 32..224 | Original verified HIA and fixed layout/anchor/metadata/publication entries |
| 232, 240, 248 | Content manager create, invoke, destroy |
| 256..351 | Complete 96-byte HRAAWMT1 manager table |
| 352 | Actual shared lazy flat manager context |
| 360 | Watched layout scope_take entry |
| 368, 376 | Zero |

The manager table contains HRAAWMT1, size 96, version 1, zero; scope-policy HIA at 32, watcher HIA at 40, watcher create/invoke/destroy at 48/56/64, counter_allocate at 72, actual shared counter context at 80, and zero at 88. At outer binding creation, the counter and flat-context input slots are zero. The binding creates the real contexts and fills only its owned copy. A caller cannot inject a previously unrelated counter or CONTENT context.

Every entry comes from the retained verified immutable image closure. Table shape checks are additional private protocol checks, not executable provenance validation. The installer must keep the entire image closure alive until all callers have joined, all holders have retired and binding destruction has succeeded. Public JSON cannot supply these addresses or descriptors.

## Native content manager

create(table96, mode, borrowed_fds, count) allocates an 8,192-byte private context. Mode 0 is the shared flat watcher with no initial descriptor cohort; mode 1 is a composite over its retained directory cohort. Descriptor integers are borrowed from the immutable owner. Creation of this mechanical context does not allocate a serial or perform inotify operations. The actual HIA owner decides those effects on invocation.

invoke(context, operation, borrowed_flat_fd, output, capacity) accepts operation 1 for construction and 2 for a version, with at least 64 output bytes. A real native futex mutex serializes valid concurrent calls. The HRAAWMR1 response contains status, errno, operation, mode, identity, generation and completion. Status 0 is Some, 1 is None, and 2 is a cleanup failure; non-length HIA statuses and mechanical errors remain distinct.

A failed initial flat allocation remains retryable according to the original policy. A flat version failure keeps the actual watcher for the original later rearm behavior. A composite allocates from the same real shared counter, installs the full directory cohort, drains the original event stream and only then publishes its token. A lost composite never reuses that token. Actual effect acknowledgements are bound to the captured action and current sequence.

## Layout, owner and shared CONTENT seam

Watched Layout retains the original 32-byte request and 4,480-byte output capacity, adding operation 6 for content_version. It first performs the original complete fence. Response words at offsets 208, 216 and 224 carry availability, identity and generation. The original operations 1 through 5 and their whole filesystem/recovery contracts remain present.

The owner relay adds only these closed Layout child actions:

| Action | Effect |
| ---: | --- |
| 103 | Capture the actual complete retained directory cohort and construct its HIA content scope |
| 104 | Retire that scope while all borrowed directories are still alive |
| 105 | Query the retained composite |
| 106 | Query the binding's same global flat CONTENT manager |

scope_take checks the captured pending action and exports exactly the original 258 descriptor integers to a private 2,064-byte span. It does not duplicate or close them. The content scope retires before those directories can close. Failed cleanup keeps its actual pointer and sticky error; it is not reported as successful destruction.

The shared binding's original open/clone/drop/invoke/inspect contracts remain. A successful open adopts one actual physical owner under the original HIA registry reservation. Callers retain a strong ticket through invoke. Same-owner invocations serialize under the owner's real mutex; unrelated owners have independent mutable frames.

content_version(binding, held_directory_fd, output, capacity64) is the explicit private CONTENT seam for other native Runtime consumers. It uses this same retained flat manager. The caller owns the admitted directory lease for the whole call and cannot pass a descriptor from public JSON. This seam does not grant a new file authority or replace another module's path admission. The private 512-byte binding table and owned context are process scoped, and destruction requires all calls joined and all dependent tickets retired.

## Actual verification and remaining integration

The corrected full gate passed both lanes of all 21 original physical registry controls, the four actual concurrency controls including 32 real threads, all three original positive layout sequences, all 53 original filesystem case specifications and all eight private owner controls. It additionally exercised actual shared flat generations, a complete 258-directory composite, real shard creation/removal, 32 retained parallel queries, final-scope descriptor closure and a fresh serial on reopen. The unchanged original registry and layout executables were built in the original full 360-registry Cargo graph. Their complete method bodies and the comparison assertions were captured and retained.

All 20 actual module manifests, full source/image bytes, sealed emitted capabilities and source snapshots were checked. Only the affected layout packer was recompiled after the one-jump repair (2.873282178 seconds); the complete comparison took 156.627668746 seconds under its unchanged 180-second limit. Source snapshots were stable and no adopted child remained. The failed first initialization and all independent code extractions remain evidence, rather than being overwritten.

This completes the stated watched physical-owner component. Redb cache pages/transactions, query/index lifecycle, asynchronous Runtime routing and the ten public Durable interfaces still require their own actual integration and original-method validation.
