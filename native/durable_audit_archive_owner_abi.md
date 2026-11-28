# Archive component owner

This is a private Linux x86-64 relay for the existing HIA Layout, PinnedAnchor,
Metadata and Publication actors and the existing HIA archive-record codec.
All filesystem admission, permissions, immutable identity, recovery,
initialization and failure decisions remain in those HIA programs. There is
no public JSON facility for a function pointer, descriptor or callback.

## Construction and retained code

The complete mechanical development source is
`scripts/durable_audit_archive_owner_engine.S`. Its independent GNU encoding
reference is stored in the full code record; the installed construction uses
`durable_audit_archive_owner_packer.hepta`. The emitter accepts exactly
`HRAOPQ01`, version 1 and a zero word (24 bytes). It returns `HRAOPK01`,
whole size, flat size, three entry offsets, two zero words and all flat bytes.

The current fixed flat image is 1929 bytes with SHA256
`eeb82b4128b192b4b5c137cc4e27eaf899e8605c99dc3c056286fea6a2cc0e9e`.
Its entry offsets are create 0, invoke 448 and destroy 1620.
The full emitted pack is 1993 bytes. Independent assembler extraction is a
reference identity and does not by itself qualify execution or public routing.

`create(table, root_fd, legacy_fd)` receives a private, verified 256-byte table:

| Offset | Content |
| --- | --- |
| 0 | HRAAOT01 |
| 8 | 256 |
| 16 | Version 1 |
| 24 | Zero |
| 32..64 | Five actual HIA entry addresses: Layout, Anchor, Metadata, Publication, Records |
| 72..104 | Layout create, step, child_ack, take, destroy |
| 112..144 | Anchor create, step, child_ack, take, destroy |
| 152..184 | Metadata create, step, child_ack, take, destroy |
| 192..224 | Publication create, step, child_ack, take, destroy |
| 232..255 | Zero |

The runtime loader must bind every address to its retained verified immutable
image and retain all images for the entire owner lifetime. This private table
is not an image-admission bypass. The owner copies the table and uses
F_DUPFD_CLOEXEC for both borrowed directory handles. The caller retains and
may close its own handles independently.

Creation allocates the private context and the two persistent child engines.
After the outer context exists, a setup error is recorded in that retained
context and creation returns the context. Invoke then reports that error.
The caller must retain and destroy this context rather than treating a
partially initialized context as an unowned error value.

## Invocation

`invoke(context, role, input, input_size, output, output_capacity)` uses the
ordinary System V ABI. Role 0 selects Layout and role 1 selects the retained
Anchor. The input must be exactly 32 bytes. Required output capacity is 4480
or 192 respectively. The complete input is copied before any effect; caller
input and output may overlap each other, but neither may overlap the owner's
mutable mapping. The original HIA request, monotonic Layout query sequence,
result and refusal contracts are unchanged.

All calls on one owner, including destruction, are serialized by the outer
runtime owner. An internal busy flag rejects reentry; it is not a general
concurrent-free scheme and does not prove absence of outside references.
The actual PID is pinned, so inherited contexts reject use after fork.

The relay performs only these declared synchronous child edges:

| Parent | Action | Child |
| --- | --- | --- |
| Layout | 100 | Metadata |
| Layout | 101 | The same retained Anchor |
| Layout | 102 | Publication |
| Publication | 100 | Metadata |
| Anchor | 100 | Records, with its existing 128-byte output and 8704-byte workspace |
| Metadata | 100 | Records, with its existing output and input-derived workspace bounds |

Existing engines first validate and capture the complete action frame.
After the child returns, the relay copies the actual returned bytes into the
parent's previously admitted span and supplies the actual length or errno to
the existing child_ack entry. That entry and the HIA parent both retain their
independent captured-frame checks. An unexpected child result is an explicit
protocol error; it is never substituted with successful empty bytes.

Layout and Anchor workspaces and descriptor owners persist across calls.
Metadata and Publication are fresh transient contexts for each invocation.
The same root descriptor is borrowed throughout their nested operations.
No Python callback interprets these child requests in the emitted capability.

## Cleanup and custody

Only a successful child destroy clears its private slot. A failed or unresolved
cleanup preserves the context, child pointer and sticky error. Final destruction
requires unique outer ownership and that every invoke has returned. It releases
the fixed child contexts and then the two owned duplicates. Each consumed
descriptor slot is cleared before close, and close is not retried through a
potentially reused integer descriptor after EINTR.

The 4,493,312-byte private mapping consists of disjoint fixed component
workspaces and outputs. These are the already declared per-component protocol
bounds, not a cap on registry keys, Archive instances or application history.
The global shared-Arc/Weak registry, ContentWatchSet, redb store and public
Durable handlers are separate layers and require their own actual integration.

## Verification interface

The new qualification captures the full original Layout and boundary modules.
It substitutes only the mechanical Layout adapter with this closed native
relay for the complete 53 filesystem case specifications and their unchanged
comparison assertions. Independent positive and private-capability controls
check retained physical directories, all 256 shard handles, real last-close
behavior and invalid frame/reentry refusals. Source, module manifests and
immutable emitted capabilities are checked at both ends of the run.
