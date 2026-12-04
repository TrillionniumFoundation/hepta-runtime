# Borrowed-directory JobRecord effect engine

This module connects the existing HIA JobRecord read owner to a private,
already-admitted directory descriptor. The descriptor is a dispatcher
capability. It is never accepted from a public JSON argument. The HIA owner
retains record decoding, identity, full metadata stamps, EOF, ownership,
4 MiB bounds, error selection and close ordering.

The caller still owns installed controller-directory admission, registry
locking/publication, configured host binding, native job profile admission,
audit ordering, deadlines and public routing. This component does not qualify
those obligations or replace the separate original 344-case standalone task.

## HIA packet emitter

`process_job_record_effect_packer.hepta` accepts exactly 24 bytes:

| Offset | Type | Required value |
| --- | --- | --- |
| 0 | 8 bytes | `HPJEPQ01` |
| 8 | u64 little endian | 1 |
| 16 | u64 little endian | 0 |

Invalid input returns `0xffffffff`. Insufficient output returns `0xfffffffe`
without a partial packet. The workspace is not used. Success returns the
complete packet size. Output beyond that exact size is unchanged.

| Packet offset | Type | Meaning |
| --- | --- | --- |
| 0 | 8 bytes | `HPJEPK01` |
| 8 | u64 | Complete packet length |
| 16 | u64 | Flat executable length |
| 24 | u64 | `create` offset in the flat executable |
| 32 | u64 | `step` offset |
| 40 | u64 | `child_ack` offset |
| 48 | u64 | `destroy` offset |
| 56 | u64 | Reserved zero |
| 64 | bytes | Complete relocation-free executable |

All offsets and byte identities come from
`authoring/public_process_durable_v1/job_record_effect_engine_code.json`.
The complete assembly file is the independent development witness; the
installed emitter does not invoke an assembler, interpreter or Rust handler.
The source author imports the original scalar helpers with an exact inverse
AST check and retains the original compiler budgets.

## Private native calls

All four functions use the Linux x86-64 System V C ABI. A context has exactly
one caller at a time. Code admission and writable-memory lifetime belong to
the dispatcher, as for the existing native borrowed-buffer boundary.

`create(workspace_pointer, workspace_capacity, borrowed_directory_fd)` returns
a new private 4096-byte context or a negative Linux error. The workspace must
be live, writable and at least 142606336 bytes and at most 268435456 bytes.
The original owner receives its own retained request and workspace; the
engine does not initialize, reset or rewrite the owner's policy state.

`step(context)` checks the owner state tag, pending marker, consecutive
sequence, six-word issued-action shadow and every zero acknowledgement field
before any kernel operation. Fixed name checks also bind the filename to the
owner's retained original request. It returns zero after a completed kernel
action, one when the single fixed HIA decoder must run, or a negative error
without acknowledging an invalid action.

`child_ack(context, u32_result)` is accepted only for that pending decoder.
It requires the same six captured request words and untouched acknowledgement
fields. A result outside u32, a changed request, or any other phase is refused.
The caller runs only the complete admitted original `process_record.hepta`
image; this is not an arbitrary child-execution API.

`destroy(context)` closes an owned record descriptor once and releases the
context. It never closes the borrowed directory. Destruction and another
step while the fixed decoder is pending both return `-EBUSY`. After a
successful destroy the context pointer is no longer valid and must not be
used again. A failed unmap leaves the context marker in place for the
original caller to retain custody.

## Fixed action domain

The owner's existing `HPJRAC01` record is at workspace offset 256 and is
96 bytes. It retains its original private request at offset 1024, its
filename at 512, and its six-word request shadow at 128.

| Kind | Mechanical action | Fixed workspace region |
| --- | --- | --- |
| 1 | `newfstatat`, no-follow named metadata | 2048, 144 bytes |
| 2 | `openat`, original flags 657408 | Filename at 512 |
| 3 | `fstat` and effective UID | 2208, 144 bytes |
| 4 | Bounded `read`, including the original one-byte EOF probe | 4136 + retained count |
| 5 | `fstat` after reading | 2368, 144 bytes |
| 6 | No-follow named metadata after reading | 2528, 144 bytes |
| 7 | Complete fixed HIA JobRecord decoding | Input 4096; output 8388608 |
| 8 | Close the owned record descriptor once | No variable buffer |

Raw records remain bounded at 4194304 bytes. The decoder's original output
capacity is 134217728 bytes and workspace profile is 268435456 bytes.
The syscall adapter preserves actual signed kernel results. The existing
HIA owner retains its original EINTR retry and ignores close errors in the
same way as the original Rust File drop.

There are no general path, write, spawn, signal, network, arbitrary syscall,
or arbitrary child-code operations in this engine.

## Development reproduction and evidence

The source recipe is `build_job_record_effect_engine.py` followed by
`author_job_record_effect_packer.py`. The independent assembler witness
requires no relocations and binds all four exports and every executable byte.
It fixes the tool subprocess locale without changing host configuration.

`qualify_job_record_effect_engine.py` runs the new borrowed-capability engine
with the unchanged HIA read owner and complete decoder, closes and reads back
every native capture, and then invokes the complete original Rust reader.
Its 22 real file cases and 37 boundary controls passed with 194 HIA calls and
22 original reference calls. The suite covers the unchanged 4 MiB boundary,
record identity, unsafe types/links, a renamed directory capability, child
pending/refusal and action replay. The original unknown 344-case standalone
job is explicitly retained as a separate HOLD and is never replayed here.

The independent effect report is 51675 bytes with SHA256
`49fd5eea00ffeeee89558c949fd0e2b11b0437aef0cc300bf013f8e89e0525a0`.
The exact HIA packet emitter was separately compiled using D2c commit
`2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7` through the unchanged
`CurrentServiceCompiler`. Its original complete 1899-source cold reader and
all 60 physical archives/journals ran; no new cold build was started.
Eleven actual HIA emitter cases passed. The emitted flat bytes exactly match
the object exercised by the real descriptor qualification above.

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| HIA source | 32012 | `51dd993a6eb040ad8f959a570bd7b6aa8dec444ab7b62dfbbebd07cb55517c76` |
| HIA native image | 30904 | `5f6fdc89dd84aba244d5e04ecb9e6a68fd4bc7853f09d5ea029d965844a17249` |
| Complete emitted packet | 1689 | `f7e92efd288fb98a1b166b53771e584e98767ec02a20861bd74f87293a1c7a81` |
| Executable inside packet | 1625 | `8e20c37b0112fa9c8589ad922911114b761ce2165cc8003361ec38fa14581a38` |
| Original cold admission | 1373822 | `acda25f94f5da6d07f93e7fedee13d979dd764ab5f8a2ec226a15d6ea79c64c6` |
| Emitter qualification report | 9223 | `f142e25c558e18845b9d76adf60f3ec6a65ab7ae95c34daee2c483260ba5c327` |

These are component evidence identities, not claims that the public process
or durable request routes are registered or qualified.
