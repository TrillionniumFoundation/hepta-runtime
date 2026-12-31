# Native pending metadata transition

This component executes the original pending-record decision and checked count
adjustment in HIA. The source consumer is `PendingView::new` and
`PendingView::changed_count` in `src/mcp/runtime/request_archive_index.rs` at
Runtime commit `17ad19473e54624f2acde224a7e4fed66b24b0b6`. Both history pagination
and owner usage projection consume that pending view.

The generated source is `hia/native/request_pending_transition_v1.hepta`.
`transition.pseudo` is the development author's readable input. `author.py`
imports only the existing byte-load/store primitives and retains the inverse
composition record. Python authoring and the Rust oracle are development tools;
neither executes a decision inside the native image.

## Business behavior

The native decision preserves the original order of checks:

1. Reject a pending key that differs from its request ID.
2. Keep a record whose entire record and file stamp already match.
3. Reject a change to owner, tool or the full 128-bit accepted timestamp.
4. Keep a terminal original when the pending state is unknown.
5. Reject a different record that would alter a terminal original.
6. Otherwise publish the pending entry, subtract the old state's count and add
   the new state's count. A new original also increments its tool count.

A file-stamp-only change therefore replaces the pending entry while preserving
net counts. A same-state replacement has a zero state delta. The count operation
uses checked `u64` addition and subtraction for the complete `i64` delta domain,
including `i64::MIN`.

## Private typed ABI

The entry point uses the existing six-argument borrowed-buffer ABI: source
pointer/length, output pointer/capacity and workspace pointer/length. It returns
64 for a complete structured response. The component does not use workspace.
All integer fields are little endian; signed values retain their two's-complement
bits. This is an internal typed interchange after original receipt decoding,
not a new public JSON or archive format.

The transition request is exactly 576 bytes:

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 8 | `HAPD0001` |
| 8 | 8 | Version 1 |
| 16 | 8 | Old record present: 0 or 1 |
| 24 | 8 | Reserved, zero |
| 32 | 32 | Decoded pending key |
| 64 | 256 | New record and file stamp |
| 320 | 256 | Old record and file stamp, or all zero when absent |

Each record has this layout:

| Relative offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 32 | Decoded request ID |
| 32 | 32 | Decoded owner ID |
| 64 | 8 | Tool length, 1 through 64 |
| 72 | 64 | Lowercase ASCII/underscore tool, zero-padded |
| 136 | 8 | State: 0 unknown, 1 completed, 2 failed |
| 144 | 16 | Accepted timestamp, low then high 64-bit word |
| 160 | 8 | Elapsed time present: 0 or 1 |
| 168 | 8 | Elapsed milliseconds, zero when absent |
| 176 | 80 | Device, inode, mode, uid, links, length, modified seconds/nanoseconds, changed seconds/nanoseconds |

Mode and uid must fit `u32`. The signed time words retain their original bits;
the kernel compares them without narrowing or interpreting clock values. Request
and owner IDs are the decoded form of the original canonical lowercase hex IDs.

The count request is exactly 32 bytes: `HAPC0001`, version 1, prior `u64` count,
and signed `i64` adjustment, each occupying eight bytes.

The response is exactly 64 bytes:

| Offset | Meaning |
| --- | --- |
| 0 | `HAPDR001` |
| 8 | Status: 0 success, 1 key conflict, 2 immutable identity conflict, 3 terminal conflict, 4 count overflow/underflow |
| 16 | Action: 0 unchanged/none, 1 keep terminal original, 2 insert, 3 replace, 4 adjusted count |
| 24, 32, 40 | Unknown, completed and failed signed count deltas |
| 48 | Signed tool count delta |
| 56 | Adjusted count for action 4; otherwise zero |

Capacity below 64 returns `0xfffffffe`. An invalid request returns
`0xffffffff`. Both refuse before changing output or workspace. Structured
business refusals return 64 and their status; bytes after the 64-byte response
remain owned by the caller.

## Qualification

`prepare` extracts the original production transition, `changed_count`,
`state_key` and `tool_key` bodies without rewriting them. A standalone Rust
adapter supplies a typed fixture row and the original `BTreeMap` operations. Its
fixed records preserve every production field, including all file-stamp words.
The oracle is a decision oracle: it does not emulate redb, original file
verification, lock ownership or deadlines.

The fixture corpus contains 432 complete response comparisons: state pairs,
identity conflicts, stamp changes, tool-length boundaries, high timestamp words,
count boundaries and deterministic generated records. Thirty-two additional
native controls cover malformed ABI fields, lengths, tool bytes and insufficient
output. All native application calls use the existing guarded observer with
read-only source, a sealed executable image, inaccessible boundary pages, full
output capture and full workspace capture.

The development compiler is built from Hepta source
`7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631`. Fresh B1/B2/B3 compiler generations
must reach an identical byte image before the HIA component is compiled. No
compiler module is imported during application execution. This replay does not
grant the compiler cold qualification, production loader admission or a public
route. `QUALIFICATION.json` records the completed comparison and its source and
image identities; full diagnostics remain with the referenced qualification
owner.

To reproduce, choose existing Runtime and Hepta source roots, a new qualification
directory and the pinned Rust 1.95.0 compiler. Run each command without `-O` or
`-OO`:

```sh
python3 -I -B "$runtime_root/hia/authoring/request_pending_transition_v1/author.py" \
  --runtime "$runtime_root" --hepta "$hepta_root" --output "$qualification_root/author"
cmp "$qualification_root/author/request_pending_transition_v1.hepta" \
  "$runtime_root/hia/native/request_pending_transition_v1.hepta"
python3 -I -B "$runtime_root/hia/authoring/request_pending_transition_v1/qualify.py" prepare \
  --runtime "$runtime_root" --output "$qualification_root/prepared"
python3 -I -B "$runtime_root/hia/authoring/request_pending_transition_v1/qualify.py" oracle \
  --runtime "$runtime_root" --prepared "$qualification_root/prepared" \
  --rustc "$rust_compiler" --output "$qualification_root/oracle"
python3 -I -B "$runtime_root/hia/authoring/request_pending_transition_v1/qualify.py" native \
  --runtime "$runtime_root" --hepta "$hepta_root" \
  --prepared "$qualification_root/prepared" --output "$qualification_root/native"
python3 -I -B "$runtime_root/hia/authoring/request_pending_transition_v1/qualify.py" compare \
  --prepared "$qualification_root/prepared" --output "$qualification_root/native" \
  --oracle "$qualification_root/oracle/oracle-output.bin" \
  --oracle-receipt "$qualification_root/oracle/ORACLE.json"
```

## Remaining owner integration

No production route is added by this component. The existing Rust snapshot owner
still holds `STORE_LOCK` and state, the redb read transaction, the three-second
query deadline, complete original verification and the final content/watch
fences. These are required parts of the eventual HIA consumer, not bypasses that
can be replaced by supplying successful fixture data.

Integration must carry the same bounded cohort (at most 128 pending records),
typed row lookup, owner/state/tool delta accumulation, pending-entry publication
and final fences through the native snapshot effect protocol. Existing HIA usage
currently consumes the archive scan; it does not expose that pending-view/table
protocol. The native route registry and existing component counts are therefore
unchanged. `public_route_qualified`, `whole_runtime_replaced`,
`production_activated` and `old_stack_removal_qualified` remain false.
