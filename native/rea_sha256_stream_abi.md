# REA private streaming SHA-256 callee

This candidate is pure HIA. It has no filesystem, clock, process, network, global
registry, or host hashing capability. Native execution and fast lowering still
require independent construction and qualification.

The entry is the existing six-argument flat buffer ABI implementing HIA
`f0(readbuf input, mutbuf output, mutbuf workspace) -> u32`. All three buffers
are disjoint owned/borrowed views as in the original codec. Workspace is at
least 1,184 bytes. Only its first 1,184 bytes may change. Output tail and all
input bytes remain unchanged.

## Requests

The 24-byte little-endian header is magic `HRSHAQ01`, u64 operation, u64 zero.

| Operation | Exact payload | Success |
| --- | --- | --- |
| 1: init | Empty | Initial 128-byte HSHA2561 state |
| 2: update | 128-byte state, then 0 to 65,536 new bytes | Updated 128-byte state |
| 3: final | Exactly 128-byte state | 32-byte digest |

A state is the unchanged original HSHA2561 format:
magic at 0, full u64 total supplied bytes at 8, u64 pending count at 16,
eight little-endian u32 chaining words at 24, 64-byte pending area at 56,
and reserved zero at 120. Pending count equals total modulo 64. Unused
pending bytes are zero. Totals below 64 require the original initial
chaining values. Continuation state is caller-owned data, not authentication
of earlier chunks. Finalization uses a workspace copy, permits repeated
finalization, and permits forks/continuation from the same input state.

The full u64 counter retains the original standard-domain maximum 2^61-1
bytes, so the SHA-256 64-bit bit length is exact. Updates are checked before
addition. There is no u32/4 GiB truncation. Standard padding is the unchanged
f10, and compression is the unchanged f19. Every original function f1..f23
is copied with complete equal function text and equal parsed IR.

## Returns and refusal

Success returns 128 or 32. Malformed framing/state or unknown operation returns
0xffffffff. Chunk or total bound returns 0xfffffffd. Insufficient output or
workspace capacity returns 0xfffffffe. All admission and size checks precede
any output or workspace write. Every refusal preserves both complete buffers.

## Exact fast lowering plan

The original codec parent is 65,072 bytes / SHA256
7a243afcbc912385b61f1c4dfa3ea6ef5bf96d82fca885cf2b1f4bbe91bdb775.
The parent binding is 2,226 bytes /
3dde6775d17522bc4e26fd785931e099137304349d52ba7981fd2dc0c658cd2d.
The compiler remains d3e2c90173cf733e42b299d0c4274df4b593a12f,
image bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0.

Compile the new complete HIA with that actual compiler; retain its full native
compiler workspace and function table. Derive the new complete image size/hash,
actual f19/f21/f22 offsets and complete slice hashes from that construction.
Verify each exact original IR hash and complete 11-byte original prologue.
Generate an independent HIA lowering author bound to all of these actual new
values, using the unchanged parent scalar compression and word-load/store
emission rules. No parent whole image hash or absolute offset may be projected
onto this new image. The existing codec and its lowering remain unchanged.

Required real controls include init/update/final vectors and all padding
boundaries, random chunk partitions, empty updates, repeated finalization and
forking, exact 64 KiB and 64 KiB+1, full-u64 state boundaries and overflow,
malformed state/unused/reserved bytes, complete input/output/workspace canaries,
new source/image/compiler/function-slice tampering, and ordinary/lowered
whole-state equality. hashlib/independent Rust may be QA references only.
