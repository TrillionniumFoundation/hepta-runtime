# Private HIA result-page range/base64 primitive

This is an unregistered experiment for the isolated range and base64
calculation after the original Runtime has already admitted the owner and
authenticated the retained payload. It does not authenticate an owner,
decrypt or open a retained result, read any real operation data, construct
the full status response, calculate the original SHA-256, or claim delivery.

Pinned Runtime original: 2d84281bc9b7a2502088af9a1cb6c424b96a69c3.
Pinned assembler source: Hepta 94929879cc198ea2be2e011944dfa471cdd30a37.
Historical B2 developer image identity is reported, not a new cold or
installed qualification.

Three disjoint caller-owned spans: readbuf retained bytes (0..1 MiB),
mutbuf destination, mutbuf exactly six request-metadata bytes
(offset u32 LE and limit u16 LE, normalized from the original optional input).
Metadata is read-only in this component and remains unchanged. Keeping it
separate allows the original full 1 MiB payload while respecting, not
widening, the Direct borrowed-byte ABI extent. Output is 16 bytes little
endian offset, next_offset, total_bytes, eof (0/1), then exact original
base64 data. The private success result is output length. Private refusals:
0xfffffffd framing, 0xffffffff limit, 0xfffffffc offset, 0xfffffffe short
destination. Direct outer ABI refuses >1MiB before Core; the historical B2
image takes a separate Core refusal. No error path publishes bytes.

The extraction script takes the exact original limit check, offset/end
calculation and base64 function. The private 16-byte rendering is only a
comparison adapter, not the original JSON. Deterministic synthetic byte
fixtures exercise the isolated original slice, not a claim to have admitted
them as authenticated UTF-8 original SDK results. Each original Rust row is
compared against actual native Direct and historical B2 images. Valid cases
also compare an independent Python base64 reference, exact capacity and
extra capacity; one byte short, invalid limit/offset and framing are atomic
and preserve source/metadata/canaries. All 16,385 allowed page extents are
exhaustively checked for the reciprocal-integer base64 output length formula.
The 1MiB boundary and actual original default offset/limit are included.

Build oracle.rs with original Rust 1.95.0 and pinned anyhow; run generate.py
and qualify.py with the exact checkouts and historical B2 image arranged as
in the scripts. Full authenticated result owner, original digest and
canonical JSON/SDK wire composition remain separate blockers. Finite
qualification is not an all-input machine proof or production route.
