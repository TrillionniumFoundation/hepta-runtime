# Pure HIA numerical/hex source for original Runtime composite line IDs

The exact original Rust line_id, line_hash and fnv1a_8 from #636 are
extracted unchanged as an independent compiled reference. The pure
primitive v8 HIA module exposes `line_id_byte_length` and
`line_id_char`: decimal line number, colon, and lowercase
two-character FNV byte in the original display format. Caller supplies
the exact hash (computed by the prior bounded HIA hash candidate).
No memory/foreign writes occur in this formatter, no file edits or
original stale-ID validation are modified.

Independent source bitvector model proves decimal length for all u64,
power lookup exact for every exponent and nonzero outside the table,
all nibble encodings, all checked operations nontrapping, full interval
decomposition and whole formatter character equation under the proven
helper semantics. 49 UNSAT obligations. This is not whole machine ISA
proof.

Actual full original Rust strings compared with the actual directly
compiled HIA hash + formatter: 5,068 original Rust reference calls,
5,068 HIA hash and 5,068 HIA length queries, 138,179 actual HIA byte
queries (all returned characters and five invalid positions per case).
Index edge cases include 0, powers of ten and neighbors, 2^63 and
u64 maximum. Exact actual linked public byte spans verified. All
strings and zero invalid characters matched.

The helper uses the existing non-default direct hosted backend; no
installed runtime route or production activation is claimed. The old
Rust edit/display functions stay unchanged. The next migration step
can combine this pure formatting with exact prior read-only HIA
hash loop behind an explicitly bounded caller output contract.

Reproduce:

    python3 -B verify_line_id_format.py /abs/Core /abs/Runtime line_id_format_scalar.hepta /abs/rustc /abs/prior-HIA-complete.so /abs/new-result

The hash dependency is the exact actual original-source candidate from
Runtime #653, not an independently substituted hash implementation.
