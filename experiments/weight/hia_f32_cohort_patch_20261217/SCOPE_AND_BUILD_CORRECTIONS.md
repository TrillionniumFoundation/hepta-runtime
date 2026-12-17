# Source closure and qualification boundaries

The immutable v1 source freeze predates the first HIA build. Its 38-file
`compiler_source_sha256` map records the imported Hepta Python modules. It is
not the full set of files the emitter reads while calculating its implementation
identity. The frozen README's phrase “38-source closure” must be interpreted
with this correction, and must not be repeated as a complete build-input claim.

The first ROG build-only reproduction stopped before ELF emission because
`hia_program_composite.py` was missing from that imported-module snapshot.
Its traceback is retained in `COMPILER_REPRODUCTION_V1_FAILURE.json`; it is not
a native test failure or an owner execution. No compiler check was removed.

The supplement obtains every imported or implementation-hash-read source from
Hepta commit `0ff780faf809fc111aaa89a6531c34a2171e429a`. All 52 files have byte
length, SHA256 and Git blob SHA1 in `COMPILER_SOURCE_CLOSURE.json`. The additional
14 files comprise nine Python files, four ABI JSON resources and the exact
`pyproject.toml` resource-root marker. The original 38 modules are unchanged.
This is the read closure for the reference direct emitter used here, with no
selected native compiler owners; it is not a general closure for every Hepta
configuration.

The v2 build-only reproduction emitted the same two ELF byte sequences and
the same two profile byte sequences as the existing local native qualification.
The implementation identity is also exactly equal:
`fa3a1064a78f0a3c292e42cee36453e6627366c23e39793dc3db17e9308334f9`.
This reproduction made zero native kernel calls. It does not replace or repeat
the existing 480-call qualification.

The profiles preserve their frozen `compiler_closure_sha256` values so their
bytes remain identical to the qualified profiles. That field binds the original
38-module map. The supplemental manifest and emitter implementation digest
provide the separate full read-closure record. Profile provenance remains an
operator-trusted installation claim, not proof that arbitrary machine code
was produced by a verified compiler.

## Exact finite F32 comparisons

For a finite IEEE-754 F32 word `w`, let `a = w & 0x7fffffff`. Increasing `a`
increases the nonnegative real value, including the subnormal/normal boundary.
Negative values reverse that order. The implemented unsigned 32-bit rank is
`0x80000000` when `a == 0`, bitwise complement of `w` when its sign is set, and
`w ^ 0x80000000` otherwise. All complements have width 32. Consequently rank
order agrees with numeric order on finite words, with both zeros equal.
Exponent-255 words are rejected before comparison. Expected-word matching is
an independent exact 32-bit equality and therefore distinguishes signed zero.
No floating-point conversion, arithmetic or rounding-mode assumption is needed.

Tensor spans and the complete model size are validated before offset arithmetic.
With `begin < end <= 2^31`, a positive word-divisible span and
`index < (end - begin)/4`, `begin + 4*index <= end - 4`. The actual packed
record buffer is at most 40,960 bytes; the 1 MiB limit is the ABI envelope, not
permission to parse an entire checkpoint in HIA.

## Separate evidence scopes

- The original 480 calls qualify the two exact HIA ELF artifacts against an
  independent numeric oracle and canaries. They do not qualify the Rust owner.
- The build-only v2 record establishes exact artifact reproduction on ROG.
- A successful scoped Rust build and later owner fixture, if recorded, establish
  only the new isolated example path. They do not activate a production MCP
  endpoint or satisfy the configured dev-server release gates.
- No Actor, checkpoint-quality evaluation, new world, holdout draw, optimizer,
  live trading action or cloud allocation is part of this module qualification.
- Existing cohort interruption and same-request reconciliation rules still
  apply. Arbitrary process termination does not guarantee immediate rollback.
