# Private HIA operation-status projection

This is an experimental, unregistered arithmetic/JSON component. The caller
must already have obtained trustworthy observations from the stock Runtime.
It does not authenticate an owner, open a result, verify a ledger or private
policy, cancel or replay an operation, or prove transport delivery. It must
not be exposed as a public operation-status route.

Exact original Runtime: 2d84281bc9b7a2502088af9a1cb6c424b96a69c3.
Exact host assembler source: Hepta 94929879cc198ea2be2e011944dfa471cdd30a37.
The historical B2 developer image is pinned in summary.json (not a newly
cold-qualified runtime or an installed compiler).

Input is exactly 69 bytes: live state (0 unknown, 1 queued, 2 running, 3
settling), durable outcome (0 absent/unknown, 1 completed, 2 failed,
3 cancelled_before_dispatch, 4 cancelled_future), audit-present and
authenticated payload-present boolean bytes, eligible original read-tool
ordinal 0..9, and 64 lowercase hexadecimal operation ID bytes. Nonunknown
live state wins, as in the original. Output is canonical compact JSON bytes,
with a private u32 length on success. The private return codes are
0xfffffffd framing, 0xffffffff bad input, 0xfffffffe insufficient output;
these codes are not the public Runtime error taxonomy. Scratch is unused.

The extraction script copies the original state choice, JSON projection,
status insertion statements, valid-ID/eligible checks and actual SDK
CallToolResult wire-size gate. It replaces only native ownership/ledger
inputs with fixed typed facts to isolate this pure component. The original
retention constant is 1024 * 1024 in operation_crypto.rs. Compile the extracted
Rust oracle with Rust 1.95.0 and the exact stock Runtime dependency versions
(anyhow, serde_json 1.0.151, rmcp 3.9.0, feature set matching the Runtime).
Run generate.py/qualify.py with the pinned checkouts and B2 developer image
arranged as indicated by their source paths. All outputs are locally generated.

The independent original Rust projection compares all 800 combinations of
the 4 live / 5 durable / 2 audit / 2 payload / 10 tool states plus 160 explicit
unknown durable cases. On each native backend, every output is compared byte
for byte at exact capacity and with extra capacity, and the one-byte short
case is refused without writing. All out-of-range enum bytes, all invalid
single ID bytes at every position, and bounded bad lengths are refused
atomically (including source/scratch and output canaries). The actual
original SDK wire size is observed, not native wire transport.
This finite test is not an all-input machine proof, actual authenticated
operation_status invocation, or proof of runtime-native execution.
