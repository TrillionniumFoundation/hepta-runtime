# Explicit HIA migration candidate for stock Runtime FNV line-content hash

Original Runtime source commit 85b924cbff58002735a45a6c1c91338e5e89731f,
`src/utils/line_hash.rs`, raw SHA256
904bc9a70e1ade3802213cd067ab7b75bce4dd075e4ab4965f32e9964293ba57.
The exact existing private `fnv1a_8` Rust function is extracted unchanged
for an independent Rust 1.95 reference diagnostic, not rewritten as a
different oracle. No actual file edit, line-ID formatting, stale-ID
verification, endpoint parsing or runtime authority is changed.

Two explicit HIA primitive v8 candidates:
- pure typed u32 init/step and u8 fold;
- the complete hash loop over a bounded read-only caller buffer, using
  precisely the same three scalar Core functions and an explicit original
  borrowed-byte wrapper with max extent 1MiB. This candidate accepts UTF-8
  caller bytes as the original Rust string contract; it does not validate
  pointers beyond existing numeric boundary guards or replace arbitrary
  unbounded Rust calls. There is no buffer write, owner transfer or external
  file operation. The three original scalar functions are independently
  proven exact, and the complete Core loop control is checked separately.

Source form is expressly the current documented ABI: the pure scalar
module has explicit scalar exports; the borrowed candidate uses its own
existing foreign export selection. The original verifier rejected adding
a borrowed function to the scalar exports declaration and the native
backend rejected a conflicting explicit scalar+foreign contract, as
expected. No verifier or boundary rule was weakened.

Actual independent source proofs: five UNSAT for initial value, full u32
state + u8 step, all u32 fold and constant shifts, a wrong-prime SAT
counterexample. Exact loop source control and four UNSAT obligations
establish bounded index induction, no wrap, exit at length. This is
source-semantic proof under primitive operation and valid caller allocation
assumptions, not whole machine ISA proof.

Actual direct x64 evidence: 5,376 state/byte paired step+fold cases,
128 Core VM calls, 250,598 real scalar calls over 518 UTF-8 samples
compared to the actual original Rust compiled reference. The complete
read-only HIA kernel executes 522 actual calls, including the same 518
UTF-8 samples, maximum admitted 1MiB in read-only guard-backed memory,
two existing null/extent ABI refusals and null-zero acceptance. Exact
loaded public spans and input before/after checked; no input write observed.

This is a genuine HIA source implementation of the bounded arithmetic
and complete hash loop, not the entire Rust utility or a live edit-tool
migration. Direct backend is hosted; fresh selfhost/other target ABI and
any explicit runtime integration are separate blockers. No production
selection, release or change to original stale-ID validation.

Reproduce from exact Core source, exact Runtime source, and Rust 1.95:

```sh
python3 -B verify_line_hash_scalar.py /abs/Core /abs/Runtime line_hash_scalar.hepta /abs/rustc /abs/new-scalar
python3 -B verify_line_hash_complete.py /abs/Core line_hash_complete.hepta /abs/new-scalar /abs/new-readonly
python3 -B check_line_hash_loop.py /abs/Core line_hash_scalar.hepta line_hash_complete.hepta /abs/new-proof.json
```
