# Explicit HIA migration candidate for numeric line-index resolution

Exact original Runtime source #636, src/utils/line_hash.rs, SHA256
904bc9a70e1ade3802213cd067ab7b75bce4dd075e4ab4965f32e9964293ba57.
Original resolve_line_index and resolve_line_index_clamped functions are
extracted verbatim to a stock Rust reference harness. Pure HIA v8 has
four scalar exports: strict status/value and clamped status/value.
No file data, memory effect, ownership, line-ID verification, error
formatting, tool or production route is changed.

Semantics explicitly retain the original LP64 behavior, including
i64::MIN checked-negation fallback to usize::MAX, strict zero rejection,
out-of-bounds errors and the original view-only clamping outcomes
(including total zero). Independent Z3 source-expression reconstruction
proves all four outputs match the original signed/unsigned reference
formulas for every 64-bit input pair: four UNSAT. Replacing the checked
minimum fallback with ordinary wrapped magnitude is independently
SAT-refuted. This is a source-level proof, not a complete machine ISA
or production filesystem safety proof.

Actual compiled original Rust and direct HIA x64 object: 20,110 input
pairs (110 edge pairs and 20,000 seeded full-width pairs), 80,440
actual HIA native calls, 40,220 actual stock Rust reference calls,
440 Core VM calls for edge cases. All four actual loaded export spans
matched link bytes; all values/status comparisons exact. No real file
editing or installed execution route.

To reproduce use the exact Core source and original Runtime file checkout
plus Rust1.95:

    python3 -B verify_line_index_scalar.py /abs/Core /abs/Runtime line_index_scalar.hepta /abs/rustc /abs/new-result

Same-language production replacement and original error text mapping
remain explicit future work, not implicitly selected.
