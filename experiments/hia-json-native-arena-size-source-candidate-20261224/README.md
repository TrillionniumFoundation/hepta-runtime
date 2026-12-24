# Actual HIA decoder arena → HIA compact size computation

Independent finite integer-only candidate accepts the exact immutable
arena bytes produced by the original native HIA JSON decoder, plus its raw
wire, rather than using a foreign constructed HJSZ tree packet. Original
stock decoder's ordinary capability and rejection boundaries remain unchanged;
original independent materialize/tree/range validation is retained before
invoking the size computation. Its resulting Python object is NOT used
to calculate size. This is not a replacement for that validation.

The ordinary read-only HIA sizer owns header/range checks, complete row
counting, decoded string/key escaping length, bounded lexical i64/u64
integer accumulation, array/map punctuation and JSON negative zero
canonical size. Original decoder admits wider lexical integers;
three actual out-of-i64/u64 integers explicitly refuse in this sizer.
Original integer-only JSON decoder refuses fractions/exponents and
duplicate/invalid syntax/Unicode without invoking the downstream sizer.

Actual stock Direct native code called the original HIA decoder 2,031
times. Exact decoder-produced arena validated 2,023 times and fed directly
to the new HIA sizer; 2,020 full original Rust serde Value compact-length
outputs match, 3 numeric ranges refuse, 8 original decoder refusals
retained. Six local source bounds/arithmetic obligations UNSAT.
Largest actual arena 30,120 bytes; caller buffers capped at unchanged
1 MiB in this diagnostic. No modified owner, installed route, production
activation, floating input or whole native machine refinement.

Replay against exact current Hepta source with previously validated stock
Rust reference from #679:

    python -B experiments/hia-json-native-arena-size-source-candidate-20261224/verify_json_arena_size.py HEPTA experiments/hia-json-native-arena-size-source-candidate-20261224/json_arena_size.hepta EXACT_RUST_VALUE_REFERENCE_SO NEW_OUTPUT_DIR
