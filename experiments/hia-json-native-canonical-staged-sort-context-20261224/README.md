# Canonical native key comparison, decoded big-endian word context

Separate explicit source from #708 (with #709 ARM guest evidence retained). Only the internal key comparison loop branches to the new fixed eight-byte comparison when both decoded key lengths have at least eight bytes remaining. Big-endian unsigned word ordering matches lexicographic byte order; if equal, advance eight, otherwise return the exact order. Original byte tail and every other 81 existing source functions remain byte/canonical identity. No changes to raw decoder, original key uniqueness check, stage or external output bounds.

7,364 actual candidate vs previous native calls, all private scratch states equal; 7,332 finite exact Rust canonical results and 32 no-output refusals. Four local SMT UNSAT obligations. Extra corpus includes 183 long common-prefix/escaped/multibyte keys and varied prefix lengths, in addition to the original alignment corpus. The source test's escaped-backslash literal warning was normalized with unchanged AST.

66,780 actual timed calls in 13 contexts. Paired median long common prefix 1.215x, Unicode keys 1.261x, escaped keys 1.142x, random long 1.029x; original short sorting 0.977x. Rust remains 31.9–3096x faster. Retain negative contexts; this is not installed/default or universal performance.
