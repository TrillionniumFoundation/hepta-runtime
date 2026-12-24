# Contextual weighted-mask JSON string length candidate

A further explicit source-level mathematical rewrite: two boundary
operations distinguish quote or backslash using per-lane adjacent-bit
transitions, control flags require only top three bits, and one weighted
lane reduction replaces two independent counts. Exact typed HIA source
is admitted by the stock direct backend. An initial duplicate SSA name
was correctly refused and the new source uses distinct names.

Ten source SMT obligations include all-u64 lane classification, all
pairs of u64 high-bit masks for the weighted reduction, all-u8 cost
identity, and bounded loop ranges. The pure helper inlining produces
108 operations (prior inline count 120), with six actual block-exit
symbolic equality proofs and unchanged read operations. Two existing
stock v5 checked scalar plans specify 47/87 register assignments, actual
overlapping live-value controls refuse. All four variants (source,
inlined, and two plans) each run 7,053 direct native comparisons against
the original stock serde writer and established prior source. No
production path is switched or general machine refinement claimed.

Fresh same-host 6-arm native C caller, 432 rows and 9,585,216 actual timed
calls, compares the previous best exact #674 plan with new alternatives
and optimized C++/Rust scalar scan. New use-weighted plan improves
median CPU in 11/12 input matrix cases, 55/72 paired wins against previous
best plan, median per-case speedup 0.995–1.284x (the all-control 1 MiB
case is slightly worse). Still **2.57–3.29x slower than C++ and
1.96–3.08x slower than Rust** over this finite matrix. Negative results
retained. No universal HIA performance claim.

Reuse prior #672 inline source generator and choose_json_plan.py with
these sources; the exact alias and checked-plan files are retained.
Bench driver is the same 6-arm bench_all.c from #674, with arm order
prior use_weighted plan, new default inline, new loop_pinned,
new use_weighted, C++, Rust. Independent summary script verifies
raw record count and candidate object hashes. All source and timing
scope remains valid UTF-8 string-only and bounded, not general JSON.
