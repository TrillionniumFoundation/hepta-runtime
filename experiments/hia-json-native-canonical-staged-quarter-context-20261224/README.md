# Explicit native staged canonical quarter context

Source-only experiment, preserving the previous staged native application (#703) and complete native fallback (#702). Only the internal numerical canonical writer is changed; the old strict classification, private staging bound (raw <= 43689, stage >= 24*raw+24), original external output checks and fallback remain. The inherited bounded quarter helper recognizes exact decimal quarter spellings with zero to one trimmed final digit, and native HIA copies the verified prefix directly. No external value/size sidecar or host sort is used.

Actual x86-64: 6,049 candidate and previous staged calls, 6,046 original full native calls, 6,021 Rust reference calls, 6,017 exact finite raw canonical byte matches. Two nonfinite, 28 other, two profile-out-of-scope refusals preserve external output. Six local suffix normalization SMT checks UNSAT. The original 78 other staged function definitions are exact. This is finite scope, not a proof of complete source correctness.

Three rotated, process-CPU-timed repetitions of 7 triplets across 9 contexts: 65,520 timed calls. Candidate median paired speedups vs previous staged: quarter 23.44x, short 7.70x, sorting 11.61x, numeric 1.10x; escaped 0.99x and Unicode 0.94x (regressions). Rust is still 44.5–2928.6x faster in these contexts. All raw individual timings retained, no universal HIA performance claim. No installed runtime/MCP or production activation; no new AArch64 observation.

The source and evidence scripts refer to the exact inherited #702/#703 native serializer and #696 bounded-quarter helper. See actual.json and BENCHMARK.json for hashes, tests and raw measured ratios.
