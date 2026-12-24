# Canonical private staging, explicit clean ASCII word-copy context

Adds a source-only application variant on the exact #704 canonical staged quarter source. Within an already decoded string, at least eight remaining bytes are checked by the exact clean-ASCII word predicate; only then a private stage word and cursor are written using ordinary word operations. Every original scalar escaping block remains unchanged, except the loop edge selects the explicit candidate. All other 79 functions remain exact, including native numeric classification, canonical sorting, original raw bound and final no-write refusal checks.

7,181 actual native calls, 7,149 exact Rust canonical byte matches and 32 no-output refusals. Independent corpus added 128 ASCII values at each of eight alignments, Unicode and word-tail cases. Four local SMT UNSAT obligations (all-word clean predicate, bounded string extent, cursor increment, byte-order equivalence). Actual x86-64 only.

65,520 timed calls across nine contexts against exact #704 and Rust. ASCII 1.44x faster (21/21), escaped 0.94x, Unicode 0.93x, mixed 0.99x; 48.2–3758.8x slower than the Rust baseline. Keep this explicit contextual variant rather than claim universal improvement; no installed MCP, default or production changes. Raw per-call timing blocks retained.
