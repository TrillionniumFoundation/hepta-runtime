# Actual agent-chosen source and explicit register plans for one Runtime hash

The original bounded HIA copy of the stock Rust FNV content hash is exact
but slower than optimized Rust/C++ for this workload. This experiment
incrementally changes only explicit HIA source and the reviewed v5
machine-plan register/encoding choices, not the original file edit,
stale-ID verification, runtime owner or default route.

1. Explicit inline copies the exact three scalar source helper bodies
   with argument substitution and same CFG/effects.
2. v5 plan chooses actual checked scalar register assignments; rejected
   overlapping value assignment remains rejected (no safety whitelist
   expansion).
3. Explicit v9 unroll reads one little-endian u64 word only when at least
   eight remain; exact source bounds and per-eight-byte serial FNV
   semantics proved, tail unchanged. Checked register plan uses only
   existing permitted callee-saved assignments for the v9 word function.
4. Explicit u64 state uses low32 modular projection: independent source
   proof establishes per-byte and eight-byte equality under u64 wrap.
   Control flow and memory accesses unchanged; final low32 projection
   and fold retain exact original Rust output. Separate checked plan.

All six changed object candidates have actual 522 complete hash calls
including same 518 UTF-8 strings, full1MiB read-only guard-backed allocation,
two expected extent/null ABI refusals and null-zero acceptance; same actual
original Rust reference hash, no caller input write. Exact source proof,
checked plan witness, actual source/machine hashes and complete paired
raw timing rows retained. This is direct hosted machine emission, not a
whole machine ISA proof or native selfhost qualification.

Final actual 9-arm paired randomized-order thread CPU timing, 9 rounds per
length on identical generated ASCII input per round. The Rust benchmark
wrapper receives independently valid UTF-8, matching the original Rust
string reference contract; C++ does the same byte hash. No host per-byte
benchmark loop. Median actual 1MiB:

| Arm | ns/call |
|---|---:|
| HIA original calls | 15,580,201.875 |
| HIA inline | 11,630,883.75 |
| HIA inline explicit v5 | 7,352,646.75 |
| HIA word unroll | 4,693,442.75 |
| HIA word unroll explicit v5 | 3,735,032.875 |
| HIA wide state | 3,703,704.0 |
| HIA wide state explicit v5 | 2,666,935.5 |
| Rust original | 1,225,303.0 |
| C++ equivalent | 1,208,156.25 |

Agent-selected source and existing explicit plan yield about 5.84x actual
improvement in the 1MiB case, but the best remains about 2.18x slower than
Rust and 2.21x slower than C++. Results at all six lengths and earlier
distinct paired runs are retained without exclusion, not a universal
performance ranking. The source plan remains advisory; no automatic NDU
adoption and no claim that this closes whole-program performance.

Reproduce each complete hash candidate with the original parent
verify_line_hash_complete.py (or verify_line_hash_plan.py for explicit v5)
and prior original scalar reference fixture. The timing scripts are retained
exactly as executed; their argument D is the work directory containing
the named actual linked outputs and measure_hash_plan.c. The existing
source verification scripts do not alter the original Runtime files.
