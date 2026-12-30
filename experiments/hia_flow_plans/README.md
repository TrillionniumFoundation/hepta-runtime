# Five explicit ARM64 proposals for HIA v2 control flow

These examples keep the baseline assembler unchanged. The optimization choices
are visible as HIAREG02 text in [plans.json](plans.json). They cover a product
versus XOR, a bounded exchange loop reduced to parity, a six-argument predicate
with shared masks, saturating addition and multiplication by 65537. They take
5, 3, 17, 5 and 3 instructions respectively, including return.

Use the fixed Hepta tree `bd83e57e522d5717e22e8b2bd2aded9208f0caaa` as H.
On Linux x64 with Node 22, Python 3.12, z3-solver 4.15.4.0 and Lean 4.19.0,
from the runtime root, with a fresh temporary directory W, run

```sh
D=experiments/hia_flow_plans
node "$D/run.mjs" "$H"
python3 -B "$D/prove.py" "$H/experiments/hia_arm64_leaf_frame/Frame.lean" "$W/Flow.lean"
lean "$W/Flow.lean"
```

1. Reproduce both baseline Linux objects and their common Core per case.
   Apply the HIA diagnostics and object writer in the portable interpreter.
   Compare every object with an independent layout writer and read back the
   actual instruction words. Bind source, Core, plan, words and 25 objects
   to the same immutable [record](bindings.json).
2. Translate the Core graph to guarded returns. For all unsigned 32-bit
   inputs, require unsatisfiable path overflow at 34 visited blocks, missing
   return and mismatch with a separate instruction decoder. A 33-block
   cutoff must fail for the exchange loop. Invert one instruction in each
   plan and require a concrete return mismatch. Timeouts and unknown fail.
3. Instantiate the pinned Lean frame theorem for each word list, checking
   return through X30, memory, SP, X10 and up, and independence of the
   low 32 result bits from unrelated input state. This separate proof
   does not establish the correctness of the Python translations.
   Trust includes the source frontend, model-to-hardware correspondence,
   layout checks, solver, Lean kernel and platform toolchain. There is
   no claim about arbitrary HIA code, side channels, devices or callers.

After the above checks, run `bash experiments/hia_flow_plans/bench.sh "$H"`
on Linux ARM64 with g++, rustc, binutils and Python 3. The script links only
the pinned fixtures, never user-supplied plans. It renames baseline symbols
for coexistence. Rust and C++ use the same algebraic shortcuts, including
parity, in separate optimized translation units without LTO. The reference
ABI probe checks 327,680 answers. Every benchmark input must agree between
all five implementations before timing.

Each case has two distributions, full-width pseudo-random and predictable
comparisons with small counts. A warmup group precedes six data groups.
Each group rotates a shuffled order through all five timing positions.
Each time covers 64 passes over 2,048 rows using the same indirect call
loop per signature. The logs include raw nanoseconds, checksums, compiler
versions, disassembly and ratios of paired per-group medians. A ratio below
one favors the explicit plan. Brackets give the observed range of six ratios,
not confidence intervals. These timings include loop and call overhead and
do not imply general wins or authorize changing any default.
