# HIA source rewrites for the Worker

This experiment pairs the existing non-indexed first stage with its own
baseline, and the indexed second stage with its own baseline. They are two
separate experiments. The indexed entry change in the sibling directory has
its own fixtures. No deployed Worker or compiler is changed.

## Reproduction

Use Linux x86-64 with Python 3.12 or 3.13 and libz3. HEPTA09 points to
Hepta commit `09b54a915d22d268cb8912600b91783923da9c87`. DEVELOPMENT_B3
is the unmodified flat v9 compiler. Its SHA-256 is checked in the driver.
It can be reconstructed using [the R2 bridge](https://github.com/TrillionniumFoundation/Hepta/blob/08ea279d79cdb5231cc3c2cc7798abe6fb8d590c/docs/HIA_R2_V9_BRIDGE.md).

```sh
set -eu
work=$(mktemp -d)
python3 -I -B replay.py --hepta "$HEPTA09" --compiler "$DEVELOPMENT_B3" \
  --output "$work/results" --benchmark
```

Omit `--benchmark` to run only correctness and resource checks. The driver
regenerates the HIA programs in the new output directory, verifies the source
and native image hashes, and compares status, input, output and workspace.
It reuses the checked-in original responses. No Rust oracle is executed.

The selected source transformation replaces groups of byte operations with
guarded little-endian word operations, handles the remaining bytes using
the existing scalar logic and simplifies constant expressions within blocks.
The two source hashes are fixed before transformation. The results have
6,977 and 6,516 operations respectively, down from 7,452 and 7,009.

| Check | Stage 1 | Stage 2 |
| --- | ---: | ---: |
| Native cases | 92 | 150 |
| Complete VM buffer comparisons | 84 | 142 |
| Allocation failure cases | 20 | 43 |

One first-stage query that previously exhausted the 10,000,000-step VM
budget completes in 9,588,644 steps. The SMT checks establish 15 selected
predicate and arithmetic properties with five satisfiable controls. Their
scope excludes final machine-code equivalence and whole-program safety.

## Reading the timings

Each case includes two warmups per image and 24 paired rounds with balanced
random order on a single pinned CPU. The timer covers one native call.
Every buffer is checked outside the measured interval. The stage estimate
takes the median of the paired ratios of total times for all cases.
The optional `pairs.json` records every pair, the resampling seed, interval
and the number of individual cases that improved. A stage-level speedup
can coexist with slower individual inputs. The comparison covers only
these HIA images on the measured machine.
