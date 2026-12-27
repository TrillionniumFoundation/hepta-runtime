# Native terminal-majority selector

This component implements the existing frozen analytic-terminal policy's decision rule as an HIA scalar function. It preserves an admitted parent's actions 0–3 and chooses a direction only when the parent has already selected action 4 or 5. The nine-arm holdout used the original frozen Python graph; this subsequent native qualification does not replace, rerun or alter that experiment.

## Contract

`wsp_terminal_majority(parent_action: u64, probability_bits: u64) -> u64` takes an action word and the exact IEEE-754 binary64 encoding of the supplied posterior probability.

| Condition, in priority order | Return |
| --- | --- |
| Action greater than 5 | 7, invalid action |
| Otherwise probability is nonfinite or outside [0,1] | 6, invalid probability |
| Valid action 0–3 | The original action |
| Valid action 4 or 5 and probability greater than 0.5 | 5 |
| Remaining valid terminal case, including probability exactly 0.5 | 4 |

Both signs of zero are valid probabilities. The negative-zero case is checked explicitly; raw unsigned word ordering alone would incorrectly treat it as greater than one half. Invalid probability is rejected even when the parent action is nonterminal. The caller must interpret return codes 6 and 7 as rejection, not as model actions.

The Core has 18 operations in one acyclic block, two unsigned scalar arguments and no borrowed memory. It uses integer comparisons and selection, with no floating-point arithmetic, gradient step, parameter access or model inference. `CANONICAL_CORE.json` is the exact retained canonical representation; `TERMINAL_SELECTOR.core.json` is the submitted source with its trailing newline.

## Three complementary checks

The live HIA route admitted the Core and emitted an actual Linux x86-64 shared ELF with `hia-direct` and GNU `ld`. The retained final image has 13,728 bytes and SHA256 `3539835eccac3b854d042e3fd8ca47a00205a12d42aacdb9581b075678e1a420`. The object SHA256 is `ef11fc7afadb1503d7e4f3fd931fca885b03e869c3aac5ff9106079d4412d298`. No C/Rust code generator, LLVM backend or external assembler was used for this kernel.

1. The installed independent Core/x86/ELF checker proved refinement for the exact retained final ELF within its unsigned scalar acyclic supplied-ELF model. Its explicit caller, stack, loader, solver and checker assumptions are retained without shortening in `VERIFY_NATIVE.public.json`. The separate encoding check is same-implementation reemission equality and is not itself an independent semantic proof.
2. `prove_ieee_semantics.py` parses the exact canonical Core and compares its interpreted unsigned operations with a Z3 IEEE-754 binary64 reference. The all-input disagreement formula and two additional violation queries were UNSAT; three domain queries were SAT. This covers all 2^128 action/probability word pairs in the identified SMT model, including NaNs, infinities and signed zero. The six exact SMT queries and results are retained. The whole proof process used 0.434114 CPU seconds; its internal interval is a subset.
3. The actual ELF completed 210 frozen edge-case calls and 1,386 calls on saved TRAIN inputs, with zero mismatches. The latter changed seven terminal directions. All 1,596 calls used a hash-pinned sealed `memfd` loader. They added no Actor inference, training step, new world or holdout read. Whole-process CPU was 0.045305 seconds, including imports, image loading and evidence writes; this is an engineering qualification cost, not a training speedup.

An initial attempt on the local executor failed before `CDLL` loading because its Python `fcntl` module did not expose `F_SEAL_WRITE`. That attempt made zero native calls and consumed 0.077775 CPU seconds. The unchanged wrapper, qualifier and ELF subsequently succeeded on the already used Linux host. The failed attempt and successful execution are separate retained records; the loader was not weakened.

## Mathematical and model boundary

Choosing the posterior-majority direction at an already chosen terminal event maximizes binary correctness probability under that same posterior law. With the applicable common payoff and fee structure, it yields the previously derived same-law stochastic-dominance comparison while preserving the stopping time. This statement requires the law supplied to the selector to be the law used to evaluate outcomes.

The selector and its machine proof do not establish posterior accuracy or calibration. In the separate nine-arm holdout, the analytic-terminal graph had no same-law FOSD failures across 1,024 worlds but had 16 FOSD/mean failures under the independent law. Its pooled empirical improvement therefore must not be promoted to an all-environment or market guarantee. None of the 216 simultaneous population-quality groups passed. The native selector grants no adoption or deployment authority.

## Reproduction and integration

Use the current runtime's advertised HIA artifact, context, candidate, verify and emit interfaces with the frozen Core and workload, and bind the actual discovered profiles. `SOURCE_PINS.json` identifies the installation and artifacts used here. Supply the retained exact ELF to `native_terminal.py`; it refuses a different digest or a missing sealed-memory facility. `qualify_terminal.py` additionally needs the pinned saved TRAIN rows from the private evidence archive. The raw observations and machine evidence remain in that archive.

The IEEE semantic check can be reproduced in the identified Z3 Python environment with:

```sh
python prove_ieee_semantics.py --core CANONICAL_CORE.json --out fresh-ieee-proof
```

The public component supplies source, exact queries, scopes and qualified results. The private capsule also preserves the native object/ELF, original build and verification receipts, raw observations, original tool responses and failed attempt. No production checkpoint, service endpoint or model allocation is changed by this component.
