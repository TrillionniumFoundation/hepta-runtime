# Renewal complete-graph tanh intervention

This independent study follows the completed single-state diagnostic and the
public 3,164-word NumPy/FMA experiment. The former found bit-identical 85 inputs
and 48 preactivations, while all 19 hidden-word differences were reproduced by
the NumPy versus libc tanh paths. The latter reproduced the complete frozen
NumPy output with zero FMA differences; the unfused condition differed at ten
words. Neither experiment establishes full-checkpoint parity.

## Fixed comparison

Keep all five original fits (11, 23, 37, 53, 71), each original GEN-list index
zero, all checkpoint bytes, original cached hidden arrays, and original full
state/graph source objects. The original five-parent failure remains unchanged.

The only numerical intervention is the isolated graph readout's tanh call.
The original semantic engine is copied byte-for-byte. The derived graph
keeps the original products, reductions, sigmoid, legal masks, state keys,
own-law terminal values and transitions. It exposes the four already computed
raw logits as extra diagnostic output, without additional inference. This
distinguishes any remaining pre-sigmoid versus sigmoid discrepancy.

Use the already qualified finite-f64 NumPy table/FMA library unchanged. Its
unfused diagnostic path also runs; all 48 additional unfused words per state
are counted. The graph's native feature construction and hidden/head forwards
are real computations. Five Python strict-score calls use the original cached
H; Python hidden forwards and all Bellman/optimization calls are zero.

Check every positive-closure state, H49, raw logit4, score6, terminal payoff3,
legal mask, positive transition probability/fee/target, fixed terminal action
and chosen policy action. Use complete state float words, never approximate
matching or row positions. Every mismatch remains a failed gate.

## Execution

PROTOCOL.json remains DRAFT until the complete public build artifact and new
private owned request are sealed. The existing qualified original process
owner, entry, artifact packager and native-child helper can be reused with new
immutable source/ELF/protocol pins and a new semantic attempt. Parent hard CPU
ceiling must admit the original helper's 480/485 setup; its actual scientific
entry lowers to 180/185 and the whole owner plus scientific gate stays
180 CPU / 240 wall seconds. No retry or schedule replacement is permitted.

Public CI compiles/lints this standalone research crate and runs three new Rust
integration controls plus four comparator/entry controls. Its one manufactured
seven-state graph uses the ten previously observed public fused/unfused
disagreements as constant biases: 7 hidden/head rows, 336 FMA words and 336
unfused words. The previous primitive controls are not rerun.

This code does not modify the production Runtime kernel, execute private
models in public CI, grant model-source authority, edit parameters, or certify
quality, generalization, market profit or promotion.
