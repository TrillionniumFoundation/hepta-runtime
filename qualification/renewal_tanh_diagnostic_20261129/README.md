# Public tanh primitive diagnostic

This isolated diagnostic tests one concrete implementation difference after the original five-parent native gate failed at zero tolerance. It does not repeat those checkpoints, change that gate, edit weights, or establish the cause of their hidden-state differences.

Official NumPy2.3.5 uses a table and fused polynomial when the FMA/SIMD hyperbolic path is selected. Rust1.95 f64::tanh calls the system math interface. The primary source identities and exact scope are in STATIC_LOCALIZATION.json. The current Rust eight-lane85-product sum matches the inspected NumPy source ordering, but the actual source X85 and pre-tanh words have not yet been separately compared.

INPUT_WORDS.txt freezes3164 public finite F64 values as eight-byte little-endian hex. It includes both zeros, subnormal/extreme values, a dyadic grid, neighbors of fixed hyperbolic-table boundaries and deterministic finite word samples. The Rust process accepts only one bounded unary frame and echoes every original input word beside its tanh output. It accepts no model, graph, checkpoint, file path or callable function.

One NumPy2.3.5 vector call,3164 Python math.tanh calls and3164 Rust tanh evaluations are compared byte for byte on the same host. Runtime NumPy extension/interpreter/ELF hashes, actual tanh dispatch, affinity and readonly MXCSR are recorded. The two Rust parser controls perform no tanh calls. All parameter words in evidence are hex strings, never lossy JSON unsigned integers.

A completed diagnostic can report equal or unequal primitive outputs. Primitive disagreement would establish a same-host implementation difference for this fixed public batch. It would not prove that the original cached H discrepancy comes exclusively from tanh. Original X85, preactivation, original cached-host dispatch, and downstream arithmetic remain separate questions. No replacement activation is installed by this PR.

The source is frozen before execution. Initially all actual results are pending. Build, parser/lint and already-built unary-process costs are separate; failed partial computations remain unknown where their completion cannot be established.
