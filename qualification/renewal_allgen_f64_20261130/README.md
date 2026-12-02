# New all-GEN F64 readout diagnostic

This isolated qualification derives the unchanged PR215 encoder, pairwise85 and
pairwise49 sums, all 196 readout weights, and clipped sigmoid from runtime commit
88a0db1ebc737f697e36f9a7f25bcbc24a380503. Its only arithmetic intervention is to use
the fused finite-F64 tanh word from the unchanged PR218-qualified implementation
at 6b745ce47d78684abf41817ded33efe4a496620e. Existing X, z, hidden, logits, and score
values are retained as integer bit patterns. Source derivation and byte pins are
explicit; production source and previous gates are unchanged.

The standalone executable accepts bounded, hash-bound original states and a
separate z reference for unary diagnosis. The reference never enters the native
encoder or readout. It computes one complete hidden and head forward per state,
and one additional fused/unfused unary diagnostic per reference z. Because the
qualified tanh API always computes both conditions, its unfused overhead is
counted for both native z and reference z. No state graph, teacher, Bellman values,
actions, gradients, optimization steps, or model writes are executed.

This is a new protocol, not a replay of PR220. Supplied-state replay does not
authenticate external custody or prove that a state is causally reachable; the
external frozen protocol binds the original cached state order. Strict equality
is over every F64 word, including signed zero. Any failure remains a failure;
there is no tolerance or adaptive repair in this version.

The build has no private model data. Rust 1.95, the locked dependency closure,
source pins, all command logs, compiler versions, and ELF digest are recorded.
Three tests exercise only the new bounded-state boundary. They are not model
quality or mathematical equivalence evidence. Actual local evaluation is a
separate frozen execution over the five original parents and 160 original GEN
graphs. No live model or service is deployed.
