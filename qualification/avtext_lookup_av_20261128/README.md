# Fixed audiovisual AVText qualification

This isolated, dependency-free Rust crate extends the complete six-layer text
evaluator qualified at commit `4c24ddf2dc97c2555b5531aca79de09c414f8914`.
The previous crate, binary and scientific receipts remain unchanged. This is a
separate source identity and needs its own build, controls and private run.

The parent remains the same closed 126-tensor, 813,139-word F32 lookup model.
The extension admits one fixed audiovisual input profile: twelve original
12-tick grayscale 28-by-28 image sequences and 64-channel audio sequences,
with the historical training-set audio mean and standard deviation. Every
input-array identity, original dataset/subset identity and text-token identity
is checked before a forward. No task label is part of the native input.

The original front end is reproduced in F32:

1. Flatten each image, divide by 127.5 and subtract 1.
2. Normalize each raw audio channel using its original fixed mean/std.
3. Apply the existing `face` and `sound` linear layers and their biases, then
   add position and audiovisual type code 0 in the original addition order.
4. Append the original 72 text fronts with type code 1.
5. Evaluate all 84 sequences with the same six-layer, delayed-reset lookup
   dynamics, LayerNorm, erf-based GELU and normalized 256-dimensional output.
6. Return the fixed 12-by-72 matrix `12 * AV_embedding @ text_embedding.T`.

The numerical kernel preserves the previous one-tick refractory reset,
group-major feature order and conditional-zero-shift predictive graph. Five
arms are fixed: original, the 19,008-word conservation fold, missing-bias
negative control, wrong-flow-sign negative control and original-graph restore.
The twelve edited tensors remain the original read weights and output biases;
there are no new learned parameters.

## Build and execution boundaries

The dedicated GitHub workflow installs Rust 1.95.0 and runs format, check,
Clippy, sixteen pure controls and a release build. It records the immutable
commit, exact source files, compiler, commands, binary bytes and hashes. The
workflow contains no private checkpoint, audiovisual input or golden array
and performs zero neural forwards. The qualified binary must pass separate
scalar/hash/parent-profile controls and fourteen closed AV-input validation
cases before its single scientific run.

The private controller fixes five joint forwards, 420 sequence presentations
(60 audiovisual and 360 text), 580 linear products, five joint score products
and 483,840 group-state updates. It checks the independently implemented
NumPy result against original archived preprojection values first. Native
parity then includes the audiovisual front, normalization, all six layer
traces, both modalities' final outputs, joint scores, all twelve edited
tensor arrays, the old text-only result and bitwise original-graph restore.
No failed gate may be converted to a pass by changing the tolerance.

This is finite implementation qualification. The twelve selected rows are
not a new quality benchmark; selection happens to produce the same sentence
and emotion category across twelve distinct actors. No task accuracy,
generalization, market return, production activation or durable crash
recovery benefit is asserted by this crate. The folded predictive column has
zero read coefficient and adds no learned predictive ability. Production
MCP profiles and the generic 1024-word editing limit remain unchanged.

The private datasets, checkpoint packets, traces, protocols and receipts must
remain outside this public source tree. The new scientific run is not claimed
complete by source publication or by the build workflow.
