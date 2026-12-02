# Retained raw4 to complete terminal scores

This separate research crate consumes finite raw F64 words already retained by another computation. It does not load a checkpoint, generate H, execute a readout, generate a graph, run DP, choose a candidate, edit a model, or authenticate an owner. Its private RawRow and RowTrace fields enforce only this arithmetic frame contract. They are not model-source authority.

## Conditional arithmetic

The dependency is the unchanged bounded-exp kernel at algorithm commit a807d6e9107fafd0b4d7624b1b443b6469913790. Its four public controls were completed once in run46526645097/job142229319953. This consumer does not rerun them. The core's exact scope, upstream attribution and license ambiguity remain in its THEORY.md, UPSTREAM.md and NUMPY_SVML_LICENSE.txt; no upstream assembly or object is copied here.

For each retained row (q0,q1,q2,b), this source evaluates, separately and in this order:

1. c = clip(b,-700,700), z = -c.
2. e = the qualified kernel's bounded exp operation on z.
3. d = RN(1+e), p = RN(1/d).
4. t_call = RN(2*p), call = RN(1-t_call).
5. t_put = RN(2*p), put = RN(t_put-1).
6. Six scores are (+0,q0,q1,q2,call,put), with the Q words copied exactly.

RN denotes binary64 round-to-nearest, ties-to-even. This contract uses neither a reciprocal approximation nor a fused reassociation of multiply/subtract. The clip preserves both zero words; negation flips their sign. Raw Q words are finite and otherwise unrestricted, because they undergo no arithmetic. Any finite raw belief word is permitted; the explicit clip puts the exp argument within the dependency's [-700,700] domain. Exponential, denominator and reciprocal remain finite within this domain.

The current thread must be x86_64 little-endian with RN, gradual underflow (FTZ=DAZ=0), and all six exception masks enabled. Control observations bracket the frame and each row. Floating exception sticky flags, errno, vector lane execution, compiled instruction selection and actual installed NumPy dispatch are not proved by this interface. The two separately written products may be common-subexpression eliminated by a conforming compiler; their value words must still equal the declared separate RN values. No fast-math or reassociation is enabled.

## Closed binary frame

An input has the eight bytes RXF235I1, a little-endian u32 row count, then four little-endian u64 words per row. Count is 1..4096; the exact byte length is 12+32*n, at most131084. Trailing, short and oversized frames are rejected. All rows and all four words are validated before any exp or terminal arithmetic, so a late nonfinite word cannot cause an earlier row to execute.

The response has RXF235O1, row count, observed MXCSR-before and MXCSR-after (20header bytes), followed by19little-endian F64 words per row: four raw echoes; clip, negation, exp, denominator, probability, call product, call, put product, put; all six scores. The maximum response is622612bytes. u64 words travel as bytes, never JSON numbers. No output is returned unless the entire arithmetic frame succeeds. A process interruption can leave stdout or stderr prefixes; the external owner must preserve them and must not treat missing output as zero work.

## Exactly two additional public controls

The first control executes one13-row complete frame and compares every stage and six-score word. Its fixed points cover signed zeros, signed minimum subnormals, +/-1, +/-700, +/-701, +/-maximum-finite, and a small nonzero point. Public Q sentinels also preserve signed zero and test the raw-column mapping. Expected exp values are13lookups from the already sealed3843-word reference. No new reference exp is evaluated. The new downstream generator uses exact BigInt rational arithmetic and ties-to-even integer quantization for78operations; its source/protocol blobs were fixed before its single invocation. Its observed14ms wall is recorded separately and its CPU is unknown, not zero.

The second control checks five malformed frames, six late nonfinite Q/belief words, and one refused rounding mode with restoration. It reaches no exp evaluation. If both pass, the new controls perform13native exp evaluations,117source-level RN FMA operations in the dependency and78downstream arithmetic operations. These counts are successful-path source accounting, not evidence that a failed or interrupted test consumed no work. The runner retains actual waited child CPU, returned logs and failure state. These controls do not qualify a general scientific process-owner timeout path.

## Original parity remains a separate experiment

The original five-parent strict gate is0/5. The FMA graph variant retained2157states, matched H and raw4 words, and left74terminal-score discrepancies. This new arithmetic path is a candidate explanation and compatibility mode; public fixtures cannot close that original gate.

A future separately sealed study must authenticate the complete old FMA archive and its original full-state order. For each entire original graph it must first reconstruct the original NumPy2.3.5 clip/neg/exp/add/divide/terminal path with the old shape and stride, and recover the old Python/Bank full-six-score SHA exactly. Only then may it compare this new native frame. Missing states, changed baseline words or profile mismatch are diagnostic failures, not permission to change the anchor. It must use no new H/head/graph/DP or new selected points.

Original PR242 exp-only cause is a different frozen experiment with its own first-H identity and preparation uncertainty. The separate Kaggle NumPy2.1.3 seen437 submission remains UNKNOWN. Neither is retried or reclassified by these controls. Registered Runtime source57aa894dd4714b2da6d27ddfa3c6d65fa3f7b95c and its completed25-gate transaction stay unchanged; this crate is not registered or deployed.
