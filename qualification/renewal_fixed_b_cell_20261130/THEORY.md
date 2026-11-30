# Source-derived fixed-B Q147 cells

This component constructs one conditional policy cell from opaque native source graphs and their exact fixed-B envelopes. It does not solve for weights, validate a stored candidate, authenticate an external owner, or prove a global neural optimum. The graph's original host-tanh/host-exp numerical profile remains distinct from the separately studied FMA profile and from the original Python profile.

## Bound variables and source

The complete original checkpoint JSON is bound by SHA-256 to every graph. Its four rows of 49 represented binary64 words are independently hashed against each graph's complete head commitment. Only the first three rows are the Q147 variables. The fourth Belief row stays fixed, as do all hidden vectors and other model parameters. These are construction facts; a later candidate materializer must independently enforce them again.

Each input graph and envelope has a private constructor and immutable accessors. The component accepts no caller matrix, hidden vectors, scores, desired policy or proof. It verifies matching checkpoint, complete head, graph source, graph contents, public world and envelope identities. All worlds must use the same encoder/score profile. A duplicate public-world identity is rejected. It replays Boolean reachability under the envelope's canonical optimal actions using the graph's positive edges, and checks equality with the opaque envelope's support. Boolean reachability preserves arbitrarily small positive paths without multiplying their probabilities.

Only states in this canonical support contribute constraints. Realizing these decisions is sufficient to realize this particular fixed-B policy's initial value on these represented graphs. An infeasibility proof for these rows would concern this canonical cell; another optimal tie policy or support may be realizable. This stage neither constructs an infeasibility proof nor upgrades a unique-support flag to one.

## Original radius and uniform arithmetic enclosure

Write the original Q coefficients as exact reals represented by their binary64 words. The original ball is

\[
R^2=\tfrac14\sum_{a=1}^{3}\sum_{i=1}^{49}q_{0,ai}^2,
\qquad R_1=\tfrac12\sum_{a,i}|q_{0,ai}|.
\]

For every admitted final represented head, each exact coefficient displacement satisfies
\(|\Delta q_{ai}|\le R\le R_1\). The displacement means the exact real difference between the final stored binary64 word and the parent word. A solver's unrounded displacement is not automatically this quantity.

For each fixed hidden row \(h\), with \(|h_i|\le1\) and \(h_{49}=1\), define

\[
T_a=\sum_i|q_{0,ai}h_i|+R_1\sum_i|h_i|,
\quad u=2^{-53},\quad\eta=2^{-1074},\quad n=98.
\]

The original RN/gradual-underflow bound is

\[
E_a=\frac{nuT_a+n\eta}{1-nu}
=\frac{98T_a+98\,2^{-1021}}{D},\qquad D=2^{53}-98.
\]

The fixed arithmetic uses 49 separate products, 48 additions reducing them, and the final add-reduction's initial zero. Counting 98 operations is a conservative bound for that fixed tree. This proof requires finite intermediates, round-to-nearest arithmetic and gradual underflow; this constructor does not attest the floating environment. It checks the uniform finite-range premise exactly as
\(D T_a+(98T_a+98\,2^{-1021}) < D\,\mathrm{MAX}_{64}\).

The denominator is **not** a power of two: \(D=2\cdot4503599627370447\). Each full bound is therefore represented as `RationalBound { numerator: Dyadic, denominator: D }`. Only its numerator is called dyadic. There is no rounded division in the native arithmetic.

## Rows, fixed terminals and tie order

Let \(w\) be the canonical target action and \(r\) a legal rival. For a mutable Q action the anchor is the exact real dot product of its original row with \(h\). For terminal actions 0, 4 and 5, the anchor is the graph's actual fixed represented score; their error is zero. These terminal scores select the action; they are distinct from the latent law's terminal payoffs used by the envelope.

The sparse row \(A_{wr}\) contains \(+h\) in block \(w\) when it is mutable and \(-h\) in block \(r\) when it is mutable. There are no other nonzero blocks. The dense 147-word view is derived on demand from the bound graph. Let \(C=s_{0,r}-s_{0,w}\), and let \(m\) be the exact binary64 value of `1e-8` when \(w>r\), otherwise zero. The two exact rational right-hand sides are

\[
b_{\rm inner}=\frac{D(C+m)+E_{{\rm num},w}+E_{{\rm num},r}}{D},
\qquad
b_{\rm outer}=\frac{DC-E_{{\rm num},w}-E_{{\rm num},r}}{D}.
\]

The inner row is sufficient, subject to the numerical and ball premises, for the requested argmax relation. The outer row is a weak necessary relation; it deliberately closes strict ties and cannot establish realizability. The original first-index argmax requires a strict advantage for a higher-index winner, hence the positive inner margin. When both actions are fixed terminals, their relation is checked against the actual first-index fixed winner and omitted. The caller cannot turn such an impossible relation into a mutable row.

The solver-facing inner bound is rounded upward and the outer bound downward. An ordered binary64 search compares the exact products \(D x\) to the exact numerator and checks the adjacent-word bracket. It preserves negative zero for negative nonzero values whose upper enclosure is zero, positive zero for positive subnormal lower enclosures, and positive zero for an exact rational zero, matching the original Python Fraction conversion. The nearest-conversion overflow threshold \(\mathrm{MAX}_{64}+2^{970}\) is checked before directed rounding, including the one-sided finite enclosure of a value just beyond the largest finite word. A nonfinite enclosure is refused.

## Resource and authority limits

The fixed caps are 32 worlds, 20,000 total graph nodes, 100,000 sparse rows, 8,192 coefficient bits, 50 million attempted exact operations, a 16 MiB upper bound on retained numerator coefficient payloads, and a 32 MiB canonical hash stream. The coefficient-bit cap bounds retained normalized dyadics; addition/subtraction can transiently produce an 8,193-bit integer before the result is checked and rejected. It is not a bound on every underlying temporary allocation. These caps do not promise that every maximal input finishes. The retained-numerator cap excludes object/vector overhead and existing graph storage, so it is not advertised as a total-process memory cap. A shared deadline is clamped to at most 60 seconds and checked cooperatively; it is not hard preemption.

The caller retains `Work` on failure, including the attempted operation that reaches a cap. No partial cell or infeasibility certificate is returned. The cell's canonical commitment binds method source, original checkpoint/head, original ball, graph/envelope identities, support and every sparse row with both bounds. The method hash is a source-profile commitment, not an executable or owner attestation.

Qualification uses only manufactured public models. The unchanged original Python modules from `hepta-private-ci@d5ac23486df84994db2f779a95e54da0455dc0fe` are pinned byte for byte and compare support, all 147 coefficients, exact inner/outer fractions, their independently directed F64 words, and the original radius. The original full-model results and old strict 0/5 parity result are not changed by this qualification.
