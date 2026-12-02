# One represented alpha across the rivals of one state

This extension consumes three numerical score envelopes built internally from
one complete H49 and three complete pairs of endpoint rows. Actions 1, 2 and 3
are mutable; actions 0, 4 and 5 use three fixed finite binary64 scores. The legal
mask and the fixed scores are explicit inputs, with no model/source authority.
The scalar envelope premises, including the one-round interpolation, literal
49-product reduction, RN-even and gradual underflow, remain conditional.

Write the actual score bound as

    |S_a(t) - (A_a + B_a t)| <= E_a,  E_a >= 0.

Fixed scores have B=E=0. Under the lowest-action-index argmax convention, an
actual winner a must satisfy S_a-S_j>0 against every legal j<a and S_a-S_j>=0
against every legal j>a. But

    S_a-S_j <= (A_a-A_j) + (B_a-B_j)t + E_a+E_j.

Consequently the expression on the right must satisfy that same strict or weak
inequality. Intersect these necessary half-domains with the original inclusive
represented binary64 domain. If the intersection is empty, the action cannot
win under the stated premises. A nonempty result does not establish actual
attainability: rounding errors were relaxed independently and may be correlated.

Only the necessary affine expression is monotone. The actual rounded score may
have cancellation-induced reversals. No actual-score monotonicity assumption
is used by this algorithm.

## Exact finite-word search

The domain is the nonnegative binary64 word order from +0 through 1 inclusive.
Negative zero is normalized to the same numerical +0 domain key. Input score
and weight words, including signed zeros, remain bound in the source digest.
Serialized domains use eight-byte little-endian hex strings, never u64 JSON
numbers that can lose precision in a JavaScript consumer.

For a necessary comparison, let c=A_a-A_j+E_a+E_j and d=B_a-B_j. Both are dyadic
because every public coefficient is derived from finite binary64 words by exact
dyadic operations. No rational division is performed. A positive d gives a
valid suffix of word keys; a negative d gives a valid prefix. Exact evaluation
of c+d*t at decoded keys finds the first or last valid represented value by
binary search. The returned boundary and the adjacent excluded key are checked
again exactly. If d=0, c determines the complete or empty domain, including the
strict-zero distinction. Intersecting successive contiguous key ranges gives
the exact necessary represented domain, even when a nonempty real interval
such as (0, minimum_subnormal) contains no represented value.

The strict/weak endpoint test is part of every predicate. It is not a tolerance
and is never replaced with a rounded c/d boundary. The generic mathematical
lemma allows rational coefficients; the native public API only accepts the
dyadic coefficients it derives itself. General Fraction(1,3) or Fraction(2,5)
test bands cannot masquerade as finite-word input provenance.

## Types, identity and resource scope

`StateEnvelopes::build` builds the three existing opaque `Envelope` objects from
the same supplied H49. It authenticates neither H nor a checkpoint, legal mask,
fixed-B terminal scores, source graph, runtime floating environment or owner.
Its digest binds H49, all three parent and endpoint rows, all three fixed score
words and all six mask bits in fixed order. The algorithm hash names four source
bodies, with Cargo, dependencies, toolchain and ELF identity explicitly outside
that hash scope.

`candidate_window` returns an opaque `CandidateWindow` only after the complete
numerical result and bounded evidence encoding succeed. No deserializer can
construct it. A null window is a conditional numerical exclusion. `Err` means
incomplete or refused arithmetic and must never be interpreted as an empty
domain. Caller-owned Work survives failure; attempted/completed counters alone
are not evidence. A nonempty certificate is only necessary, and all source,
pruning and mutation authority flags remain false.

Each query has at most five legal rival comparisons. Each nonconstant comparison
uses at most 63 exact-key bisection steps, plus bounded endpoint/readback checks.
All six candidate queries therefore have at most 30 rival comparisons and 1890
bisection steps. The existing common Work caps retained coefficients at 8192
bits, attempted exact operations at one million and cooperative work at at most
30 seconds. The domain and arity caps are fixed; joint JSON evidence is limited
to 64 KiB. These are bounded algorithm checks, not hard process termination or
a total allocator-memory proof. Existing Dyadic additions can transiently form
an 8193-bit sum before the retained-coefficient check refuses it.

The existing 16 KiB scalar-evidence cap and all generic Runtime/MCP limits remain
unchanged. No root Cargo manifest, production route, graph source authority or
old qualified branch is changed by this isolated branch.

## Consumer boundary

A future authenticated graph adapter may intersect this candidate mask with its
previous qualified mask. Ordered DP monotonicity requires the same complete
nonnegative transition graph, ordered arithmetic and legal actions. An unchanged
complete mask can reuse the corresponding authenticated prior value array.
Those operations are not implemented or qualified by this numerical component.
No common alpha is yet enforced across different states. This is not a global
147-coordinate optimum, a new candidate or a quality/adoption certificate.

## New qualification scope

Four new native controls are prepared separately from the earlier seven scalar
controls. The independent Python reference is generated from five complete
public H49/parent/endpoint/fixed-terminal fixtures through the frozen original
Python envelope builder and common-alpha predicate. Its 15 envelope builds and
46 queries are separately charged; no checkpoint, original hidden cache, neural
forward, policy DP or original-model candidate is read or computed. Test-only
exact dyadic bands exercise tie boundaries, no-F64 real intervals and 264
adversarial manufactured score/error choices. They do not authenticate an
actual source or runtime numerical profile.
