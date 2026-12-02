# Native proposal from an opaque Fixed-B cell

This isolated crate connects the qualified source-to-cell builder to the existing
Rust active-set projection and the final stored-word checker. It accepts only an
opaque `FixedBCell` built from same-parent `CompleteGraph` / `ExactEnvelope`
objects. Callers cannot supply H, actions, a matrix, a right-hand side, a radius,
a warm start, multipliers or a claimed certificate.

## Algorithm and meaning

For the internally ordered rows A and the already derived upward binary64
enclosures b of the exact inner bounds, form the fixed numerical proposal RHS

```
guard_i = 16 * 1e-10 * (1 + abs(b_i))
numerical_b_i = next_up(b_i + guard_i)
```

Reject any nonfinite result. The extra slack is only a numerical proposal
heuristic. It does not change the original cell or the final admission test.
Solve once for the minimum-norm point of A delta >= numerical_b using the
unchanged PR201 active-set solver. Its original 1e-10 feasibility tolerance,
1e-9 scaled gap test, rank/dependence checks and finite operation limits remain.
No numerical KKT status is an exact feasibility or infeasibility certificate.

Add the returned numerical delta to the original Q147 in binary64, preserving
all unchanged words (including negative zero) and all original B49 words.
Immediately check the actual final 196 little-endian words using
`verify_stored`: all finite, exact represented difference, original exact
half-parent-norm ball, every original rational inner row, and the actual
pairwise49 argmax on the canonical positive support. The original denominator
D = 2^53 - 98 remains a non-dyadic denominator; no rounded quotient replaces it.
Only this successful final chain can construct `GeneratedCandidate`.

An empty internally derived row set emits the original 196 words without
calling a QP solver and still invokes the stored-word gate. A refusal, a deadline,
an oversized input, a failed active set, an outside-ball result or a failed final
argmax returns no candidate certificate. In particular, the minimum of the
stricter numerical problem being outside the ball does not prove the original
cell infeasible. There is no retry, line search, post-hoc choice or label fit.

## Reuse and source boundary

This branch carries forward the three published PR201 source files byte-for-byte
at their original paths; the earlier Fixed-B branch did not contain that separate
research branch. The new crate directly includes the unchanged
`qualification/renewal_q147_active_20261129/src/solver.rs` and `dependency.rs`
by path. Their whole source hashes are authenticated in the protocol. A small
compatibility module reproduces the original Work, constants, Limits, dot and
norm bodies verbatim, and supplies their original crate-level names. The old
solver crate manifest and its source are unchanged. This avoids its unrelated
sha2 patch-version constraint conflicting with the source-cell crate.

Three small read-only accessor groups expose the existing private cell's source
identities, already directed inner word and original 196 head words. They grant
no new construction, deserialization or mutation privilege. The resulting cell
program hash changes because its source closure includes these accessors; no
historical identity is reused or relabeled.

The proposal source digest covers the adapter, compatibility module, two reused
solver files and its Cargo manifest. It is not an ELF digest or a complete
execution-closure authentication. The producer cell and the final checker have
their own bound algorithm and source identities.

## Cost and hard limits

One fresh `ProposalWork` permits one attempt, at most one numerical solve.
Rows are capped at 16,384. The matrix plus both RHS arrays are capped at 24 MiB
before dense allocation; no reference to this limit means total process memory.
The existing solver additionally caps scans at 512, pivots and SVDs at 2,048,
active rows at 147, exact dependence support at 16 and exact rational size at
4,096 bits. The stored checker retains its own independent arithmetic, retained
numerator and transcript limits.

A shared cooperative deadline is at most 60 seconds, including assembly,
numerical generation, serialization and exact/observed checking. Checks cannot
preempt an in-progress SVD or one dense scan. A future execution owner must
supply actual CPU/wall limits and retain all waited work. This library starts no
processes, performs no I/O and supplies no owner. Attempt counters and the reused
solver trace survive failures. Serialized failed words remain available only as
a private evidence prefix, explicitly without an accepted-candidate certificate.

There are four new public controls, no replay of the old solver's controls or
the old Python Fraction qualification: guard/resources, final word serialization,
one actual source/graph/cell/solver/checker accepted candidate, and one actual
source/graph/cell whose successful numerical solve fails the exact original
ball. The last two use different fixed public manufactured heads and each
charges its graph, encoder, original head, envelope and numerical work. These
are not original checkpoints or a private-model quality result.

## Still outside this component

- It does not authenticate a session/credential or the original gzip source.
- It does not attest RN/gradual hardware or original NumPy bitwise parity.
- It does not emit a Runtime `VerifiedPlan`, modify a checkpoint, or activate an
  existing transaction.
- It does not prove a globally minimum edit, search all tied optimal policies,
  prove global Q147/NDU optimality, or certify fresh task/model quality.
- All source-owner, executable, model-write and production-adoption flags remain
  false. The existing mandatory byte compensation and independent adoption gate
  remain separate interfaces.
