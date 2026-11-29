# Fixed-B Q147 integration contract — source review and test draft

Status: design contract only. No Runtime behavior, model, permission, numerical
tolerance or frozen experiment is changed. The new conditional Python builder
is source-reviewed at private-ci commit
7c8f252ccd90a8ef1b561cbd27331713eabf1d8c. It has not been compiled into
Runtime or executed on model data by this interface review.

## Existing interfaces do not establish the new claim

The reviewed Runtime source is 272b9915cd3dc70125ea74d5f07e2ac1b8ea9cd4.
`weight_semantic/lib.rs` reconstructs the fixed endpoint task, hidden features and
scores from a supplied JSON checkpoint, public schedule and at most 128 causal
traces. Its `Engine::q` terminal values use the **analytic endpoint posterior**.
The network's own terminal scores instead use the learned, fixed Belief logit.

The checkpoint is F64 with architecture 85→48→4. The first three output rows and
biases are Q147, corresponding to WAIT/READ/REPAIR (action IDs 1/2/3); the fourth
row and bias are protected B49. For hidden vector `h` including final bias 1,
the six action scores are
`[0, C_WAIT·h, C_READ·h, C_REPAIR·h, 1−2B, 2B−1]`.
They are not the shared-cosine F32 matrix or its 1/5 radius profile.

`weight_semantic_certificate` joins locally reconstructed selected rows to its
exact checker, but does not authenticate external provenance. Its selected
caller traces and analytic teacher are neither a complete self-generated DAG
nor the new fixed-B upper-envelope policy. Reuse of decoder/hidden/score code
requires a distinct fixed-B graph/value construction; the old certificate
cannot simply be renamed. State deduplication must also preserve every value
used by the encoder, including path-dependent charges; an analytic teacher's
value cache is not automatically an identity for network states.

## Required one-way handoffs

| Private typed stage | Required origin and invariant |
|---|---|
| Owned source | Current owner/policy, immutable model, transition-law/target contract and complete cohort identities; whole bytes and source versions bound before parsing. Ownership is separate from empirical calibration. |
| Native states and scores | Reconstruct hidden features and strict six-action scores from that source; preserve encoder and B49 bits. Caller H, scores, legal masks and replacement law are not authority. |
| Complete legal DAG | Generate every legal successor needed by the declared finite task, including due observations/failures, with the original probability/normalization rules. Do not substitute selected traces or one sampled path. |
| Fixed-B envelope and support | Derive the admissible terminal winner from the original B49 scores; compute the exact declared upper-envelope policy and its positive-probability reachable closure. Zero-probability edges use exact stored sign, not a pruning tolerance. |
| Halfspaces | Generate rows and binding tuples (node,winner,rival) internally. Bind source, graph, hidden, terminal-score, policy, support, matrix and RHS identities. The constructor is not public deserialization of caller A/b. |
| Numerical proposal | Run the frozen native minimum-norm solver once within its original budget. Its output is only a numerical proposal and a retained work ledger. |
| Serialized candidate gate | Reopen actual F64 parameters, preserve B49/encoder, check the original exact radius, execute strict argmax on the full required support, and independently certify actual policy/value on the bound DAG. Failed/unknown checks cannot grant publication or adoption. |

A future MCP request should identify only an owned source/cohort and a fixed
registered method/version. Candidate arrays, matrices, source paths, executables,
owner identities, hidden features and authority flags must not be caller inputs.

The reviewed low-level Python function is
`build_cell(graph, hidden, terminal_scores, desired, parent_q, work, budget)`.
It validates the graph and constructs conditional halfspaces; it does not
authenticate those arguments. The future Runtime adapter must supply them from
the typed stages above. Share one fresh work ledger across a parent's graphs so
the 200,000-row cap cannot reset for each graph.

## Numerical adapter boundary

The qualified old core at 8d0c11e662c6460aa48d67ce295de36dbf245858 exposes
`solve(A_row_major, b, dimension, fresh_Work, budget_callback)` for
`min 0.5||δ||² subject to Aδ≥b`. Limits are 147 dimensions and 200,000 rows.
It has no coefficient-ball constraint. Numerical feasibility tolerance 1e−10 and
relative gap tolerance 1e−9 remain unchanged; independent serialization and
radius checks are still mandatory.

The new builder's inner system is a sufficient robust ordering condition;
its outward-rounded outer system is necessary under its declared F64 arithmetic
assumptions. Lower-index tie competitors need the correct strict inequality.
The builder's 1e−8 inner margin is a declared strengthening, not a necessary
condition for all implementations of an upper-envelope policy.

Before calling the old solver, classify fixed-versus-fixed constant comparisons
exactly and remove proved tautologies. Its zero-row and empty-system refusals
are numerical API limits, not policy impossibility. An empty admitted system
can propose δ=0, followed by the same actual candidate gates.

The proof variable must be the exact real difference between final serialized
F64 candidate and parent words, not the solver's unrounded vector. The original
ball is `Σδ_Q² ≤ ΣC_Q²/4`; it must not be enlarged by including protected B49.

A failed inner solve, rank refusal, scan cap, large numerical norm or small KKT
residual proves no impossibility. A valid outer-system exclusion needs a separate
exact certificate. For example, nonnegative λ with
`λᵀb>0` and `(λᵀb)²>R²||Aᵀλ||²` excludes its closed outer system in the ball
only after exact arithmetic and the necessary-system derivation are validated.

Finally, excluding **one fixed tie-broken upper-envelope policy** does not exclude
the upper-envelope value when a different equally optimal policy may be
representable. Such a stronger conclusion needs a uniqueness argument or
coverage of all optimal-policy alternatives.

## Qualification and claims

The paired TEST_DRAFT.json specifies unexecuted analytical, ownership and
full-candidate controls. Initial tests use public synthetic cases and no model
checkpoint. A later real-source run needs a separately frozen source/selection
and budget; neither the old five-parent qualification nor failed fresh
confirmation may be replayed or overwritten implicitly.

This contract grants no production authority, external-source authenticity,
fresh-data improvement, hardware-arithmetic proof, first-passage/reset semantics,
or global NDU optimum beyond its explicitly defined finite task.
