# Optional stronger error bound from the validated global edge count

This is a symbolic addendum to the frozen 1024-state Q32 branching DAG
proposal. It changes no source, protocol, tolerance, candidate or planned
qualification. It executes no data, reference DP, model, solver or native
call. The primary registered bound remains 32768 raw = 2^-17 physical.
The following separate theorem may be reviewed for later caller use.

## Definitions

Use exactly the frozen contract: nonnegative stored coefficients g_e/2^32
with each action sum at most one, strictly forward successors, at most one
half raw unit of rounding per stored edge, fixed nonempty legal action sets,
and the un-clipped max recurrence.

Let m_ia be the number of stored edges in action row a at state i. This counts
zero-weight and repeated-successor edges separately, as the native kernel
does. Define M_i as the sum of m_ia over ALL action rows owned by state i,
including masked rows. Define the suffix count

  T_i = sum_{k=i}^{n-1} M_k.

The contiguous ownership and final-total checks guarantee T_0=E, the exact
global header edge count, with E<=8192. This is a mathematical property of
the fully validated framing, not a guessed operation count.

Let W be the native-equivalent mathematical integer recurrence and V the
ideal real recurrence on the exact same stored inputs. Write e_i=|W_i-V_i|
in raw units.

## Theorem and proof

For every state i,

  e_i <= T_i/2.

Terminals have e_i=0. For a nonterminal, use the already proved inequality

  e_i <= max_a [m_ia/2 + sum_e (g_e/2^32) e_successor(e)].

Every successor j is greater than i. The suffix counts are nonincreasing,
so by induction e_j<=T_j/2<=T_{i+1}/2. Nonnegative row mass at most one gives

  e_i <= max_a [m_ia/2 + T_{i+1}/2]
      <= M_i/2 + T_{i+1}/2
      = T_i/2.

For the final state, an admitted nonterminal can only have empty edge rows,
so the same proof holds with T_n=0. No probabilistic independence, unique
successors, normalized row mass, or path-sampling argument is needed.

Combining with the already registered horizon bound yields

  e_i <= min(32*(n-i), T_i/2),

with exact zero for terminals. In particular,

  max_i e_i <= E/2 <= 4096 raw,
  max_i |W_i/2^32 - V_i/2^32| <= 2^-20 physical.

This is eight times tighter than the registered uniform 2^-17 bound. It is
valid because the NEW contract also validates a GLOBAL total of at most
8192 edges; it would not follow from n<=1024 and degree<=64 alone.

## Sharpness and action scope

The already proposed duplicate_edges_round_separately fixture illustrates
sharpness symbolically: two half-weight edges from a single action to a
terminal with raw value 1 each round 1/2 to zero. The ideal root value is 1,
the rounded value is 0, and E/2=1. This paragraph is arithmetic reasoning
about the public fixture definition, not a claim that it has been run.

The theorem still does not prove ideal argmax identity. The other registered
counterexample with a single coefficient word 1 produces an ideal strict
advantage smaller than one raw unit and a rounded tie. All original tie and
policy-realizability limitations remain unchanged.

For the deterministic row policy selected by W, W also satisfies its
rounded fixed-policy recurrence. The same T_i/2 bound applies to its exact
stored-law value. Therefore the gap between the stored-law optimum and that
row policy is at most T_i raw, uniformly at most 8192 raw = 2^-19 physical.
This is not evidence that a shared weight vector can realize those rows.

## Scope and publication status

This proof uses only validated source-level structure and exact arithmetic.
It is separate from finite qualification and compiler correctness.
It does not add true-law, input quantization, reward scaling, nonlinear NDU,
model-forward or cross-law realization guarantees.

No acceptance threshold or planned result field in the frozen source is
changed. If a caller adopts this bound, it must cite this additional proof
and bind the same global-edge validation contract. It must not rewrite the
original qualification receipt to claim that a stricter empirical gate was
executed.
