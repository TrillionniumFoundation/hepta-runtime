# Independent arithmetic proof for the branching Q32 DAG

Status: preparation only. No compiler, kernel, checkpoint, solver, reference
case or synthetic DAG has been executed for this proposal. This is a new
branching proof; the old clipped single-path bound is not reused as a DAG proof.
The earlier 512-state draft is preserved as unexecuted history. This final
proposal admits 1024 states, 4096 actions and 8192 edges.

## 1. Precisely which problem is being evaluated

Let S=2^32 and R=2^30. There are n states, 1<=n<=1024, in a supplied topological
order. A state is terminal, with raw signed reward t_i satisfying |t_i|<=R,
or it has at least one legal action. At most 16 action rows belong to a state;
at most 4096 action rows exist in the whole packet. All rows, including masked
rows, have valid metadata and bounded rewards. There are at most 8192 edges
globally and at most 64 edges per action.

Each edge has a successor j>i, and an integer coefficient g_e in [0,S].
For each action, sum_e g_e <= S, including masked actions. The exact reference
coefficient is the rational number p_e=g_e/S. This is a fixed stored
substochastic or discounted problem. No row is silently renormalized.
Repeated successors and zero coefficients are permitted; each stored edge is
a separate product/rounding operation. Merging repeated successors changes
the integer computation and is not performed.

For raw values, the ideal real-number recurrence is

  V_i = t_i                                      (terminal),
  Q_ia = r_ia + sum_e p_e V_successor(e),
  V_i = max_{a legal at i} Q_ia                   (nonterminal).

The legal sets, rewards and coefficients are fixed during the call. The
recurrence has no clipping, nonlinear driver, state-dependent law switching,
or model inference. An empty edge list has continuation zero. Missing
substochastic mass contributes zero continuation, not an inferred terminal
payout. Physical utility equals raw value divided by S; |r|<=R therefore
means at most 1/4 physical unit per terminal or instant. Mapping a larger
real-model reward needs a separately frozen positive scaling/quantization
contract; the larger state cap alone does not integrate an existing model.

Define a separate mathematical integer recurrence W by replacing each edge
product with RN_even(g_e W_j/S), using exact integer addition followed by
the same max. Terminals are exact integers. Ties select the first legal
flattened action row in that state's supplied order. W is defined without
machine overflow; Sections 3 and 4 justify its machine realization.

## 2. Ideal value bound

Backward induction gives |V_i| <= (n-i)R. A terminal has |t_i|<=R.
At a nonterminal, all children j>i satisfy |V_j| <= (n-i-1)R, and
sum_e p_e <= 1, so each action satisfies

  |r_ia + sum_e p_e V_j| <= R + (n-i-1)R.

Taking max does not change this absolute bound, including when all actions
have negative values. Consequently |V_i|<=1024*2^30=2^40<2^41.
This proof uses row mass at most one, not individual edge bounds alone.

## 3. Branching accumulated rounding error

The retained product routine computes nearest-even rounding, with absolute
error at most one half raw unit for each product. An action with m edges
therefore introduces at most m/2<=32 raw units from rounding, regardless of
sign cancellation or duplicate successors.

For each legal action,

  |Qhat_ia - Q_ia|
    <= sum_e p_e |W_j - V_j| + m_ia/2.

For two finite vectors x,y over the same nonempty legal set,
|max x - max y| <= max |x-y|. Nonnegative row mass at most one is also
nonexpansive in the sup norm. If E_i=|W_i-V_i|, terminals have E_i=0,
and every nonterminal has

  E_i <= max_a (sum_e p_e E_j + m_ia/2)
      <= 32 + max_{j>i} E_j
      <= 32(n-i).

The maximum over an empty child set is taken as zero. Thus the uniform bound
is 32768 raw units, or

  1024 * 64 * 2^-33 = 2^-17 physical utility units.

The qualification compares exact Fractions, not float displays, against the
per-state bound 32(n-i) and the uniform 32768 raw bound. Terminal error must
be exactly zero. The global edge cap may allow tighter problem-specific
bounds; no such refinement is needed or claimed here.

The integer recurrence satisfies
|W_i| <= 2^40 + 2^15 < 2^41.

## 4. Exact signed arithmetic and absence of overflow

The routines signed_less and q32_product are retained exactly at the source
AST level from wsp_ndu_q32_native/q32_path.pseudo, frozen in runtime commit
e94b8e00735fcb4f6f73b70bd9e6f954c1dbf30d. The complete previous source SHA256
is 1fe924468357a514949395b25ebb06a2cea6bc0c2fd914786227f4176a7b6041.

For completeness, write the magnitude m=|x| as hS+l, 0<=l<S.
The routine forms part=l*g, quotient=h*g+(part>>32), and the low 32-bit
remainder. For every signed i64 x and g in [0,S],

  l*g <= (S-1)S < 2^64,
  floor(m*g/S) <= m <= 2^63.

It increments the quotient exactly when the remainder exceeds S/2 or equals
S/2 with an odd quotient. The rounded magnitude cannot exceed integer m.
Unsigned subtraction from zero handles the negative endpoint and restores
the sign. This proves signed nearest-even, including negative half-ties.
The new DAG values occupy a much narrower domain than the retained product
proof. A direct un-decomposed g*x multiplication would require more than
64 bits and is not used.

To avoid a circular overflow argument, first use Section 3 for the
mathematical integer recurrence W. Then induct on the actual backwards
machine loop. Every already computed child equals W_j and has magnitude
at most M=2^40+2^15. Each rounded product has magnitude at most M.
Any sequential action partial sum, before or after any of its at most
64 terms, is bounded by

  |partial| <= 2^30 + 64*(2^40+2^15)
            = 2^46 + 2^30 + 2^21
            < 2^47 < 2^63.

Thus the machine u64 additions modulo 2^64 have exactly the two's-complement
representation of the signed mathematical sum. There is no clipping,
saturation or overflow recovery. The signed comparison routine orders these
words correctly. It initializes the winner from the first legal action,
rather than incorrectly using zero as an extra legal action.

Metadata arithmetic is also bounded before use: counts are checked before
extent calculation; first-action/first-edge indices must equal the running
validated totals before additions; per-action mass accumulation is at most
64*S=2^38 before rejection; all byte offsets are below 294960. A malicious
large raw count cannot reach unchecked offset arithmetic.

## 5. Values, actions, and policy claims are different

The output winner is the first maximizer of the rounded integer action
values. A value error bound does not prove equality with the ideal argmax.

A fixed qualification example makes this explicit. State 1 is terminal with
raw value 1. State 0 has action row 0 with reward 0 and no edges, and action
row 1 with reward 0 and coefficient g=1 to state 1. Ideal action 1 is strictly
better by 1/2^32 raw units. Its rounded continuation is zero, so both integer
scores are zero and the kernel correctly chooses row 0. Qualification must
retain this disagreement, not reject it or claim ideal policy identity.

A sufficient margin certificate is available separately. If all ideal and
rounded action scores at a state differ by at most eta, and the chosen
rounded score exceeds every rival by more than 2*eta, it is the unique ideal
maximizer. A rounded tie alone certifies nothing about an ideal tie.
The kernel does not output or verify such margins; no action-identity claim
is part of its success status.

There is nevertheless a value statement for the kernel-selected row policy
pi on this same stored DAG. W also satisfies the rounded fixed-pi recurrence,
so |W-V^pi|<=2^15 raw by the same argument. With the ideal max value V*,
0<=V*-V^pi<=2^16 raw. This is only a policy over the supplied legal rows.
It need not be realizable by one shared weight vector or by a policy that
cannot observe the law. Such feasibility belongs to the caller.

## 6. Full validation before caller-visible writes

The input is one readbuf and the output one mutbuf. Their foreign ranges must
be live, correctly sized, disjoint and stable for the synchronous call.
The pinned byte wrapper checks extents, nonempty-null ranges, address wrap,
and overlap before entering Core. Its checks do not prove allocation
provenance or prevent external concurrent mutation.

The kernel validates the entire input, including unreachable states and
masked actions, before the first put. It checks exact framing, reserved
words, all local/global counts, contiguous row ownership, reward domains,
legal-mask values and existence, forward successors, all weights, and each
row sum. The final running action/edge totals must match the header exactly.
No trailing or unassigned rows are accepted. Output length is checked
exactly before computation.

All invalid-input exits preserve every allocated output sentinel byte.
The qualification also verifies the entire read-only input allocation.
This is validation atomicity, not crash atomicity: external termination,
hardware faults, a broken compiler, or caller races may leave partial output
after successful validation. There is no deletion, retry or automatic
conversion of a partial run into success.

After validation, the descending loop's invariant is that each child j>i
already has its value and chosen row stored. All load/put byte ranges are
within the validated packet/output. Each loop has a fixed count limit.
No heap allocation is performed by the authored kernel.

## 7. True-law and input quantization error is separate

The 2^-17 bound compares the native result only with the ideal recurrence
for the exact stored words. It does not cover changing real probabilities,
normalizing rows, changing rewards/fees, topology, action masks, model
predictions, clipping, a nonlinear NDU driver or a different law.

For a separately specified real substochastic coefficient p* and reward r*,
one possible physical-unit propagation is

  error_i <= max_a [
      |r*_ia - r_ia/S|
      + sum_e (g_e/S) error_successor(e)
      + sum_e |p*_e - g_e/S| * |V*_successor(e)|
      + m_ia*2^-33 ].

Terminals have their explicit terminal-quantization error. This inequality
requires the same states, edges and legal actions and an independently
justified bound on V*. It is not evaluated by this kernel and supplies no
numerical law-error certificate by itself.

## 8. Use in finite global planning

For one fixed stored DAG and legal-action relaxation, W_i+2^15 raw is an
upper bound on the ideal relaxed max value at state i. For a fixed candidate
policy, encode exactly its legal singleton action at each nonterminal;
W_i-2^15 raw is then a conservative candidate lower bound. A max over
relaxed actions does not itself certify that the selected rows arise from
one weight edit.

Evaluate each fixed whole-trajectory law separately. Per-law optimistic
maxima can be used as upper bounds with the separately proved nonnegative
weighted or fixed-law minimum aggregation rules. They are not a
state-switching adversary or a shared feasible candidate. Values for
different input hashes or coefficient semantics cannot be compared using
this arithmetic bound alone.

The previous path core had clipping and one successor at each step.
Its (n-k)*2^-33 error theorem is neither invoked nor extended implicitly.
The new proof covers sums and max precisely under the present contract.
Compiler/ABI correctness, host allocation validity and source/image
identity remain explicit trusted assumptions. Finite qualification checks
specific synthetic instances, not all inputs or compiler soundness.
