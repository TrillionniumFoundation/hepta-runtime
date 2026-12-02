# Native complete fixed-B source graph

This adds a pure Rust source-generating API under
`hepta_runtime::mcp::weight_semantic::complete_graph`. It constructs every
decision state reachable by a positive represented transition under any legal
WAIT/READ/REPAIR action of the fixed six-boundary endpoint task. Its only inputs
are bounded checkpoint JSON and public-law JSON bytes with byte commitments.
It accepts no causal trace, cached hidden vector, score array, Bellman target,
policy, graph, halfspace matrix or candidate parameter.

The result is an opaque, Serialize-only `CompleteGraph` with read-only access
to its nodes, identity and work. The constructor validates the same fixed
85→48→4 model and supplied law as the existing native decoder. Future source
admission must still acquire these exact bytes from an authorized retained
session. Hash agreement is not external provenance: every result explicitly
sets external authentication, hardware/NumPy parity, quality, optimality,
model-write authority and production adoption to false.

## State and transition contract

The original Python GEN builder already keys canonical full states. This native
constructor aligns with that full-state requirement; it is not a newly found
GEN-state defect. The enumeration uses deterministic breadth-first order. A state key includes
all original fields: tick, budget, pending source/due ticks, broken flag, last
symbol and reliability, the full observation history and each reliability
word, elapsed-time bits, charge bits, terminal and submitted fields. It never
uses the older teacher cache's coarser `Key`. Two fees that differ by one
binary64 bit remain two network states even when their latent posterior agrees.

For each legal continuation, the constructor derives all failure/success
outcomes from the checkpoint transition/emission law and public schedule.
Negative/nonfinite probabilities and normalization errors above 2e-11 refuse
the complete request. It retains every strictly positive represented edge;
zero represented probabilities are counted and omitted. The original Python
graph may retain zero-edge states and has a different order; future parity must
map complete state words, never equate row indices. Each successor is
one boundary later, and each edge records its actual represented charge
increment. This completeness claim concerns the admitted binary64 program,
not real-valued transition probabilities that might underflow.

STOP, PUT and CALL are terminal actions 0, 4 and 5. The unchanged fourth
network row B49 selects the lowest-index maximum among their **actual network
scores**. Their payoffs come from integrating the supplied latent law at the
deadline. A confident but wrong Belief can therefore select a terminal action
with negative law payoff. No analytic-terminal teacher action is substituted.
The existing `teacher_posterior` helper supplies only law integration;
`Engine::q`, `value` and teacher representatives are never called.

## Readout arithmetic and evidence boundaries

H49 is generated from the native mass/bank encoder, 85 separate products with
the fixed NumPy v2.3.5 eight-lane pairwise sum, then bias, host `tanh`, and an
appended unit bias. This closes the known left-fold85 difference in the first
source revision without changing the older trace replay's expression order.
The four head rows use 49 separate products and the fixed eight-lane contiguous
pairwise reduction used by NumPy v2.3.5, followed by the existing clipped
sigmoid. The add-reduction starts at +0, including all-negative-zero products.
There is no BLAS, FMA call, Python process or caller-selected expression.

Primary reduction sources:
- [NumPy v2.3.5 pairwise sum](https://github.com/numpy/numpy/blob/v2.3.5/numpy/_core/src/umath/loops_utils.h.src)
- [NumPy v2.3.5 add-reduction accumulator](https://github.com/numpy/numpy/blob/v2.3.5/numpy/_core/src/umath/loops_arithm_fp.dispatch.c.src)

This explicit head order improves auditability; it does not establish real
checkpoint encoder/score parity, RN/gradual hardware state or portable libm
identity. Those remain separate gates before consuming the original frozen
Q147 cell certificates. The previous trace API's arithmetic and results remain
unchanged; this is a new named graph profile.

The identity binds original model/public bytes, full head words, generated H
and six-score bytes, and graph content. The numerical source hash covers only
`weight_semantic/lib.rs` and `complete_graph.rs`, length-delimited in that
order. It is not the complete executable, dependency lock, transport router or
permission implementation hash.

## Bounds and failure

The source limits remain 1 MiB checkpoint, 16 KiB public law and 2 MiB serialized
request. The pure graph has its own 8,192-node and 16 MiB result bound; no
existing MCP or generic artifact limit is changed. A caller's remaining
deadline is intersected with 30 seconds and checked cooperatively. Cap,
nonfinite, malformed-law or deadline failure returns no partial graph.

Successful results count every hidden/head forward, law-terminal evaluation,
positive edge, omitted zero outcome and mass-cache entry. Gradients, optimizers
and writes are zero. A failure does not return a complete scientific result;
a future server wrapper must preserve its own elapsed/CPU/work-unknown record.
It must not interpret an error as zero work or mint a fresh attempt budget.
The result's wall field is explicitly before final result encoding; qualification
records whole waited-process CPU and wall separately.

## Qualification

The dedicated path-filtered workflow uses the existing standalone trace
crate and lock; neither root Cargo file is modified. Eleven controls use only
public synthetic matrices:

- A combinatorial complete-support count: 469 states with counts
  1/3/9/27/65/131/233 by boundary, independent of the graph traversal.
- Positive-edge reachability, topology, legal action coverage and fee words.
- The concrete two-charge-word collision that the old teacher quotient merges,
  with an actual public neuron whose hidden outputs differ.
- Fixed-B terminal choice versus analytic law payoff, delayed deterministic
  failures/repairs, and the exact dyadic 49/85-product pairwise-sum words and signed-zero rule.
- Deterministic content binding, changed-head binding, malformed/forged source
  refusal, expired deadline and explicit cap failure without partial output.

Successful synthetic graph work is printed in the test log. The one deliberate
node-cap failure computes the first synthetic state's readout before refusing;
it is not reported as zero execution. All other declared refusal controls
fail at source/profile/deadline admission. There are no real checkpoint loads,
private data downloads, optimizer calls, weight changes or scientific retries.

A passed synthetic gate establishes this constructor's tested source scope.
It does not qualify real five-parent graphs, exact fixed-B Bellman proofs,
Q147 compilation, authenticated owner handoff or an MCP route. Those are the
next typed consumers; caller-provided A/b remains outside the authority chain.
