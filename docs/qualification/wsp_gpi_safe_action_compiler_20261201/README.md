# Bound-model GPI safe-action compiler

This change connects `compile_neuron_charge244_gpi` to the existing private
`weight_program_execute` worker and durable owner. Its terminal status is
`COMPLETED_CERTIFICATE`; it has no Final checkpoint artifact and accepts no edit.

The input contains three complete models, bound X85 rows and a complete admitted
finite DAG. Baseline and component have the same trunk and the original anchor's
B49 words, including signed zero. Both models must pass the original anchor's
separate head196 and charge48 budgets. Caller-supplied H, scores, values and
teacher actions are not inputs. The operation supports at most 512 states.

The native kernel computes one shared H, two readouts and two exact policy value
vectors. For `g(s)=max(V_baseline(s),V_component(s))`, it computes every legal
`Q_g(s,a)` with the stored nonnegative edge coefficients and stored fees. Each
state has a witness action from the policy attaining `g(s)`. Component wins an
exact value tie; this is distinct from the native first-legal-index score rule.
Reverse topological induction proves that any policy choosing only actions with
`Q_g(s,a)>=g(s)` has values at least `g` at every state. No probability
renormalization or empirical epsilon is introduced.

With B fixed, the action cover contains all legal Q actions and exactly the
native winner among legal actions 0, 4 and 5. STOP is not added separately. The
certificate intersects the sufficient actions with this cover and reports common
H-byte and common-legal-mask intersections. An empty intersection excludes only
this sufficient shared-score family. It does not exclude all policies whose
eventual values exceed `g`, or a family with edited Belief or representation.

Nonempty safe sets and an abstract witness do not prove shared Q147 realizability.
A numerical proposal still needs the original-anchor stored-word budget, native
score/tie evaluation, complete exact value checks and the transaction rollback
gate. An infeasible robust sufficient linear cell does not by itself exclude the
full floating-point teacher cell. Necessary outer certificates or complete union
coverage are separate operations.

The controller verifies bounded arrays, model/profile/evidence digests, complete
H bytes, terminal tie semantics, group coverage, work counts and authority flags.
It does not repeat graph DP or certify the origin of the supplied X85/physical
graph. Mathematical values come from the bound native kernel. Named source
bindings are not an attestation of the entire execution environment.

## Qualification status at source preparation

The standalone exact kernel passed both feature configurations, including eight
new GPI tests. The complete-model adapter passed 55 tests in each configuration,
including eight model-admission/adapter tests. These configurations overlap.
The separate retained 455-state adapter attempt passed. A transport timeout
initially left its acknowledgement unknown; complete original receipts were
subsequently read without launching another attempt. The native call computed
455 hidden rows, 910 readout rows and two exact policy value vectors. The reader
checked all 1,734 legal action values and 1,365 state value equalities against
the retained source-bound records. It also compared the previously validated
candidate's saved values to the native floor without forwarding that candidate
again. Whole owner-plus-children CPU was 0.401084 seconds and observed wall time
was 0.6826681139937136 seconds. This is adapter qualification, not a new quality
experiment. New Runtime gates and authenticated delivery qualification remain
required; the preceding fixed-B diagnostic's qualification is not reused as
evidence for this new source.

Four new controller groups cover certificate-only results, scope/tie/budget
corruption, complete hidden/profile bindings and durable replay without a Final
artifact. Their fixtures are manufactured reports, not models or new worlds.

No private models, graph rows, credentials or host paths are included here. No
fresh quality, market-return, deployment or production-activation claim follows.
