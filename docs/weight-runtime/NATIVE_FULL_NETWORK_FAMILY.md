# Native full-network charge244 family

This isolated extension preserves the qualified fixed-hidden family unchanged.
The new operations inspect_neuron_charge244 and transact_neuron_charge244 admit
the complete original HeptaNeuron JSON and expose exactly two F64 views:
network.w1[:,3] (48 words) and all four readout rows (196 words).
All other JSON values, types, structure and metadata are protected semantically,
including signed zero and exact integer metadata. Rejection returns the entire
original source byte sequence, regardless of candidate serialization.

Both session parent and candidate must satisfy independent exact anchor budgets:
4 * head_distance_squared <= sum(anchor_Q147_squared), and
structure_distance_squared <= sum(anchor_charge_column_squared).
Both costs and their sum are reported. The structural change is not free and is
not hidden inside the readout ball. The anchor is supplied by the authorized
owner; a digest establishes identity, not independent authorization.

The gate binds complete X85 rows and ordered state IDs to both full parent and
anchor identities, protected semantics, graph, numerical profile and row count.
It computes parent and candidate hidden states natively using the previously
qualified dot85 order and table/FMA tanh. It uses the established native readout,
compatible sigmoid, first-index legal action selection, and exact dyadic DAG.
No external H, candidate policy or reference logits enter this computation.
The original parent policy stored in the graph must agree with native recomputation.

A strict initial-state gain and every negative state are reported separately.
The caller may require all supplied states to be nondecreasing. A root gain is
never an all-state safety certificate. Complete per-state values are committed
with explicit domain tags and length framing.

Setting the charge column to canonical positive zero proves a conditional
network invariance to feature X3 for fixed other admitted finite features under
this arithmetic profile. It does not establish that wealth, risk, or arbitrary
NDU state may discard a cost. Feature construction, physical-table semantics,
and independent holdout provenance remain external requirements.

This new family is not covered by the earlier fixed-hidden qualification. New
source, controls, actual original-GEN verification, and actual controller
qualification must be recorded separately. No live model is activated.
