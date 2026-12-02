# Existing circuit inspection and intervention surfaces

This inventory audits Runtime source `969fcf6721b1e9f0b9168dadcf2b33b38467e4d4`, the source exercised by the successful single-source release-MCP compiler qualification (#200). It describes available source contracts, with actual execution evidence called out separately. It does not assert that a disconnected live h deployment has already installed this branch.

## Interface mapping

| Interface | Agent can read or execute | Evidence and boundary |
|---|---|---|
| `rea_inspect_model`, `rea_read_model` | Named tensor directory, shapes, dtypes, verified/unknown storage extents, model metadata and exact hexadecimal tensor/file ranges for GGUF or safetensors. Full-file SHA is optional for this direct reader. | Native bounded descriptor parser. Header commitment is not whole-payload authentication and bytes are not inference results. No PyTorch pickle or arbitrary network graph decoding. |
| `rea_model_session_open/query/read` | The same directories and byte ranges from a full-SHA-bound immutable snapshot, with saved owner/current-policy checks and indexed exact tensor-name lookup. | This is authenticated retained storage identity. A source-only shared-cosine capsule exposes two U8 tensors, parent_pt and basis_npz; it does not expose the nested .pt named tensors as native session entries. |
| `weight_linear_forward` | Actual F32 linear-head output from a complete-SHA-pinned safetensors tensor or admitted private artifact. | One bounded layer with supplied input/bias, not the original encoder or automatic graph inference. |
| `weight_linear_ridge_plan` | A proximal weighted-ridge / trust-region proposal, numerical residuals and exact final-F32 feasibility. | Explicit supplied training targets and features. Checkpoint ancestry and actual task quality require subsequent source binding and evaluation. |
| `weight_bellman_plan` | Finite-DAG Q values, first-maximum decisions and tie diagnostics for a declared law. | No checkpoint discovery, true-environment authentication or general NDU optimum. |
| `weight_semantic_replay` | Actual native reconstruction of fixed Renewal endpoint causal states, 85 inputs, 49 hidden coordinates, network scores, legal masks and Bellman teacher Q. | A fixed endpoint profile with supplied schedule/transition law; not general First-Passage/Reset. No model edit or fresh task-value claim. |
| `weight_continuation_certificate` | Exact binary64 arithmetic for a fixed 147-coefficient continuation-ordering witness. | Its standalone form accepts pinned checkpoint and supplied hidden/target bytes; source provenance and hidden execution are not established by hashes alone. |
| `weight_semantic_certificate` | Native replay joined directly to the continuation checker, forbidding caller-supplied hidden states, Q, masks and targets. | Stronger fixed-profile execution binding; no witness search, source-world authentication, model edit or future adoption. |
| `smallhcsn_compile` through session weight | Actual parent/raw-key binding, supervised 40-coordinate sender proposal, and a source-bound `semantic_map`. | Static roles and structural eligibility are available today; they are not measured causal influence or a profit estimate. |
| Fixed SmallHCSN / late-quote / AVText roundtrip profiles | Parent/candidate/restored comparisons and graph/reset/function capsules for their explicitly bounded programs. | The experiments intervene on named fixed programs and preserve inverse ownership. Their scoped results do not decompile arbitrary networks or prove Call/Put, Belief, learned Q or market value generally. |
| New shared-cosine prepare / compile / status / read | Fixed source/head commitments, tied-cosine function, exact represented radius, one-gradient/sixteen-JVP compiler evidence, DEV choice and actual candidate bytes. | #200 independently observed the real configured native worker and read back the exact frozen seed-137 candidate. No general tensor-to-consumer graph, full encoder, fresh quality or activation is provided. |
| `weight_profiles/open/call/status/read/close` | Existing administrator-profile experiment protocol, including typed inspect/probe/intervene/analyze/patch/seal/query verbs and durable result references. | `weight.rs::worker_start` launches a pinned **Python provider**. The optional native client is a Rust transport. Enabled provider semantics must be inspected and executed under their own profile; these verbs alone are not proof of a general native circuit engine. |

The implementations are in [server.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/969fcf6721b1e9f0b9168dadcf2b33b38467e4d4/src/mcp/server.rs), [model parser](https://github.com/TrillionniumFoundation/hepta-runtime/blob/969fcf6721b1e9f0b9168dadcf2b33b38467e4d4/src/mcp/rea_model_parser.rs), [model sessions](https://github.com/TrillionniumFoundation/hepta-runtime/blob/969fcf6721b1e9f0b9168dadcf2b33b38467e4d4/src/mcp/rea_model_session.rs), [worker coordinator](https://github.com/TrillionniumFoundation/hepta-runtime/blob/969fcf6721b1e9f0b9168dadcf2b33b38467e4d4/src/mcp/weight.rs) and [worker configuration](https://github.com/TrillionniumFoundation/hepta-runtime/blob/969fcf6721b1e9f0b9168dadcf2b33b38467e4d4/src/mcp/weight_config.rs).

## Existing SmallHCSN semantic map

[weight_smallhcsn/semantic.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/969fcf6721b1e9f0b9168dadcf2b33b38467e4d4/src/mcp/weight_smallhcsn/semantic.rs) already binds twelve actual tensor facts to fixed roles:

- input_drive weight/bias: sender drive and cost preactivation, the only editable forty-coordinate scope;
- input_mark weight/bias: signed-mark state, with no completed-score path through the fixed boundary-only messages and receiver-only readout;
- recurrent weight and captured mask: 192 stored coordinates, the program-selected columns, and actual-mask active/inert index sets;
- raw_cost, raw_boundary, fixed_boundary and reset_absolute: QVI cost, branch inactivity, boundary centering and absolute reset roles;
- readout weight/bias: two fixed raw head outputs.

It records four receiver groups with five named features each: analytic continuation value, first-passage risk, signed event rate, event rate and normalized margin. It specifies six ticks, QVI refreshes at ticks 0/2/4, prior-boundary-minus-fixed-boundary messages, the sender drive's downstream effects and the exact head_1-minus-head_0 / tie decision rule.

The map explicitly marks Call/Put semantic verification, Belief verification, learned Continuation-Q verification and an NDU controller as false. It also marks structural mask classification as **no causal intervention executed**. The compile route already returns this map beside its source-bound proposal; a new IR should preserve and extend it.

## Exact remaining structural gap

The agent has tensor storage facts, several fixed semantic programs, native replay for one Renewal profile, and bounded intervention evidence. It lacks one typed, enumerable circuit representation joining all of those layers: authenticated parameter/alias nodes, both consumers of a tied weight, normalization and state/reset edges, source-law and input-state dependencies, the exact readout/objective units, plus interventions bound to the same parent/data/graph and their measured effects.

For shared cosine, this means exposing the existing known graph `X → XW`, `T → TW`, both row normalizers, the tied cosine score, class order and task loss, while retaining the parent/basis/implementation commitments. It does not require decoding unknown .pt pickle. For SmallHCSN, it means extending the existing role/mask map and tick traces rather than inventing another tensor catalogue. For Renewal Q147, it means extending the actual native semantic replay and exact witness join, with source-law provenance kept separate from arithmetic correctness.

Structural reachability, measured intervention effect, actual quality and authority to publish remain different fields. An unused parameter can be identified structurally without claiming a successful causal repair; a correct byte edit cannot establish fresh value; a caller-supplied semantic name cannot create model-write authority.
