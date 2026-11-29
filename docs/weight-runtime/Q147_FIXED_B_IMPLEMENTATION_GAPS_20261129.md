# Fixed-B Q147 Runtime integration: existing code and remaining interfaces

Status: source review and interface inventory only. No Runtime behavior, model,
candidate, frozen protocol or permission changes. All new handoffs below remain
unimplemented. The unpublished native-builder scratch draft is not counted as
an implemented or qualified component.

This inventory uses Runtime `272b9915cd3dc70125ea74d5f07e2ac1b8ea9cd4`,
the qualified numerical core at `8d0c11e662c6460aa48d67ce295de36dbf245858`,
and the conditional Python policy-cell core at private-ci
`7c8f252ccd90a8ef1b561cbd27331713eabf1d8c`. Exact file digests are in
`qualification/renewal_q147_interface_20261129/TEST_DRAFT.json`.

## Required chain and current implementation

| Stage | Existing code that can be reused | Missing interface or proof; completion condition |
|---|---|---|
| Owned source and task identity | The Runtime session/compiler/artifact routes already demonstrate retained snapshot ownership, current policy checks, semantic attempt identities and fenced effects. `weight_semantic::ReplayParams` binds the bytes of caller-supplied checkpoint/public JSON. | A **new fixed Renewal profile** must construct a private owned-source value that binds the original model, complete cohort, transition law, target contract and method version. Caller hashes and supplied traces remain conditional data. The shared-cosine capsule and full-PT profile are not a Renewal source grant. |
| Decode model and law | `weight_semantic/lib.rs::Engine::new` validates the 85→48→4 checkpoint, transition tables, decoder law, dimensions and finite bounds. `Public`, `State`, `legal`, `due_request` and `successor` express the existing endpoint task. | Expose narrowly scoped internal components from the owned source, preserving their original numerical order and validation. Do not accept arbitrary pickle, another task law or caller source paths through this route. |
| Reconstruct hidden features and strict scores | `Engine::score` computes native public features, mass/bank, tanh48, Q rows and learned-B terminal scores, and records H words/digest for selected traces. | A pure state-to-H/scores stage is needed for **every node of the bound full DAG**, without deriving the target from `Engine::q`. Bind H and all six actual score words. Numeric-mode/source identity and cross-host parity have separate gates; a parent sample does not prove a uniform arithmetic property. |
| Build the complete legal DAG | The existing transition/observation helpers and `collect_teacher_representatives` traverse teacher states with finite budgets. | Generate and bind all legal nodes, edges, stored probabilities, costs, terminal payoffs and a deterministic topological order for the declared finite task. The teacher `Key` omits encoder-visible state such as cumulative charges. Reuse requires preserving every network-relevant field or proving a valid quotient; a teacher cache or 128 supplied traces is not the full network-state graph. |
| Fixed-B terminal choice | Native network scores already distinguish learned `B` from `analytic_endpoint_belief`. | Compute the lowest-index legal winner among **actual frozen scores** for actions 0/4/5 at every node. This defines the available terminal action; its payoff still comes from the bound task law. Never substitute the learned score for the terminal payoff or financial utility. |
| Exact upper envelope and policy | Existing `Engine::q/value` uses the analytic endpoint posterior. The Python fixed-B work has separately frozen upper-envelope action arrays. | A distinct native exact backward value/policy constructor or verifier must establish the Bellman upper envelope using the fixed terminal choice and original graph payoffs, costs and probabilities. Authenticate its chosen policy and tie convention; the old analytic teacher and a caller-provided UB array do not establish this claim. |
| Positive support | Python `policy_cell.py::positive_support` is implemented and its mathematical controls are qualified separately. | Derive a private support value from the internally authenticated policy and graph. Follow every strictly positive stored edge; never threshold an occupancy product that can underflow. Bind node IDs and order. Support of one fixed optimal policy does not enumerate every equally optimal policy. |
| Inner/outer halfspaces | Python `build_cell` at the pinned commit constructs conditional ±H rows, exact anchor/error expressions and directed F64 RHS. Its arguments carry no source authority. | The native builder and typed handoff are **not yet implemented or executed** here. Construct A/b internally from the prior stages, with the original tie rules, original sphere and one parent-scoped work/row budget. The new optional-flush enclosure is only a separately reviewed extension; it is not silently substituted into the sealed RN/gradual experiment. |
| Numerical minimum-norm proposal | Rust `renewal_q147_active_20261129::solve` is implemented. The old GEN constraint family was qualified on five original parents in #202. It returns a point and retained work counters. | Adapt the newly generated cell to the unchanged solver. Exactly classify constant rows and handle an empty admitted system with δ=0 and no solve. A numeric result, rank refusal or cap is neither serialized-head feasibility nor mathematical infeasibility. The old five-parent result does not qualify these new cell inputs. |
| Serialized Q147 candidate and actual argmax | Existing replay code contains native F64 hidden/readout logic. Generic effect fences and fixed-format trial/inverse patterns exist elsewhere in Runtime. | Add a fixed Renewal candidate serializer/readback that changes only the first three output rows/biases, protects B49/encoder/law, checks the exact final-word difference radius, and executes the original strict argmax on the full required support. Do not reuse the F32 shared-cosine 1/5 sphere or its specific PT container writer. |
| Exact value and exclusion certificates | Existing exact certificate arithmetic and selected-trace composite checks provide reusable arithmetic techniques. They do not certify this new family. | Bind an independent exact DAG policy/value check to the **actual reread candidate actions**. Attainment needs the declared initial UB value for each bound graph. A negative reachability claim needs an exact witness for the validated outer system; excluding one selected policy is not exclusion of all optimal-policy alternatives. |
| Trial recovery and adoption | Runtime already has owner/fence/cancellation handling and fixed-profile byte/inverse qualification. | A Renewal-specific mutation profile, durable inverse and source/function restoration checks need their own implementation and qualification. A fixed-DAG proof alone grants no production adoption or fresh-data quality. Unknown or failed checks must not promote or refresh the attempt budget. |

## Typed boundaries to preserve

Suggested private stages are `OwnedRenewalSource`, `CompleteRenewalGraph`,
`BoundHiddenScores`, `FixedBEnvelope`, `PositiveSupport`,
`DerivedPolicyCell`, `NumericalProposal` and
`VerifiedSerializedCandidate`. These are proposed types, not existing APIs.
Only the immediately preceding authenticated stage may construct the next;
caller A/b/H, scores, masks, UB policies, executable paths and authority flags
must not construct them.

The scientific outcome remains finer grained than one success Boolean:

- A well-formed conditional input is not an authenticated source.
- A numeric proposal is not an admitted final F64 edit.
- Strict support-action agreement is not a proof about a different task graph.
- A fixed-law upper-envelope proof is not fresh predictive or financial benefit.
- A numerical refusal or failed inner margin is not an impossibility result.

No new model, hidden/head forward, graph compilation, optimizer or solver was run
to produce this inventory. Existing first-protocol and fresh-confirmation
results remain unchanged.
