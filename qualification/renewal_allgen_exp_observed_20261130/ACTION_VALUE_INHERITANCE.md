# What the complete score identity does, and does not, transfer

## Observed result

The new isolated native executable returned exactly the original sealed X85, z48, H49, four logits and six scores for every one of the 72,374 supplied states in all 160 original GEN graphs, across parents 11, 23, 37, 53 and 71. This is an executed complete readout result, with complete native responses retained. The 4x49 head and full state-word identities are bound for every graph. No graph constructor, masked action selector, floating Bellman calculation or exact envelope was executed in this observation.

## Deterministic policy implication

For a fixed legal mask m and finite score vector s, define a(s,m) to be the smallest legal index attaining the largest score. Exact equality s_native=s_reference implies a(s_native,m)=a(s_reference,m), including ties and signed zeros. The original Python `value_graph.evaluate` applies masked NumPy argmax. The original native `complete_graph.rs::first_maximum` traverses increasing legal indices and changes the incumbent only on strict greater-than. Their tie contracts therefore agree. The same argument applies to the restricted terminal set [0,4,5]. This is a source-based implication, not a newly measured action run.

The original Rust `legal(public,state)` and frozen Python `joint_task.legal` have the same finite control logic: terminal states reject all actions; the read action requires tick<6, budget>0, unbroken state, no pending request, and tick+read_delay[tick]<=6. The supplied-state validator bounds tick and the checkpoint/public admission bounds the schedule, so integer overflow is not involved. The new executable retains that original core unchanged. However, its response does not emit a legal mask and does not run the original complete graph constructor. A whole-constructor claim still needs the original graph/mask/edge evidence or a separate complete constructor receipt.

## Value implication on a fixed graph

If graph identities, legal masks, edge probabilities, fees, terminal payoffs and initial node are fixed, identical actions give identical mathematical values and occupancies. For a finite DAG this follows by reverse induction: terminal values are identical; each nonterminal value is the same weighted sum of already identical successor values minus identical fees. Forward induction gives identical occupancy. An exact dyadic/rational implementation of those same data has identical exact values. Reapplying the *same* deterministic Python `value_graph.evaluate` to the same score words and graph would also perform the same floating operations in the same order. No new measured utility, occupied-state count or value hash is claimed here.

Score identity does not, by itself, prove that another native graph constructor produced those same edges or that another floating DP uses identical summation order. It also does not prove that an exact-envelope artifact exists, that old missing artifacts have been recovered, or that any edited policy improves utility. No parent weights changed in this work.

## Original PR215 acceptance checks, individually

The original `qualification/renewal_native_parity_20261129/native_parity_compare.py` is stricter than a score comparison:

| Original acceptance component | Consequence of this new result |
|---|---|
| H49 and six network scores on each matched represented state | Executed, exact equality on every supplied original GEN state, including states outside positive closure. |
| Native generated state set equals original positive closure; no missing/extra states; equal initial state | Supplied state identity/order was checked. Native *generation* and positive closure were not executed, so this distinct constructor check is not discharged. |
| Legal masks | Source control logic agrees on the admitted domain. No new native mask-output receipt was produced. |
| Policy action and fixed terminal action | Logical equality under the same mask and verified smallest-index tie rule; not a new native action execution. |
| Positive edges, their multiplicities, target full-state words, probability words and fee words | Not implied by network scores; prior verified graph evidence or new constructor qualification is required. |
| Teacher terminal payoff words | Not network Belief scores. The endpoint-law payoff computation remains a separate check. |
| Exact current-policy values and exact initial gap | Logically transfer only after identical actions **and** the same exact graph/payoff data are established; no new envelope computation was run. |
| Exact fixed-B upper values, optimal-action masks, canonical optimal action, support/union and uniqueness | Depend on the exact graph, endpoint payoffs and fixed-terminal choice. Same network scores preserve terminal choice under the same mask, but do not independently establish the other data or recover their receipts. |
| Envelope identity bound to generated graph content SHA | Requires the actual graph/envelope artifacts. A new readout receipt cannot substitute for this binding. |
| Production source, runtime adapter and owner qualification | Independent engineering work; the new source is an isolated qualification package and has not been deployed. |

Thus the actual numerical obstruction in the complete readout has been removed for the original five-parent GEN corpus. The original all-fields native graph/envelope acceptance must not be labeled replayed or universally passed from this readout result alone. Old PR220 remains unreplayed because its original hard-bound historical dump is missing. The earliest interrupted attempt remains UNKNOWN.

## Exact reviewed sources

- Runtime commit `88a0db1ebc737f697e36f9a7f25bcbc24a380503`, `src/mcp/weight_semantic/complete_graph.rs`, SHA256 `fe2d386714c1b67ac63807bad4e4350ab9bd35291a3f6098a589f985e992aa1d`.
- Same commit, `qualification/renewal_native_parity_20261129/native_parity_compare.py`, SHA256 `67d9a927977601bc8980148f28e9b88c7f281f7903736287b4aded60fa44d5fa`.
- Original frozen private study protocol SHA256 `adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10`; `vendor/value_graph.py::evaluate` and `semantic/joint_task.py::legal` are among its verified source closure.
- New executable source `c53c79c0e5b94b92cd51857bd7a7bdc2d456430a`; exact core bytes unchanged from the prior traced native source; complete derivation in `delivery/qualification/renewal_allgen_exp_f64_20261130/SOURCE_DERIVATION.json`.

Downloaded primary source files are retained under `action_value_source_audit/`. This review executed no graph, action or DP work.
