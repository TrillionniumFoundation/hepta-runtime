# Static boundary review of the unchanged real GRAPH audit

This second source review covers `run_audit.py`, `graph_core.py`, `observation_contract.py`, and the protocol. It does not decode GRAPH members, execute qualification, project real states, or run the Boolean pass. No blocking semantic error was found in the reviewed logic. Actual schema acceptance, projection consistency, and the 73 outcomes remain unobserved.

## Identity and population

The entry point binds the original ZIP, four members, complete snapshot provenance, world IDs, state order, and action maps. The parser checks 459/545 states, legal actions, exact raw/normalized edge consistency, all label-pair counts, the 26/47 opposite partitions, 14/31 continuation partitions, and original first conflict. Mismatch causes execution failure, not a negative guarantee. There is no population replacement, target reselection, or test read.

The 73 conflicts are opposite signs of the two retained point-law submit-reward differences. Rational comparisons use the exact stored binary64 values. A zero gap is never called strict; it fails the original no-tie population gate. This establishes strictness in retained point graphs, not exact physical-law reward certification.

## Terminal meaning and deadline

A target exists only when both point laws strictly rank the same submit above the other. STOP is excluded. This does not require positive profit, dominance over STOP, or a particular realized hidden label. It must not be reported as guaranteed realized profit or latent-label correctness.

Both submits are legal at tick 6; continuation is only before tick 6. Each verified edge increments tick exactly once. The solver checks topology and bounds a winning witness by `6 - tick`. The 28 conflicts without continuation must be deadline states; no post-deadline observation is invented.

## Floating zero and one-sided proofs

Enlarged support U includes every structural observation tag. Only public failure probability exactly 0 or 1 removes the corresponding impossible class, and removed branches must have retained raw probability zero. A floating zero for a decoded symbol never removes it from U.

Shared support I includes children with strictly positive exact retained normalized probability under both fixed laws; I is contained in U. YES requires a common strict terminal or an action whose every U child is YES. NO requires no common terminal and, for every legal continuation, an I child already NO. Otherwise the result is UNRESOLVED_SUPPORT. When U equals I throughout, the finite DAG induction is complete for this target.

NO does not switch law between steps. Every edge on its recursively chosen bad path is positive under each fixed law separately, so the finite path has positive probability under both. Non-common submission or STOP already fails this target. This proof is about retained normalized point supports. It neither promotes numerical positivity to universal physical support nor numerical zero to structural impossibility.

## One observable policy

Projection uses the admissible public schedule, current flags, pending request, fees/time, and retained successful history. It excludes law identity and packet metadata, invents no physical-reset or barrier event, and checks current-at-due timing, completion-time reliability, original fee operation order, and decoder REPAIR transitions.

Equal projected views must have equal tick, both label signs, terminal target, continuation actions, enlarged child keys, and shared-positive child keys. Different probabilities with the same supports do not affect this Boolean objective. A mismatch yields UNRESOLVED_PROJECTION_QUOTIENT, not a false YES/NO. A consistent quotient and one chosen action per winning key supply one common observable policy over all winning states; no action is secretly selected by law.

This is the retained schema's history/current-state interface, not a claim to have all real-world telemetry. A conditional result from a retained state does not prove that state has positive occupancy from a deployment root.

## Failure semantics and scope

No original model/value solver is imported. Qualification and graph work begin after source/runtime/disk/create-only output checks. Errors preserve partial files and write failure results when finalization succeeds. OS termination, missing receipts, exhausted output space, or incomplete manifests remain incomplete evidence. No retry is encoded.

`AUDIT_COMPLETE` means observations and certificates were written, not that all 45 continuation cases won. Use actual status counts and per-row certificates. The 73 instantaneous contradictions remain unchanged even when future observations permit common submission. Guarantee failure does not imply no Bayes/NDU value of continued observation. Expected return, regret, mixed-law CVaR, and head realizability need separate analyses.

## Bindings and review counters

Protocol: `b032e44b1fc56878328cb861d94226951cce7118df63cc379d5ae3095ae7c2af`.

Sources: `graph_core.py` `51b43b76ec4dc6f85783d213b58895a3052d8396184e0af0785d31fb6162b06a`; `observation_contract.py` `5d9a4cbd96c53b3f8754d404a27b79eae0ba78f32c1cc4fe88d8885d16e5cef4`; `qualify_edge_cases.py` `9352af987ba780536a7d3396dce6f2c36c6b50dfe50bb7eed4563b88cc2e69d1`; `run_audit.py` `77e72bfdd526f57038309dbd94f06c11239fdb1295b6d36cb116a6b5e4bfe79a`.

New qualification runs 0; real GRAPH decodes/projections/Boolean passes 0; model/oracle/solver/value-DP calls 0; changes to frozen scientific sources 0.
