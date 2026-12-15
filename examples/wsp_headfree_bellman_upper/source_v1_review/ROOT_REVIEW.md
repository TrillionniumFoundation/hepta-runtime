# Root review before the first head-free Bellman64 execution

Status: source reviewed and bound; no scientific execution yet.

Root read all nine Python modules and the theorem/protocol. Source directory contains exactly 16 sealed files plus SOURCE_SEAL.json; nine AST parses passed without importing source modules. Static preparation took 0.15193598499899963 seconds and performed zero DP, forward, solver, native or weight operations.

The experiment preserves the exact normalized stored-word graph, original edge fees, all legal actions and all 15,066 states. It plans exactly 64 reverse Bellman recurrences, 30,132 state updates and a separately counted nonrecursive substitution of all 113,374 legal-action inequalities. Original A Bellman equations, occupancy flow, terminal mass, actual cached action hashes and the fixed-label reference are checked. Full oracle values and action witnesses are private proof data.

The oracle permits a separate full-state known-law policy for each world/law. Its mean is therefore an upper relaxation for a common Q policy in this fixed finite objective, not a realized weight candidate or a common-head optimum. The actual-weight lower reference is only original A, conditional on A being admissible; the unrealized fixed-label witness cannot raise it. Mean/CVaR, real-market, unknown-law and generic NDU objectives are not equated.

Cloud priority was considered before dispatch. The completed Colab probe established metadata and released its lease; formal private-input staging and the actual dispatcher binding are still being integrated. This first scientific request selects the already frozen local CPython 3.12.16 profile. There is no scientific fallback or retry after launch or unknown status.

Binding SHA: 277c47538d9ecdd71945b5c3bfa915789e58fb7ae2f15a8142abed09977f8484. Runtime manifest SHA: f08e67ea95ba3ab67bba972557a017df6658cffa385f97220a8be9706cd5e448. The one owner will pin the request, Python ELF and timeout executable, use GNU timeout TERM at 115 seconds and KILL five seconds later, retain raw streams and actual child exit, and create the fixed output only once. Scientific acceptance is at most 80 seconds, inner finalization alarm 90 seconds, hard outer deadline 120 seconds, one CPU and 1 GiB.

Static review is not an actual result or a reproduction of a paper. The implementation is Python Fraction, not HIA.
