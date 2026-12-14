# Completed ideal belief-ray enumeration

## Outcome

The single recovery operator job 1a27692d9fc-10ced-1b231 succeeded with exit 0 under publication 4083f478e12e6fcae8d1cc9bd7fa54c0060e0840. Its numerical child completed in 1.9499850999563932 seconds; launcher wall time was 2.0524730200413615 seconds. The original operator job 1a27669a440-10ced-1b062 remains historically UNKNOWN and formally retired_unobserved for future launch. No request was replayed.

The unchanged fixed-Q26 ideal B ray has 92 individual decision events, 90 distinct events, and 183 endpoints, open cells, and event points. All event ordering and endpoint identities were certified at the first frozen log precision level. All 732 fixed-law exact finite-graph DP evaluations completed, within the 1084 cap. The five frozen input files were unchanged.

The exact optimum of the equal mean of four root deltas is zero both with and without the all-state non-drop condition. This closes this particular proposed affine-ray repair direction on the already exposed snapshot. It does not show that other weight directions, models, environments, or NDU objectives are infeasible.

## Feasibility boundary and first loss

The only feasible regions are region 0 (alpha = 0) and region 1 (the open interval from 0 to event 0). Their union is [0, alpha_0). All four complete state-value vectors and both policy hashes equal the Q26 baseline throughout these two regions.

The right endpoint is excluded. The retained exact first-index tie selects the nonterminal action at event 0. Its exact symbolic value is:

alpha_0 =
(-83076749736557242056487941267521536/47457571068313072431184540369528081)
* log(98038748874447/42698739480881)
+ 69932190725589077514467501596393481/47457571068313072431184540369528081.

The certified outward bounds are:
879344837604515691676791656071177/47457571068313072431184540369528081
<= alpha_0 <=
879344837604515691676791828037641/47457571068313072431184540369528081.

The approximate value 0.01852907381919605 is display only; it is not a selected or encoded weight coefficient. At the boundary, IID state 126 changes action 5 to action 1. Under both learned and independent laws, the negative state indices are 5, 13, 41, and 126. The minimum delta is -225179981368525/36028797018963968. Both OOD groups remain unchanged. These facts were extracted from already stored delta vectors; no new DP was performed.

## Root-only diagnostics

Unconstrained maximizing regions are 0 through 27. Each of the four individual root deltas is exactly zero throughout those regions, not merely their mean. Regions 2 through 27 nevertheless fail the all-state retention condition.

The first negative root appears at region 28, event 13, approximately alpha = 0.18507585788115188. At that exact tie, global state 470 (OOD local state 11) changes action 4 to action 2. The IID root deltas remain zero; OOD learned and independent root deltas are approximately -0.004075731651193504 and -0.004173846332785188. Exact fractions and event bounds are in OUTPUT_AUDIT_RESULT.json.

The IID learned and independent roots first become strictly positive only at region 118 (event 58). Neither OOD root is positive in any region. No region has a positive four-root mean.

## Actual numerical cost and retained scope

- 5 retained arrays materialized; 98,392 affine scalar products.
- 2,008 endpoint classifications; 19,040 log-series terms.
- 92 individual and 90 unique events; 183 complete regions.
- 732 fixed-law DP passes; 367,464 state backups; 233,352 edge terms.
- Zero model forward calls, hidden audits, LP calls, gradient updates, native calls, newly encoded checkpoints, parameter installations, scale-grid points, or holdout samples.

This is ideal-real arithmetic on stored H and fixed measured Q26 continuation scores, followed by exact Fraction Bellman evaluation of frozen normalized finite point laws. Only the two retained endpoint machine policies and their values are anchored. Intermediate-alpha binary64 model equivalence was not established. No candidate was installed or chosen; the zero-gain regions provide no reason to encode one.

## Read-only evidence collection

The original public archive is 39,193 bytes, SHA256 8f03b90fac55866a52a68f0d160e7912d4182624839794c6549d427eb6fabc13, with 13 files. The full private archive is 168,898 bytes, SHA256 412a32dfed713ebcc0fad6c03fde30e41f12a8ad947e2748c917910a99054477, with 15 files. Both exact member sets, every CRC/size/SHA, and their public projection matched.

The collection-only MAC job 1a2769b1414-10ced-1b2bb used its existing SSH alias to read those two completed output archives. It recomputed 183 public means and feasibility/optimum summaries and inspected three already stored output records. It read no input checkpoint or array and performed zero new DP/model/LP/native work. It is an output audit by the producing agent, not an independent reproduction of the scientific theorem or full numerical runner.

The shared science claim was never deleted or replaced. At-most-once science across the historical original and recovery retains the stable-namespace/no-external-removal assumption. Formal future retirement and the retained claim do not prove all-host quiescence or erase historical transport uncertainty.
