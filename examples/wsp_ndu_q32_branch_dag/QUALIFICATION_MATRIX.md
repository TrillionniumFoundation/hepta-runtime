# Fixed finite qualification matrix (not executed)

Only the final 1024-state proposal is planned. The earlier 512-state draft
was never compiled, evaluated or qualified. No previous path, affine-margin
or checkpoint qualification is repeated.

## Accepted native cases: 33

All input literals and structural generators are frozen in cases.py.
There is no RNG, search, conditional addition of cases or private input.

| Cases | Count | Purpose |
|---|---:|---|
| terminal_zero, terminal_positive_limit, terminal_negative_limit | 3 | Exact terminals and raw reward endpoints |
| nonterminal_no_edges, all_negative_actions | 2 | Empty continuation and no artificial zero-valued action |
| first_row_zero_tie, first_row_negative_tie | 2 | Preserve first legal supplied action on exact integer tie |
| masked_first_larger, masked_middle_tie | 2 | Mask excludes high scores without reordering remaining rows |
| two_successor_branch, substochastic_branch | 2 | Branch sums and row mass below one |
| zero_weight_edge, unit_positive_limit, unit_negative_limit | 3 | Stored coefficients zero and one, both value signs |
| last_state_nonterminal, shared_successor_multistage | 2 | Edge-free last action and shared successor DAG |
| duplicate_edges_round_separately | 1 | Two half-products of raw 1 produce 0, not merged-product 1 |
| half_positive_even_down, half_positive_odd_up | 2 | Positive nearest-even ties |
| half_negative_even_up, half_negative_odd_down | 2 | Negative nearest-even ties |
| below_half_positive, above_half_positive | 2 | Positive half-threshold neighbors |
| below_half_negative, above_half_negative | 2 | Negative half-threshold neighbors |
| integer_and_ideal_argmax_differ | 1 | Integer first-tie action 0 versus unique ideal action 1 |
| sixty_four_positive_terms, sixty_four_signed_cancellation | 2 | Maximum per-action degree and cancellation |
| sixteen_actions_first_legal_tie | 1 | Maximum per-state action count, masked first eight rows |
| terminal_between_nonterminals | 1 | Terminals need not be at the end of the state table |
| depth1024_positive_unit, depth1024_negative_unit | 2 | Exact maximum positive/negative path magnitudes |
| all_global_extents_maximum | 1 | n=1024, A=4096, E=8192 and both exact maximum buffer extents |

The first 30 cases are small graphs. The last three are explicitly bounded
structural-limit fixtures, not additional model-scale experiments. The final
maximum fixture has 256 nonterminal states with 16 actions each, two stored
half-weight edges per action to state 1023, and 768 terminal states.

Each case performs exactly two independent reference DP evaluations:
one using mathematical nearest-even products, one using exact rational
stored-coefficient products. Each native output word and first-index choice
must equal the rounded Fraction oracle. Every native value is compared to
the ideal stored-input value with the exact error bound. The ideal action
disagreement case must remain a disagreement. It is not an implementation
failure and does not authorize a change to tie semantics.

## Rejected native cases: 43

The malformed cases alter a fixed 3-state, 3-action, 4-edge packet. Its
state table begins at byte 48, action table at 144, and edge table at 240.

| Category | Count | Fixed rejection coverage |
|---|---:|---|
| Framing, magic, counts, reserved | 11 | Empty/short/truncated/extra input; wrong magic; n=0/1025, A=4097, E=8193; both reserved words |
| State metadata | 9 | Invalid final flag; gap/overlap in action ownership; 17 actions; terminal with action; terminal rewards outside both bounds; nonterminal reserved word; nonterminal with zero actions |
| Action metadata and masks | 4 | Invalid mask; no legal action; final reward above bound; masked reward below bound |
| Edge ownership | 4 | First gap, later overlap, 65 edges, action extent beyond global total |
| Successors and coefficients | 7 | Self/back/outside successor; invalid masked successor; weight above one/negative word; row sum above one |
| Unassigned global rows | 2 | Extra action tail and extra edge tail with otherwise consistent packet extent |
| Output/foreign extents | 6 | Exact output one short/one long/zero; foreign input and output beyond registered limit; output beyond kernel limit but below foreign limit |

Every rejection must return its predeclared status. The entire allocated
output sentinel and the entire input allocation must be unchanged. The
last-row and masked-row cases test validation before any output writes.
Foreign over-extent cases use real allocated padding, never fabricated
out-of-allocation pointers.

## Allocated alias cases: 2

The same valid 304-byte packet supplies input and output pointers at offsets
0 and 8, with a 72-byte output extent. Both ranges lie in one real allocation.
The fixed wrapper must return ABI_ALIAS=4<<32 before Core and preserve the
entire allocation. There is one packed output, so no separate output/output
alias case exists. Null/address-wrap guards are source-reviewed properties
of the frozen wrapper; this new matrix does not execute arbitrary-pointer
tests.

## Host refusals before native-image loading: 10

Empty states; 1025 states; mutable state tuple substitute; boolean terminal
flag; boolean terminal reward; float coefficient; mutable action list;
mutable edge list; backward edge; nonterminal without actions.

Each must raise ValueError or TypeError in encode_graph. Native image loading
must not yet have occurred. These are separate from the 78 native calls.

## Exact planned budget and evidence

- 33 valid + 43 invalid + 2 alias = at most 78 native call intents.
- Exactly 66 reference-DP intents on a completed run.
- Exactly 10 host refusals on a completed run.
- One fresh qualification attempt; no retry, extra cases or adaptive threshold.
- Zero compiler calls, old qualification calls, checkpoints, models, LPs,
  gradients, parameter edits or held-out data evaluations.
- One CPU, 256 MiB address space, 30-second CPU/cooperative acceptance budget,
  separate 60-second external operator wall budget.

CALL_LEDGER.jsonl and REFERENCE_LEDGER.jsonl fsync each intent before the
corresponding operation and separately record returns. Native wrapper
attempted/returned counters distinguish a returned native call followed by
a host assertion failure from a non-returning call. An incomplete ledger
provides an upper bound, not proof of zero execution. FAILURE.json retains
all observed counts when ordinary exception handling is available.

TRANSCRIPTS.jsonl stores exact synthetic input/output bytes; RESULT.json
binds all completed receipts and records ideal action disagreements.
COMPLETE.json binds RESULT.json only after all fixed counts, exact equality,
error gates and the cooperative acceptance deadline pass. A RESULT without
the matching COMPLETE is not a completed qualification.

A successful finite matrix supports this exact source/image/ABI on these
inputs. It does not prove compiler soundness, every DAG instance, true-law
accuracy, ideal policy identity or checkpoint efficacy.
