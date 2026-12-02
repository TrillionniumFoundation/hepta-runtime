# Work-counter scope for source f015d37

This clarifies the already executed source; it does not change or rerun the compiler.

- `exact_operations` counts admitted operation attempts, including conversions and comparisons. An operation that later refuses an integer/exponent condition remains an attempted operation.
- `dp_nodes` counts admitted node visits; `dp_nodes_completed` separately counts finished visits. The attempted/completed phase counters have the corresponding distinction.
- `scalar_scores` is admitted immediately before the scalar addition. The public test collector separately reports full waited-process CPU and elapsed time.
- `carry_products` admits a batch of48 before computing its products. `carry_additions` currently records47 after the first40 lane additions and immediately before the last7 tree additions. On successful return the47 are completed. If a deadline refusal occurs at that accounting check, the first40 may have executed without entering the failed Work prefix. A failed Work prefix is therefore not a complete arithmetic total or a universal upper bound. Unobserved arithmetic remains UNKNOWN; the actual whole-process CPU/wall receipt is the cost evidence.
- A successful test suite includes intentional bounded refusals. The per-control vectors preserve their observed prefixes. The first failed7/8 suite did not print the failed control's final Work vector; its aggregate arithmetic sum is a known prefix only. Its five source graphs and whole waited-child CPU/wall were recorded.

The current green suite reports1904 synthetic hidden/head forwards,4390 admitted policy-DP node visits and35612 counted exact-operation attempts. Including the earlier failed numerical suite, the two runs performed3808 synthetic hidden/head forwards. These are public manufactured-model computations, not original checkpoint runs. Build/lint costs are separate. No arithmetic-count convention substitutes for the complete process cost or turns a refusal into a certified optimum.
