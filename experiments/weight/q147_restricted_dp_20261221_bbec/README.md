# Q147 restricted DP and aligned targets

Completed diagnostic on the already exposed `old33_08_train_07` world; this is not a fit or a new holdout evaluation. The accompanying design describes a later 177-world comparison, not a completed result.

For both stored laws the root full-vs-restricted gap is exactly zero, while the restricted-vs-parent gap is exactly `1/144115188075855872 = 2^-57`. There are 33 states with a positive Q147 gap and 286 with zero gap. All 196 deadline states have zero Q147 gap, but 14 have a positive loss from the fixed terminal ordering. Shared optimal action sets are nonempty in all 319 states; this does not establish realizability by one shared Q147 parameter vector.

The diagnostic performed four max-DP passes (1,276 state updates). The independent verifier reconstructed ten fixed-policy value functions from raw law data, checked 3,828 policy-difference rows and twelve root occupancy identities. The separate design review re-aggregated ninety saved numerical relationships. No new Actor/head forward, gradient step, weight candidate, or new test world was used.

The private Library archive contains every input pinned by the unchanged protocol, original sources, cached full Actor outputs and checkpoints, exact rational output rows, and all verification results. This public directory keeps sources, protocol, aggregate results, and the complete design/review; it does not embed the private model/data inputs.

Reproduce from the private archive after extracting it into a clean directory:

```bash
python3 diagnostic/diagnose.py --protocol diagnostic/PROTOCOL_FROZEN.json --out diagnostic/replay_new
python3 diagnostic/verify.py --protocol diagnostic/PROTOCOL_FROZEN.json --run diagnostic/replay_new
```

The output directory must be new. Do not overwrite `run_v1`. The verifier writes its own output into the supplied run directory. Hashes in the archive manifest identify all original bytes; reconstruction does not rely on the recorded historical absolute `copied_from` paths.

The mathematical design distinguishes the family fit centre from the legacy R4/box centre, limits all-state improvement claims to the stated domain, preserves both laws and full path costs, and separates fixed-state oracle upper bounds from actual shared-weight attainability. The original 177 worlds are all exposed; seventeen audit worlds also support historical guards.
