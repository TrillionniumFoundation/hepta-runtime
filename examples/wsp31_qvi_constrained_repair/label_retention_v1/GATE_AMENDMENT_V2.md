# Gate amendment and implementation decisions

This supersedes only the stated gate/proposal decisions in the earlier static v1 proposal; that original file remains retained.

Root approved primary acceptance as all original v1 gates plus fit and development mean CE/Brier nonincrease. R per-row Brier nonincrease is a separate secondary gate on the identical candidate. Report old_gates_pass, primary_pass and strict_new_gates_pass. A secondary failure neither triggers a new candidate nor retroactively invalidates primary acceptance.

QP reachability needs an exact original fixed-tau witness from the unchanged 90-coordinate LP point. The returned signed t has a separate exact audit. If t has a floating residual but the unchanged delta passes every original tau/R/box inequality, that exact witness is sufficient; no parameter correction or epsilon is performed.

The encoded candidate must pass exact first-argmax retention before its actual full-forward gate. Zero margins against smaller-index rivals cause rejection, without claiming the entire closed domain is impossible.

All private baselines remain SHA-bound WSP31 artifacts. No new baseline forward, target selection, test data or production write is introduced. Primary and secondary gates use epsilon zero. Parent interpolation and HIA selection remain disabled.

Finite synthetic qualification is separately declared: 2 tiny LP + 2 tiny QP calls, no actual model/checkpoint/dataset. A passed synthetic qualification is not a successful scientific edit.
