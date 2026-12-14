# WSP27 independent read-only numerical-interface review

## Scope and decision

Reviewed bridge.py, run_incumbent.py and freeze_protocol.py against the already inspected official SciPy 1.17.0 wrapper and its pinned HiGHS 1.8.0 source, commit 222cce79a2bca866dbfbcd91b55da11336ae88f4.

No blocking numerical-interface defect was found in the reviewed source identities. This is a source review, not an independent repetition of qualification, a real-model execution, a solver run, or a global-optimality certificate. The reviewer ran zero LP/MILP calls and zero model forwards.

## Findings

1. **Same backend and options.** backend_identity binds the installed scipy.optimize._highspy._core binary bytes, version, git hash and six numerical defaults. The frozen source binds Python 3.12, NumPy 2.3.5, SciPy 1.17.0 and the qualification identity. warm_solve permits only the five original WSP25 option mappings: time_limit=120, mip_rel_gap=0, mip_max_nodes=100000, presolve="on", log_to_console=False. It echoes them and the unchanged numerical defaults after passing options. The retained absolute MIP gap remains 1e-6. A different cloud wheel must fail this identity gate rather than silently substitute a backend.

2. **Complete variable assignment.** construct assigns every original variable exactly once: 147 actual serialized Q differences, one shared-law action onehot per state, and each law's exact policy values. It rejects missing, duplicate, out-of-range or illegal assignments and nonfinite rounded coordinates. Rational semantic values and their float64 representation are distinguished and hashed.

3. **Original numerical model and independent residual audit.** The CSC dimensions, index width, values, objective, bounds, integrality, minimization sense and zero offset are copied from the original prepare result. After passModel the engine's own HighsLp is read back and compared with the original represented model, including exact array bytes. The preflight separately computes float activities and Fraction activities of stored float64 matrix coefficients and coordinates, covering all rows, variable bounds and integer coordinates. Both must satisfy the declared 1e-8 input gate.

4. **Exactness terminology is correct.** A positive residual no greater than 1e-8 is not strict exact primal feasibility. The report exposes strict_exact_encoded_primal_feasible separately from within_declared_warmstart_tolerance, and the semantic policy/value certificates remain separate. This distinction must be retained in publication. The former is exact arithmetic over stored numerical coefficients, not an assertion that the MILP represents every operation of the neural runtime in rational arithmetic.

5. **Actual parameter reconstruction.** The candidate's exact new-minus-parent serialized values are used before rounding to the initial float64 increment. Re-serializing that rounded increment must reproduce the same complete incumbent canonical SHA. This prevents accepting a numerically nearby start whose delta would install different parameters. The original Q support, fixed Belief row, exact cap and existing affine-margin proof are checked separately from the model's complete-forward gate.

6. **Full setSolution semantics.** HighsSolution.col_value receives the complete vector. The code checks the setter status and reads back the stored columns before run. It correctly does not call this a feasibility certificate. After run it requires non-error call status, an allowed completion/time-limit status, valid info, feasible primal solution status, valid solution values, full shape and finite coordinates before exposing a candidate. Thus a feasible incumbent at time limit is usable, while mere API acceptance is insufficient. The restricted allowed model statuses are conservative; an unhandled status does not cause an unverified candidate to be accepted.

7. **One scientific backend invocation.** The actual source has one solver.run() in warm_solve, called only after all preflight gates pass. BACKEND_PRE_RUN is create-only and records the immediately preceding event. Progress records the attempt before run, and the exception path records stage and attempt count. There is no retry, repair, second solve, new objective constraint or repeated cold control in this runner. The 120-second setting is the HiGHS numerical time limit, not a hard proof about total preprocessing/postprocessing wall time.

8. **Result fields and signs.** bridge preserves raw minimized_objective and numerical_mip_dual_bound, and labels mip_gap as a ratio. These names are correct for the unchanged negative-utility minimization model. If an upper bound in utility units is later presented, it must be the negative of the minimization dual bound; the runner does not currently mislabel the raw value as utility. Actual acceptance uses exact recomputed known-law values, independently of the solver objective or gap.

9. **Two different retention comparisons are explicit.** The inherited validator retains all states relative to mother checkpoint A. The added postsearch gate requires only the mean of the four world/law roots not to fall below the input oldguard policy. Per-world/law oldguard root changes and, when selected actions match complete-forward actions, exact per-state counts are reported. The code does not falsely claim that every state or every root improves relative to oldguard.

10. **Frozen scope and failure records.** Source, original matrix, original feature and graph hashes, two worlds, two laws and 1004 states are bound. Actual and selected action agreement is required before associating selected-policy state values with executed actions. Private vectors/checkpoints are placed outside the public source repository; reports carry hashes/scalars. Exceptions create FAILURE.json with progress and no-retry/no-repair flags. Existing input checkpoint bytes are rechecked after the run.

## Limits

This review does not establish that the real initial vector passes the preflight, that an incumbent will improve, that a cloud wheel matches the frozen binary, or that a model generalizes beyond the exposed old1004 states. Numerical HiGHS bounds and the residual tolerance do not replace the existing exact policy-retention gates, and cannot be promoted to a formal global-optimality proof.

## Primary interface references

- https://github.com/scipy/scipy/blob/v1.17.0/scipy/optimize/_highspy/_highs_wrapper.py
- https://api.github.com/repos/scipy/scipy/contents/subprojects/highs?ref=v1.17.0
- https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/highs_bindings.cpp
- https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/lp_data/Highs.cpp
- https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/mip/HighsMipSolver.cpp
- https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/mip/HighsMipSolverData.cpp

The separate evidence/interface directory contains the complete official-source interface audit and runtime introspection. No production artifacts were changed.
