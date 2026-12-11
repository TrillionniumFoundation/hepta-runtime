# Protected real Laya shared-readout repair

## Question

The previous three unconstrained direct edits violated the original two-state protected raw-logit tolerance 1e-6. Can that constraint be enforced **during** the solve, rather than merely rejecting unprotected solutions afterward? Compare a constrained analytic edit with matched gradient and prior/shift controls. This is separate from the unchanged 20-arm historical-day protocol. No target-day input, price label or reward determines the candidates. Previously inspected market dates remain exposed. No production model or order is changed.

## Fixed inputs

Use `native_solver_fixtures/manifest.json`, 394 October training rows × 7 options × 64 projected features X, residual b, basis V, parent A and B. Use the exact original last two protected panels P (14 × 768) from `h.f64`, SHA-256 `c2e3011c6d4af9ad7daf257efb77f5502ff291aa2fdebf8c1723c689bfb7132d`. Their hidden words match `nov480.npz` rows 0 and 279; exclude these two rows from that panel's performance calculation. Retain the other historical panel of 290 rows. These historical panels were already inspected by the predecessor study, so they are diagnostics, not new untouched data. If full protected input rows can be recovered, compare actual complete forwards separately from the frozen-H affine check.

## Predeclared solve and controls

The effective update is delta = V N beta, where N is an orthonormal basis of the nullspace of P V (relative rank cutoff 1e-12). Here P V has rank 14, so N has 50 columns. Minimize 0.5 ||X N beta - b||^2 under ||beta||<=r. The declared radii are exactly 0.002, 0.42, 4.2. Only `model.scorer.3.A` can change, by `A_new=F32(A+delta/B)`; keep B, other factors, header, base, hidden graph and shared bias fixed. Compare five methods at all three budgets:

1. `direct`: analytic eigen-coordinate trust-region solve on the reduced design.
2. `GD600`: 600 projected steps with step size 1/largest_eigenvalue on exactly the same quadratic and reduced support.
3. `Adam600`: 600 projected steps with the predecessor's fixed moments, learning-rate and epsilon on that same quadratic and support.
4. `prior`: analytic target with only October class frequencies and no per-row label term.
5. `shift`: analytic target with original October labels circularly shifted by 137 rows, preserving class frequency.

Try continuous radii `r * [1, 1-2^-24, 1-2^-20, 1-2^-16, 1-2^-12]` in the declared order. Use the first candidate with both the effective radius and protected affine raw-logit tolerance, after F32 storage, verified in exact rational arithmetic using the original F32 hidden and adapter words. An attempt never increases the declared radius or protection tolerance. Preserve all failures; if none passes, retain the last artifact as rejected, not as an accepted model. Do not use test loss to choose a shrink factor, editing method, budget or checkpoint. No further F32 coordinate correction is part of this protocol.

The first protection check concerns a mathematical affine readout on the **archived** fixed hidden states. It is not a production full-forward guarantee. If a current-environment full forward is run, independently apply the same raw-logit tolerance to current actual forward output, keeping any failed check. Report numerical differences, whether the candidate changes protected argmax and whether unrelated bytes remain unchanged. Do not silently substitute tolerances for the original 1e-6 guard.

## Evaluation

Record continuous and stored effective norms, protection drift and pass/fail, active coefficient count, training quadratic, and train-only KKT diagnostics. For all 15 fixed candidates, including rejected candidates as clearly labeled diagnostics, report NLL, Brier, correct count, argmax changes against parent, and the constant-option component of logit-effect energy on the two old diagnostic panels. Reconstruct 290-row hidden features using the same archived frozen scorer arithmetic, recording its numerical error. On the 478-row subset use the saved exact hidden and logits. Include unedited and constant October-frequency baselines. Distinguish cached-affine diagnostics from separately observed CPU kernel forwards. A numerical pass permits research evaluation only, not selection, promotion or proof of positive utility.
