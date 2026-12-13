# Matched readout benchmark

This driver compares the [frozen-activation generator](../wsp17_generate) with projected gradient descent (PGD) on the same 768-coordinate problem. Build its HIA objects first. With the same Rust 1.95 toolchain and offline dependency cache, run from this directory on Linux x86-64 GNU.

```sh
python3 -B ../wsp17_generate/compile.py "$HEPTA_SRC"
python3 -B compare.py < activation.bin > comparison.json
```

The input format is documented in the generator. Use a private executable temporary directory and protect the aggregate report. The driver builds temporary source copies and never writes to the original example directories. It checks the HIA object identities and reuses exactly those four objects. Each solve uses the same original adapter, activations, labels, B/C/F boundaries, 15 radius and smoothing settings, no-edit baseline, F32 encoding, selection rule, rescoring and inverse checks. The optional private output is consumed in memory to measure weight differences and excluded from the timed path.

For each setting the shared problem is to minimize

```text
0.5 ||M x − d||² + 0.5 ρ ||x||²    subject to ||x|| ≤ 0.99999 R.
```

Here M and d are the generator's mean feature contrasts and centered smoothed log-count residuals. The common ridge coefficient is ρ = max(10⁻¹², 10⁻¹⁰ tr(M Mᵀ)). The generator solves the seven-dimensional dual. Its reported diagonal value also includes a nonnegative Lagrange multiplier if the ball constraint binds. PGD applies the constraint by Euclidean projection after every step, starting from zero. Its step is 1 / (tr(M Mᵀ) + ρ). The denominator upper-bounds the gradient Lipschitz constant. The two fixed budgets are 16 and 256 steps per solve. A third version stops when consecutive projected iterates differ by at most 10⁻¹⁰ times the ball radius, with a cap of 4096 steps. A fourth gradient solver uses accelerated proximal steps with a restart whenever the projected gradient mapping has positive inner product with the latest displacement. Its stopping test requires the projected step and the displacement to be below 10⁻¹³ and 10⁻¹² times the radius, respectively, with the same cap.

The report independently reconstructs the training objective from the stored F32 row. It records stored norm, signed excess over the reduced optimization radius, and the effective-weight L2 difference from the dual solution. An additional linearization gap at the reprojected stored solution bounds convex suboptimality in exact arithmetic. A reported objective difference compares matching selected hyperparameters only. Fixed step budgets need not give identical optima.

Each process uses an optimized release binary. Timing excludes builds, upstream activation collection, diagnostics and one warmup per binary. Each of 15 seeded blocks runs every method once in a randomized order, with a fresh subprocess and the full packet piped from memory. The measured interval includes process launch, packet parsing, fit, selection, readout evaluation, restoration and receipt transfer. The output carries individual wall times and paired differences in nanoseconds together with model quality. Host contention can affect these measurements. This benchmark concerns the stated quadratic objective on cached features. It does not compare end-to-end network training.
