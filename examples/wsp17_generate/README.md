# Generate a last-layer edit from frozen activations

This independent example runs the complete readout experiment in Rust with four statically linked HIA kernels. It takes a frozen adapter, base readout, hidden activations, dates and labels. Neither an edited checkpoint nor paired logits enter the generator. The scope is the seven-way scorer after the upstream network has already produced its hidden states. Execution uses private memory and never updates a service.

## Reproduce

Keep the sibling [wsp17](../wsp17) directory in place. It provides the scoring module and three shared kernels. On Linux x86-64 GNU, use Rust 1.95 and Python 3.11+ with HEPTA_SRC set to a trusted [Hepta checkout at 4eb5d124](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478).

```sh
python3 -B compile.py "$HEPTA_SRC"
cargo build --locked -j 1
cargo test --locked -j 1 -- --test-threads=1
cargo clippy --locked --all-targets -j 1 -- -D warnings
python3 -B demo.py
target/debug/wsp17-generate < activation.bin
```

The demo constructs a synthetic panel in memory. Its class calibration improves and the within-day test correctly refuses it. The real-data packet and model parameters are private inputs.

## Input

The stdin packet occupies exactly 20,134,272 bytes. All numeric arrays are little-endian and row-major. The caller is responsible for verifying the upstream model identity, activation provenance and chronological split. Keep labels unavailable at a decision point out of training.

| Bytes | Data |
|---:|---|
| 8 | ASCII W17GEN01 |
| 9,988 | Original canonical six-tensor F32 adapter specified in wsp17 |
| 3,072 | Frozen base scorer.3 weight, 768 F32 values |
| 4 | Frozen base scorer.3 bias, one F32 |
| 7,480 | 935 nonnegative nondecreasing i64 day identifiers |
| 7,480 | 935 i64 labels from 0 through 6, with −1 for unknown |
| 20,106,240 | F32 readout inputs shaped [935,7,768] |

Each scoring day must include an observed label. Full and later test panels require at least two days. The default output contains aggregate metrics, identities and decisions. The optional **--private-oracle** mode adds the selected 768-value adapter row and the two test logit arrays for an independent in-memory forward check. It carries sensitive model data. Do not publish that output or send it to logging services.

## Fit, select and evaluate

B contains the first 224 observations. Fit uses its known rows only. For each class k take its mean hidden vector over all labeled B observations and subtract the average of the seven such vectors. Stack the results into M. Let d be the centered vector of log smoothed counts minus mean original logits, with the same across-class centering. Shared shifts of all seven logits disappear.

The effective-row update solves the regularized least-squares problem with a Euclidean radius. The dual calculation uses Δ = Mᵀ(MMᵀ + λI)⁻¹d. Cholesky solves the seven-dimensional system. Start at λ = max(10⁻¹², 10⁻¹⁰ tr(MMᵀ)). If needed, increase λ by bracketing and bisection until the norm fits 0.99999 times the requested radius. The small reserve accommodates rounding. Add Δ divided by the fixed scalar LoRA B factor to model.scorer.3.A, round to F32 and check the stored effective norm. The identifiable mean-contrast space has rank at most six.

C contains the next 229 observations. Its labels choose among the original row and the fifteen combinations of pseudocounts 0.5, 2 and 8 with radii 0.00258, 0.0258, 0.129, 0.4128 and 2. Each nonempty edit is applied by HIA, verified by digest, evaluated from the edited bytes, then reversed and compared byte-for-byte. The native selector minimizes the average of daily mean negative log likelihoods, rounded to integer billionths. Ties prefer the first option. Rust checks the same decision independently.

F contains the final 482 observations. Only the locked row and source enter its readout evaluation. The later slice additionally excludes dates shared with C. Each F panel is scored against both the original and a fixed B histogram with pseudocount 0.5. The shared HIA functions recompute daily sums, unknown-label minima and full and leave-one-day decisions under the [wsp17 score contract](../wsp17/README.md). An offline acceptance requires both comparisons to pass. All trials restore the source, including any that pass.

The native forward uses the two separate linear branches, with stored F32 values accumulated left to right in F64. An independent framework using vectorized F32 arithmetic can differ at the last digits. The packet digest binds inputs without verifying external ownership. This procedure targets mean class calibration and has no trading or activation authority.
