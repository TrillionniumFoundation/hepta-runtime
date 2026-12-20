# Frozen-representation PRICE Phase A

Actual 24-arm experiment and read-only analysis, 2026-12-20.

- [Chinese report](REPORT_ZH.md): all arms, strict protection failures, exact-real reachability limits, cost, and limitations.
- [Machine-readable audit](AUDIT_SUMMARY.json) and [complete arm table](ARM_TABLE.csv).
- [Original R7 source identities](SOURCE_IDENTITIES.json); the 13 files under `source/` are unchanged scientific/owner source bytes from the actual event.
- [Read-only auditor](audit_saved_phase_a.py): verifies saved files and aggregates stored outputs without NumPy, Torch, RNG, fitting, or encoder calls.

All 24 candidates retained. All had 1/32 raw-head argmax correct on the already-exposed fit set. The unprotected ridge edit reduced cross-entropy but failed all 40 PRICE residual gates; label permutation gave almost the same loss. Protected variants preserved the 40 rows but did not improve classification. This is a restricted readout diagnostic, not a fresh holdout, full-model-training comparison, or trading deployment.

The exact-real shared-row bound excludes correct raw-head classification for 31/32 fit rows under the nominal parent-centered ball. It does not cover arbitrary F32 factor realizations or upstream edits. The source uses the original unmerged two-linear path and complete three-layer effective-weight norm report.

## Preserve the original calibration context

The original candidate manifest separately records train-only calibrated accuracy 9/32, the same 9/32 as its training prior, versus raw accuracy 1/32. Its centered-prior model coefficient is 0.0397510467570488. These are old retained measurements, not a new calibration experiment or live-deployment claim. The Phase A raw-head result and bound do not supersede them or bound calibrated decisions. [Exact source identity and aggregates](CALIBRATION_CONTEXT_FROM_ORIGINAL_MANIFEST.json); [read-only extractor](extract_saved_calibration_context.py).

## Reproduce the saved-result audit

Obtain and unpack the authorized private archive:

`Hepta_WSP_PRICE_PhaseA_Completed_R7_20261220.private.zip`

SHA256: `76a94d15eafd1e9b565e2e6b1bd149253f58934046f76279257aee4937407539`

The archive contains 1,322 members, including all 143 original event outputs (9,268,784 bytes), original input/source dependencies, qualification failures, and complete execution receipts. Numerical runtime library files are bound by hashes; their multi-gigabyte bodies are not copied into this archive.

From this public directory, use the extracted private paths:

```sh
python -I -B audit_saved_phase_a.py \
  --event-root /path/to/extracted/completed_event/actual_output \
  --delivery-manifest /path/to/extracted/completed_event/ORIGINAL_FILE_MANIFEST.json \
  --output /path/to/new/audit-output
```

The output directory must not exist. This command is a pure saved-output audit. It does not launch the scientific worker or authorize another fit. The original CPU execution profile, inputs, release, and numerical guards are required for the scientific source and must not be replaced by a different unqualified runtime.

The published files intentionally omit private observations, hidden activations, adapter words, device paths/receipts, and Library access identifiers. The public JSON and CSV contain aggregate metrics and integrity identities only.
