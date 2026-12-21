# WeightLoop reproduction and ASPIRE fixed-tanh analysis

This directory preserves the 2026-12-21 experiment sources and measured outputs. The Chinese report is `ASPIRE_Tanh_Theory_and_WeightLoop_Reproduction_ZH.md`. `DELIVERABLE_MANIFEST.json` binds the original research files byte for byte; this README is repository packaging added afterward.

## Scope and outcomes

* The original WeightLoop CPU demo and 18 author tests passed at upstream commit `cbd76b57e6ecfc0be0fda3c797146cb06e82f7be`.
* Five independent synthetic seeds compare no edit, author edit, norm-matched random edits, a matched analytic solver, and Adam at 80/800 steps. All final candidates are saved before query evaluation. The longer Adam control approaches the analytic solution.
* The ASPIRE-inspired implementation checks Schur absorption, fixed-width tanh compilation, finite-margin leakage, effective edit rank, and a calibration-coverage counterexample.
* These synthetic experiments contain zero LLM API calls. They do not establish live trading gains or reproduce the complete scientific benchmarks.
* HypoLoop files are a source audit only. Its local solver uses autograd and Adam; it is not reported as a gradient-free experiment.

## Reproduction

From this directory, with Python 3.12 and NumPy installed:

```bash
(cd WeightLoop && PYTHONPATH=. python -m unittest discover -s tests -v)
(cd WeightLoop && PYTHONPATH=. python examples/feedback_demo.py --output outputs/new_demo)
python weightloop_ablation.py --out new_weightloop_results
mkdir new_aspire_run
cp aspire_tanh_verify.py new_aspire_run/
python new_aspire_run/aspire_tanh_verify.py
```

Use new output locations for the WeightLoop runs. The ASPIRE verifier writes beside its script, so the commands run a copy in a new directory to preserve the retained report. The original report includes the execution-time absolute scratch path as provenance; the commands above are the portable equivalents.

## Third-party sources

The `WeightLoop/` and `HypoLoop_sources/` subsets retain their upstream MIT licenses and file manifests. No manuscript TeX, publication figures, third-party fonts, pretrained third-party weights, or private market data are copied here. Synthetic NPZ files are the generated experimental evidence, not user model checkpoints.
