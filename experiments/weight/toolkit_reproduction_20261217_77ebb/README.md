# Pinned WSP toolkit reproduction and controlled editing comparison

This experiment ran the unmodified tests of `Exorust/wsp-toolkit` at
`ca2afba7a241038b22952af3921e6131fb4e285f`, with the original WeightBench guard at
`8b6c71790a189a5f3482e10f3c270d0d74dd2723`. It then compared the upstream rank-one
edit with an exact frozen-gate solve, a background-protection ablation and Adam
on the same writable vector. See [REPORT_ZH.md](REPORT_ZH.md).

## Executed results

All seven original mathematical primitive families, five guard groups, fourteen
CLI commands and nine MCP tools passed. The independent numerical experiment
used 24 synthetic SwiGLU seeds and eight validation checks per arm.
The exact solve improved the test objective over the upstream approximation in
all 24 seeds, but did not establish a quality advantage over 256-step Adam.
Some validation-passing edits violated the background limit on independent test
inputs. All methods lost much of their gain under the declared input shift.

A separate full-rank example confirms that the upstream default low-variance
subspace is not an exact nullspace. Original failures and negative results remain
in the complete evidence. These are primitive and interface results, not the
paper's 222 complete agent runs, Qwen MATH-500 scores or a live trader benchmark.
The Adam comparator optimizes the same frozen-gate quadratic; it is not
end-to-end neural-network backpropagation.

## Reproduce

Use a separate experiment directory and Python with NumPy and SciPy:

```sh
python3 prepare_sources.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 capture_upstream.py
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 run_reproduction.py
```

The preparation helper retrieves only the 19 public files in
`source_manifest.json`, using full commit SHAs and verifying every Git blob.
It preserves the upstream license and documentation, refuses changed existing
files and leaves TLS validation enabled. It was checked against all 19 retained
original files. This convenience helper was added after the original experiment.

The capture wrapper preserves temporary fixtures and guard traces without
modifying the algorithms, original assertions or guard. The numerical script
writes generated inputs and results next to its source. No model checkpoints or
external account credentials are needed.

`SUMMARY.json` retains the aggregates, numerical counterexample, source identities
and limits. The two logs preserve the actual original test results.
Local solver timings exclude LLM planning, data acquisition and full-model execution.

The complete retained evidence is
`Weight_Space_Programming_Upstream_and_Numerical_Evidence_20261217.zip`,
3,659,570 bytes, SHA-256
`4ba78ddfb1e98cd0546a14aaf342f48f0a010f012039533a09c213321aba7e5b`.
It includes all raw seed inputs, full results, original sources, guard traces and
fixtures; the task's saved evidence retains it without duplicating raw arrays here.

Adaptive candidate evaluation is a separate component:
[paired complete-episode HIA gate](../paired_ndu_gate_20261217/README.md).
