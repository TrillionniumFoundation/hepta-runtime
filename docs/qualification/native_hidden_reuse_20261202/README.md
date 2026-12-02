# Same-call hidden reuse in the native weight-program gate

The full-model transaction previously recomputed the complete hidden representation for the parent and candidate even when only the readout changed. This patch reuses the parent activations **computed in the current request** when all 4,128 hidden weight/bias words are bit-identical. It preserves both readout evaluations, both exact policy DPs and the complete transaction/rollback checks.

The source is stacked on PR268 at `ca2bbdaf6c31a83ba9092cd97af055205a4b3a0d`. It does not replace the existing immutable artifact or durable Runtime owner. The protected-family/layout admission remains in force; all network words must be finite and bounded before reuse. A changed signed zero is a changed word and forces a separate candidate hidden evaluation. No caller-provided H, persistent activation cache, hash-only trunk comparison or cross-request reuse is introduced.

## Completed qualification

The standalone native workspace passed **115 tests** with `--all-features`, the same 115 tests with `--no-default-features`, and Clippy in both configurations with `--all-targets -- -D warnings`, using Rust 1.95.0, the unchanged lockfile, one build/test thread, and the crate's checked-in non-FMA target configuration. New controls cover an accepted readout-only edit, a signed-zero trunk change that must recompute even when H happens to match, and an off-path value loss that must reject and restore every source byte. The existing structural-edit control also verifies that reuse is disabled.

The native release executables used in the actual comparison were:

| Executable | SHA-256 |
| --- | --- |
| Prior source | `77e14d2eb9e4110ba66810ace14a8843b83ccadb42f986f500d6b2ddc1b61f21` |
| Patched source | `355e00b254891d42012c8ae027b8fd5bff2bf422fbf3cf309417aa38be5a998b` |
| Patched named-source manifest | `fa3b36a301f059790c7e1a7400bbc37aaa1dccc09879575e97616395c59a7c63` |

This qualifies the standalone native kernel. It does not claim a new complete Runtime/HTTP-owner build, installed service, prospective merge or production deployment qualification. The named-source manifest explicitly remains an incomplete execution closure.

## Frozen actual-data comparison

Before any actual forward or policy DP, the protocol selected the **first retained IID world** in the existing 16-world ordering: 803 states and 858 ordered edges. The independent format review checked every node, legal mask, terminal word, ordered edge, original policy and input word against the original archive. It also verified that the two edit instructions reconstruct all 147 previously sealed DIRECT Q words while preserving B49 and all other typed model data. No new world, policy search or weight optimization was performed.

Two cases were fixed: KEEP_NOOP and the existing ORIGINAL_SEALED_DIRECT. Each used five old/new pairs, alternating pair order as fixed in `PROTOCOL_v2.json`. A native inspection admitted the parent and established its protected-semantics binding without a hidden forward or DP. Both final requests were pinned before the comparison.

All **20 complete transactions passed**. Every hidden word, action, and logit/score trace matched the retained originals. Except for the enumerated actual-work counters, two new explanatory fields and source/payload identity hashes, the complete normalized results were identical. `verify_recorded.py` then compared canonical JSON bytes from the already recorded responses, additionally preserving scalar type and signed-zero differences. Each implementation's five raw responses per case were also byte-identical. This last check did not execute a model or policy DP.

| Case | Prior CPU median | Patched CPU median | CPU median reduction | Prior wall median | Patched wall median |
| --- | ---: | ---: | ---: | ---: | ---: |
| KEEP_NOOP | 52.473 ms | 49.744 ms | 5.20% | 53.012 ms | 50.368 ms |
| ORIGINAL_SEALED_DIRECT | 53.035 ms | 50.146 ms | 5.45% | 53.524 ms | 50.668 ms |

One of the five pairs in **each** case was slower after the patch. These small, paired measurements demonstrate the observed benefit on this host and request, not a universal speed guarantee. Halving hidden rows from 1,606 to 803 did **not** halve complete transaction time. Both versions still execute 1,606 readout rows and two exact policy DPs; parsing, complete-model admission, budget checks, hidden equality comparison, result serialization and rollback remain charged.

The timer includes process launch, stdin writing, the entire native transaction and stdout reading. Request JSON construction happens **outside** that timer. The 20 transactions consumed 1.030159 child CPU seconds and 1.041171 summed wall seconds; the surrounding benchmark took 1.180628 wall seconds. Preparation, compilation, transport and review costs are reported separately.

## Model-quality outcome is unchanged

KEEP_NOOP has no strict gain and is rejected. The retained DIRECT has exact root gain `-210c42c185ac9929405d60faf555e7d6a7fc48c01 * 2^-165`, approximately **-0.0645466672165977**, with 72 improved, 641 equal and 90 degraded states. Both executables reject it and restore the complete original KEEP checkpoint byte-for-byte. This is an execution-cost and semantic-regression experiment on previously consumed data. It supplies no new independent quality evidence and does not close the end-to-end model-quality blocker.

## Costs and failed attempts

`COSTS.json` retains measured phases and failures. Recorded format/build/test/Clippy phases total **117.734791 CPU seconds**, including the failed offline build and the first test run whose 115 tests passed before doc-test temporary-file creation failed on quota. The corrected final attempt used a private temporary directory and the repository's hard-tabs formatting policy. It rebuilt the isolated candidate from the exact baseline and confirmed that only the two intended Rust source files changed before updating the manifest.

An earlier locked-dependency-fetch launch remains **UNKNOWN**, under its original job/key. It was not relaunched under a different key. The later successful build used already installed, checksum-verified dependency caches on another host, offline. A missing default `cargo` PATH and a source-upload quota rejection are also retained. The ledger is a subtotal of measured phases; unknown and unmeasured preparation costs are not asserted to be zero. The 5% execution-time improvement is not a claim of net savings after this qualification work.

## Public reproduction material and private inputs

This directory contains the exact executed benchmark harness, frozen protocol, independent review receipts, original-file identities, paired scalar timings and aggregated results. It contains no checkpoint bytes, graph rows, features, hidden activations, action arrays or full transaction responses. Historical absolute paths in the frozen protocol are locators only, preserved so its original SHA stays verifiable.

An authorized replay supplies the pinned private files beneath `inputs/` and the exact qualified binaries/source manifests under the directory layout used by `qualify_actual.py`. Run `prepare` once to admit and bind the requests, then `benchmark` once; the harness refuses a repeated benchmark launch. `verify_recorded.py` only reads the completed responses and creates a private evidence archive. A fresh build or host with different binary identity requires a separately frozen prospective protocol; do not overwrite the historical binary pins or treat it as the recorded execution.

The complete private evidence archive has SHA-256 `da0c7e5c765a4d21d80621bc528985c42a929c086d2ca8ec6cfe2c249d743980` and size 5,121,173 bytes. It retains the 20 responses, their cost records, both bound requests, the original native inspection, a member manifest and the executed scripts. The source models and graph archives have separate pins in the frozen protocol and independent input review.
