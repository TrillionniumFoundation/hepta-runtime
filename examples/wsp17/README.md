# Reversible F32 adapter preview with native HIA

This independent HeptaRuntime example evaluates a finite list of edits on a private copy. It receives one JSON request on stdin and returns one JSON receipt. The Rust host links three HIA functions statically. It never changes the running model, opens a network listener or persists a weight file. The service registry stays unchanged.

## Build and test

Use Linux x86-64 GNU, Rust 1.95, Python 3.11+ and [Hepta at 4eb5d124](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478). Run these commands in this directory with HEPTA_SRC set to that trusted checkout.

```sh
python3 -B compile.py "$HEPTA_SRC"
cargo build --locked -j 1
cargo test --locked -j 1 -- --test-threads=1
cargo clippy --locked --all-targets -j 1 -- -D warnings
python3 -B smoke.py
```

The compiler assembles and verifies Core v8, then emits relocatable objects directly. Both the compiler driver and build script check source and object digests against objects.json. After a clean, rerun compile.py. Cargo uses a standalone lockfile to keep the example out of ordinary service builds. The executable needs no Python or shared HIA libraries at runtime.

## Request construction

For a single candidate, supply two immutable safetensors files and an NPZ panel with arrays z_base and z_candidate of shape N×7, integer y (−1 for unknown), nonnegative integer day and optional strictly increasing key. A missing key defaults to row order. The command below needs NumPy.

```sh
python3 -B prepare.py before.safetensors after.safetensors paired.npz \
    --allow model.scorer.3.A --allow model.scorer.1.A --budget 2304 \
    | target/debug/wsp17
```

For multiple candidates, use prepare.prepare with raw image bytes and arrays, then call prepare.add_arm for each additional image and its logits. See smoke.py for a self-contained synthetic example. The input cap is 16 MiB, with 1–16 unique candidates and 2–4096 rows in chronological order. Each day has 1–2048 rows with at least one observed label. At least two days are required. Absolute logits are bounded by 4096. Unknown fields, conflicting bindings, locked tensors, no-op changes and budget violations fail the request.

The admitted adapter ABI uses exactly 9,988 bytes with a canonical 464-byte header and six contiguous F32 arrays. Accepted names and shapes are model.act_head.2 A [1,64] and B [2,1], model.scorer.1 A [2,768] and B [4,2], model.scorer.3 A [1,768] and B [1,1]. The literal header in src/main.rs fixes the precise member order, encoding, offsets and padding. Matching shape alone is insufficient. Weights must be finite. The host records changes in sorted triples of body-relative word index, expected bits and replacement bits. The HIA exchange validates the entire tape against the current image before any store. After evaluation, including an ordinary error or unwinding exception, it reverses the tape and compares every byte against the source. Abrupt termination discards the private memory image.

The evaluator consumes **paired logits supplied by the caller**. It recomputes scores and rechecks a SHA-256 binding to the actual edited bytes and all observations. The binding covers a version tag, both complete images, and each key, day, label and both seven-logit vectors in little-endian i64 or f64. The collector owns provenance, proper temporal separation, and verification of the model forward pass. The digest checks consistency. A caller able to replace the entire request can also replace its commitments.

## Scoring and interpretation

For a row with label y and logits z the evaluation uses three scores.

1. z[y] minus that day's mean logit for class y.
2. log softmax(z)[y].
3. The negative sum of squared class-probability errors.

Higher is better. Per-row scores are rounded to signed integer millionths, with half ties away from zero. The Rust host computes classwise values and an independent integer reduction. HIA recomputes the grouped sums, the minimum over possible labels of each unknown row and the decision mask. An implementation mismatch fails the request.

The observed panel uses only known rows and a daily center computed on those rows. The complete panel uses all logits for each daily center. Each unknown label may independently take any of seven values. Since each day's class means are fixed by the logits alone, each metric's worst completed sum equals the sum of the per-row minima and known contributions. Different metrics may have different minimizing labels. For each window and metric this lower bound is attained on the quantized panel.

Each details.windows entry contains an omitted day (null for the full panel), sums and a mask. The sums array has eleven integers in this order.

| Positions | Meaning | Denominator for rates |
|---|---|---|
| 0, 1 | total rows, observed rows | counts |
| 2–4 | observed baseline scores | observed rows × 1,000,000 |
| 5–7 | observed candidate scores | observed rows × 1,000,000 |
| 8–10 | worst completed candidate minus baseline | total rows × 1,000,000 |

The host checks the full panel and every deletion of one day. The primary contrast must improve by more than two integer units per row and each secondary score by more than one. The guards include the one-unit worst paired rounding error. These engineering tolerances are separate from sampling uncertainty. Bits 0–2 mark failed observed scores in the order above, bits 3–5 mark failed completed scores. reject_mask combines failures across all windows.

Among eligible candidates the host maximizes the smallest completed primary gain per row across all windows using exact integer cross-products. Ties prefer fewer changed words and then the lexically smaller digest. If none survives, offline_pick is null. Selection on supplied outcomes is exploratory. Intraday association, predictive accuracy and trading utility require separate evidence. The example provides no causal attribution or authorization to deploy.

## Isolated MCP stdio mode

A trusted launcher freezes the entire JSON request, verifies its origin, records its SHA-256 and opens the package on an inherited read-only regular file descriptor. The following command uses descriptor 3 and a digest recorded independently by the launcher. The process checks size and digest, reads one in-memory snapshot and then starts its stdio loop. Linux procfs must expose the inherited descriptor.

```sh
target/debug/wsp17 --mcp "$BUNDLE_SHA256" 3 3< frozen.json
```

The adapter implements the line-delimited JSON-RPC subset of MCP 2025-11-25. Send initialize, notifications/initialized, then tools/list or tools/call. Each request line including its newline may occupy up to 65,536 bytes. Stop by closing stdin. Neither the running HeptaRuntime service nor its tool registry needs a change.

| Tool | Closed argument set | Result |
|---|---|---|
| wsp_inspect | Empty object | Package and source digests, row coverage, tensor scope, per-candidate changed counts |
| wsp_preview | source, bundle, candidate | A single complete trial with per-day and leave-one-day scores and inverse readback |
| wsp_plan | source, bundle, max_words, fixed_words, require_forward | Re-evaluation of eligible frozen edits and a compact decision |

Pass the source and bundle strings returned by wsp_inspect. A preview takes one candidate digest from that manifest. Plan restrictions can only reduce the frozen scope. fixed_words contains unique zero-based F32 body indices in 0–2378. max_words cannot exceed the frozen budget. Setting require_forward to true returns forward_unavailable and selects nothing. Other decisions are constraints_exclude_all, no_verified_candidate and offline_only. No RPC tool receives paths, bytes, new observations, scores, utility overrides or write instructions.

Use `python3 -B smoke_mcp.py` for the synthetic handshake and failure tests. To compare every candidate preview and plan with the standalone executable for an existing package, run `python3 -B smoke_mcp.py frozen.json`. Both checks exercise the real compiled HIA functions and verify that the original package is unchanged. Keep package files outside source control.
