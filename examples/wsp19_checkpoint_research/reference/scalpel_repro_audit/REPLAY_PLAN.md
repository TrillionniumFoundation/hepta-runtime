# Minimal replay plan — proposed, not executed

## A. Currently available: published-statistics replay

Scope: recreate summary.json from the official 50-row aggregate results CSV. This is a report reproduction, not a neural-model or weight-edit reproduction.

Pinned experiment revision: 19c04564c2de42edf12aab33b10c87553faca448.

Required upstream files, identities in SOURCE_MANIFEST.json:

- experiments/retrain_kit/analyse_seeds.py
- experiments/retrain_kit/common.py
- experiments/retrain_kit/model.py
- experiments/retrain_kit/out/results.csv
- experiments/retrain_kit/out/summary.json for the declared comparison

Official input CSV SHA-256:
1ed911049ed93d3275b1345f6533f61bec7d921b6cd34e0c3fffb58e19fda4f7.

Official analysis source SHA-256:
7fe53837e072a5a460a449130728e5cb92fa6878e8e5b814cb05661bcd8e2a84.

Source inspection establishes that --from-csv returns before device selection, data loading, model rebuilding and forward calls. The module still imports torch and numpy, so they must be present even for this path. No Anthropic API or checkpoint is required. The original script fixes its permutation controls in source; do not change them or select a different subset after viewing output.

Illustrative future command, in the pinned retrain_kit directory:

    python analyse_seeds.py --from-csv out/results.csv --out-dir NEW_TASK_OWNED_OUTPUT

Before execution, bind exact Python/NumPy/Torch versions, the four executable/input file hashes and a create-only output directory. Compare the resulting structure and numerical quantities against the published summary; retain any discrepancy. No claim is made here that this command was run or that its output is bit-identical on the current environment.

## B. Original-model weight-edit replay: blocked on a parent checkpoint

A single published M3 case is the smallest original-model reproduction proposed here. Choosing this already published case reproduces a declared result and supplies no independent evidence of broad performance.

Missing prerequisite: original Model3/model_TwinTransformer.pth (or the archive's actual resolved equivalent), its publisher-provided bytes/identity and sufficient environment metadata. The public registry in scalpel/models.py binds model 3 to a one-head TwinTransformer; no corresponding weight artifact was obtained.

Bind before any future forward:

- the exact parent checkpoint, tensor keys/dtypes/shapes and full hash;
- original code and message vocabulary order;
- PatchRNN source ZIP identities and the resulting dataset/bundle array identities;
- train/test ordering, split seed 10, and test partition seed 20261111;
- unchanged diag/guard/hold roles and sample identities;
- message document frequency within the exact 199-token Transformer input window;
- original legal feature cache / full-forward parity;
- FP32 edit arithmetic and pad-row identity.

Fixed arms: original parent; official E3_k3 without recenter or bias edits. Do not rerun the 22-candidate recipe search. The exact published recipe and decision files already match their frozen SHA-256 values:

- recipe: dec231a0f68ec3ce00a9fc413cf07ec356b60313e806ea854c34e62a7820ef8e
- decisions: f8574104b952d45829051bf549a9621bcac7b292e560f8df794ebe55bddedff7

The official step1_verify also requires saved margins_M*.npz files that are absent from the inspected public tree. A faithful original comparison needs those cached records, or an explicitly labelled new cache rebuilt from the exact original parent and inputs. Rebuilding is not evidence that the old cache bytes matched.

Future acceptance: serialize and reload the edited state dict; confirm the declared embedding support, unchanged pad row and unchanged other parameters; run the original complete forward and verify any staged-cache path; report all declared diag/guard/hold metrics, per-sample prediction changes and numerical discrepancies. Treat the published hold part as already exposed replication data. Do not label it a new unseen quality holdout.

No CPU/GPU cost estimate for this complete replay is asserted without the missing checkpoint and an execution. Editing arithmetic cost excludes original training, source-data preparation, LLM discovery, candidate search and evaluation forward cost.

## C. What would still be missing

- An autonomous Agent discovery replay requires original sessions/prompts/tool calls/budgets and a fixed editor model/API identity. Replaying E3_k3 does not supply that evidence.
- A matched training comparison requires the paired base/UNK checkpoints, logs, dataset and the same selected validation protocol. The currently published CSV/JSON only supports auditing authors' reported comparison.
- The general tool's tiny_text program trains a new synthetic model; it is a useful separate example, not a substitute for B or C.
- No command in this plan has been executed during this audit.
